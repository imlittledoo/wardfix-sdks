#include "http.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <thread>

#include "protocol.hpp"
#include "system.hpp"
#include "wardfix/wardfix.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>

namespace wardfix::detail {

/// What every request needs and what outlives a request that was given up: the threads that still run hold a reference.
struct HttpShared {
    HINTERNET direct = nullptr;   // for this computer: never through a proxy
    HINTERNET proxied = nullptr;  // for everybody else, as the program said
    HCERTSTORE extra = nullptr;   // the certificates of the program's ca_file, or nothing
    ~HttpShared() {
        if (direct != nullptr) WinHttpCloseHandle(direct);
        if (proxied != nullptr && proxied != direct) WinHttpCloseHandle(proxied);
        if (extra != nullptr) CertCloseStore(extra, 0);
    }
};

namespace {

constexpr std::size_t block_size = 64 * 1024;

[[noreturn]] void fail(const char* what) {
    std::ostringstream text;
    text << what << " (WinHTTP " << GetLastError() << ")";
    throw NetworkError(text.str());
}

DWORD milliseconds(double seconds) {
    const double ms = seconds * 1000.0;
    return ms < 1 ? 1 : ms > 2e9 ? 2000000000u : static_cast<DWORD>(ms);
}

HINTERNET open_session(DWORD access, const wchar_t* proxy, const wchar_t* bypass) {
    HINTERNET h = WinHttpOpen(L"Wardfix-SDK-cpp/1.0", access, proxy, bypass, 0);
    if (h == nullptr) return nullptr;
    DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(h, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof never);
    return h;
}

/// The chain of the server's certificate ends at one of the program's own certificates, and the name fits.
bool trusted_by_extra(PCCERT_CONTEXT cert, HCERTSTORE extra, const std::wstring& host) {
    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof para;
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    if (!CertGetCertificateChain(nullptr, cert, nullptr, extra, &para, 0, nullptr, &chain)) return false;
    bool ok = false;
    const DWORD errors = chain->TrustStatus.dwErrorStatus;
    if (chain->cChain > 0 && chain->rgpChain[0]->cElement > 0) {
        const auto* simple = chain->rgpChain[0];
        PCCERT_CONTEXT root = simple->rgpElement[simple->cElement - 1]->pCertContext;
        PCCERT_CONTEXT found = CertFindCertificateInStore(extra, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, root, nullptr);
        const bool ours = found != nullptr;
        if (found != nullptr) CertFreeCertificateContext(found);
        if (errors == CERT_TRUST_NO_ERROR || (ours && (errors & ~CERT_TRUST_IS_UNTRUSTED_ROOT &
                                                       ~CERT_TRUST_REVOCATION_STATUS_UNKNOWN & ~CERT_TRUST_IS_OFFLINE_REVOCATION) == 0)) {
            SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
            ssl.cbSize = sizeof ssl;
            ssl.dwAuthType = AUTHTYPE_SERVER;
            ssl.pwszServerName = const_cast<wchar_t*>(host.c_str());
            ssl.fdwChecks = ours ? 0x00000100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */ : 0;
            CERT_CHAIN_POLICY_PARA policy{};
            policy.cbSize = sizeof policy;
            policy.pvExtraPolicyPara = &ssl;
            CERT_CHAIN_POLICY_STATUS status{};
            status.cbSize = sizeof status;
            ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status) && status.dwError == 0;
        }
    }
    CertFreeCertificateChain(chain);
    return ok;
}

/// Checked before WinHTTP sends the request, so that nothing goes to a server that is not trusted.
struct CertCheck {
    HCERTSTORE extra;
    std::wstring host;
    bool refused = false;
};

void CALLBACK on_status(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID, DWORD) {
    if (status != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || context == 0) return;
    auto* check = reinterpret_cast<CertCheck*>(context);
    PCCERT_CONTEXT cert = nullptr;
    DWORD size = sizeof cert;
    if (!WinHttpQueryOption(handle, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &size) || cert == nullptr) return;  // plain http
    const bool ok = trusted_by_extra(cert, check->extra, check->host);
    CertFreeCertificateContext(cert);
    if (!ok) {
        check->refused = true;
        WinHttpCloseHandle(handle);  // documented way to stop the request here; the send then fails
    }
}

/// One request: the handles, closed when it ends.
struct Request {
    HINTERNET connect = nullptr;
    HINTERNET request = nullptr;
    std::unique_ptr<CertCheck> check;
    ~Request() {
        if (request != nullptr && !(check && check->refused)) WinHttpCloseHandle(request);
        if (connect != nullptr) WinHttpCloseHandle(connect);
    }
};

std::unique_ptr<Request> open_request(const HttpShared& shared, const std::string& url, const wchar_t* method,
                                      const std::vector<std::pair<std::string, std::string>>& headers, double wait, double receive) {
    const std::wstring wide = widen(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof parts;
    parts.dwHostNameLength = parts.dwUrlPathLength = parts.dwExtraInfoLength = parts.dwSchemeLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wide.c_str(), static_cast<DWORD>(wide.size()), 0, &parts)) throw NetworkError("the address cannot be read");
    const bool secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
    if (host.size() > 2 && host.front() == L'[' && host.back() == L']') host = host.substr(1, host.size() - 2);
    std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
    path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
    if (path.empty()) path = L"/";
    const bool local = is_local_host(narrow(host));
    auto r = std::make_unique<Request>();
    r->connect = WinHttpConnect(local ? shared.direct : shared.proxied, host.c_str(), parts.nPort, 0);
    if (r->connect == nullptr) fail("cannot connect");
    r->request = WinHttpOpenRequest(r->connect, method, path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                    secure ? WINHTTP_FLAG_SECURE : 0);
    if (r->request == nullptr) fail("cannot open the request");
    const DWORD w = milliseconds(wait), rec = milliseconds(receive);
    WinHttpSetTimeouts(r->request, static_cast<int>(w), static_cast<int>(w), static_cast<int>(w), static_cast<int>(rec));
    WinHttpSetOption(r->request, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, const_cast<DWORD*>(&rec), sizeof rec);
    // No cookies, no redirects, no automatic sign-in, and a new connection each time: WinHTTP must never send a request twice.
    DWORD features = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_KEEP_ALIVE;
    WinHttpSetOption(r->request, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof features);
    if (secure && shared.extra != nullptr) {
        DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;  // the chain is checked in on_status, against the system and the program's file
        WinHttpSetOption(r->request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof flags);
        r->check = std::make_unique<CertCheck>(CertCheck{shared.extra, host});
        WinHttpSetStatusCallback(r->request, on_status, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0);
        DWORD_PTR context = reinterpret_cast<DWORD_PTR>(r->check.get());
        WinHttpSetOption(r->request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof context);
    }
    std::wstring lines = L"Accept-Encoding: identity\r\n";
    for (const auto& [name, value] : headers) lines += widen(name) + L": " + widen(value) + L"\r\n";
    if (!WinHttpAddRequestHeaders(r->request, lines.c_str(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE))
        fail("cannot add the headers");
    return r;
}

void send(Request& r, const std::string& body) {
    void* data = body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data());
    const auto size = static_cast<DWORD>(body.size());
    if (!WinHttpSendRequest(r.request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, data, size, size, 0)) {
        if (r.check && r.check->refused) throw NetworkError("the certificate of the server is not trusted");
        fail("the request could not be sent");
    }
    if (!WinHttpReceiveResponse(r.request, nullptr)) fail("no answer");
}

int status_of(HINTERNET request) {
    DWORD status = 0, size = sizeof status;
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                             WINHTTP_NO_HEADER_INDEX))
        fail("no status");
    return static_cast<int>(status);
}

std::string header_of(HINTERNET request, const char* name) {
    const std::wstring wide = widen(name);
    DWORD size = 0;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, wide.c_str(), nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) return {};
    std::wstring value(size / sizeof(wchar_t) + 1, L'\0');
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, wide.c_str(), &value[0], &size, WINHTTP_NO_HEADER_INDEX)) return {};
    value.resize(size / sizeof(wchar_t));
    return narrow(value);
}

std::optional<std::int64_t> length_of(HINTERNET request) {
    const std::string text = header_of(request, "Content-Length");
    if (text.empty() || text.size() > 18 || !std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    return std::stoll(text);
}

std::string read_block(HINTERNET request) {
    std::string block(block_size, '\0');
    DWORD got = 0;
    if (!WinHttpReadData(request, &block[0], static_cast<DWORD>(block.size()), &got)) fail("the answer broke off");
    block.resize(got);
    return block;
}

/// Runs `call` in a thread of its own and gives up after `seconds`. The limits of WinHTTP count each wait for data; they do not
/// cover a name lookup that hangs or a server that sends one byte now and then. This does. A thread that was given up ends by itself
/// at its own next limit, and frees what it opened.
template <typename T>
T bounded(std::function<T()> call, double seconds) {
    struct Box {
        std::mutex m;
        std::condition_variable done;
        bool finished = false;
        std::optional<T> value;
        std::exception_ptr error;
    };
    auto box = std::make_shared<Box>();
    auto run = [box, call = std::move(call)]() mutable {
        std::optional<T> value;
        std::exception_ptr error;
        try {
            value.emplace(call());
        } catch (...) {  // the edge of a thread: everything is handed to the caller, nothing escapes
            error = std::current_exception();
        }
        std::lock_guard<std::mutex> lock(box->m);
        box->value = std::move(value);
        box->error = error;
        box->finished = true;
        box->done.notify_all();
    };
    try {
        std::thread(run).detach();
    } catch (const std::system_error&) {
        run();  // no new thread possible: wait for the limits of WinHTTP alone
    }
    std::unique_lock<std::mutex> lock(box->m);
    if (!box->done.wait_for(lock, std::chrono::duration<double>(seconds), [&] { return box->finished; }))
        throw NetworkError("Timeout");
    if (box->error) std::rethrow_exception(box->error);
    return std::move(*box->value);
}

}  // namespace

// --- Stream ---

Stream::~Stream() {
    if (request_ != nullptr) WinHttpCloseHandle(static_cast<HINTERNET>(request_));
    if (connect_ != nullptr) WinHttpCloseHandle(static_cast<HINTERNET>(connect_));
}

std::string Stream::header(const char* name) const { return header_of(static_cast<HINTERNET>(request_), name); }
std::optional<std::int64_t> Stream::content_length() const { return length_of(static_cast<HINTERNET>(request_)); }
std::string Stream::next_block() { return read_block(static_cast<HINTERNET>(request_)); }

// --- Http ---

Http::Http(const std::string& proxy, const std::filesystem::path& ca_file) : shared_(std::make_shared<HttpShared>()) {
    shared_->direct = open_session(WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS);
    if (proxy == "system") {
        shared_->proxied = open_session(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS);
        if (shared_->proxied == nullptr)  // before Windows 8.1
            shared_->proxied = open_session(WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS);
    } else if (!proxy.empty()) {
        std::string name = proxy;
        while (!name.empty() && name.back() == '/') name.pop_back();
        const std::wstring wide = widen(name);
        shared_->proxied = open_session(WINHTTP_ACCESS_TYPE_NAMED_PROXY, wide.c_str(), L"<local>;localhost;127.0.0.1;[::1]");
    } else {
        shared_->proxied = shared_->direct;
    }
    if (shared_->direct == nullptr || shared_->proxied == nullptr) throw SDKError("WinHTTP is not available");
    if (!ca_file.empty()) {
        std::ifstream in(ca_file, std::ios::binary);
        std::stringstream text;
        text << in.rdbuf();
        if (!in) throw SDKError("ca_file is not a readable file with certificates");
        shared_->extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
        const std::string pem = text.str();
        int count = 0;
        for (std::size_t at = 0; (at = pem.find("-----BEGIN CERTIFICATE-----", at)) != std::string::npos;) {
            const auto end = pem.find("-----END CERTIFICATE-----", at);
            if (end == std::string::npos) break;
            const std::string one = pem.substr(at, end + 25 - at);
            DWORD size = 0;
            if (CryptStringToBinaryA(one.c_str(), static_cast<DWORD>(one.size()), CRYPT_STRING_BASE64HEADER, nullptr, &size, nullptr, nullptr)) {
                std::string der(size, '\0');
                if (CryptStringToBinaryA(one.c_str(), static_cast<DWORD>(one.size()), CRYPT_STRING_BASE64HEADER,
                                         reinterpret_cast<BYTE*>(&der[0]), &size, nullptr, nullptr) &&
                    CertAddEncodedCertificateToStore(shared_->extra, X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()), size,
                                                     CERT_STORE_ADD_ALWAYS, nullptr))
                    ++count;
            }
            at = end;
        }
        if (shared_->extra == nullptr || count == 0) throw SDKError("ca_file is not a readable file with certificates");
    }
}

Http::~Http() = default;

Reply Http::post(const std::string& url, const std::string& content_type, const std::string& body, std::size_t limit, double wait,
                 double total) {
    auto shared = shared_;
    const auto give_up = std::chrono::steady_clock::now() + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                                                 std::chrono::duration<double>(total));
    return bounded<Reply>(
        [shared, url, content_type, body, limit, wait, give_up]() {
            auto r = open_request(*shared, url, L"POST", {{"Content-Type", content_type}}, wait, wait);
            send(*r, body);
            Reply reply;
            reply.status = status_of(r->request);
            const auto expected = length_of(r->request);
            while (reply.body.size() <= limit) {
                const std::string block = read_block(r->request);
                if (block.empty()) break;
                reply.body += block;
                if (std::chrono::steady_clock::now() > give_up) throw NetworkError("Timeout");
            }
            if (reply.body.size() > limit) throw NetworkError("the answer is too large");
            if (expected && static_cast<std::int64_t>(reply.body.size()) < *expected) throw NetworkError("the answer was cut short");
            return reply;
        },
        total);
}

std::unique_ptr<Stream> Http::get(const std::string& url, const std::vector<std::pair<std::string, std::string>>& headers, double wait,
                                  double stall, double total) {
    auto shared = shared_;
    // A shared_ptr, so that a thread that was given up frees the answer when it ends.
    auto opened = bounded<std::shared_ptr<Stream>>(
        [shared, url, headers, wait, stall]() {
            auto r = open_request(*shared, url, L"GET", headers, wait, stall);
            send(*r, {});
            std::shared_ptr<Stream> s(new Stream());
            s->status_ = status_of(r->request);
            s->connect_ = r->connect;
            s->request_ = r->request;
            s->shared_ = shared;
            r->connect = r->request = nullptr;
            return s;
        },
        total);
    // Hand the handles over to a Stream of our own.
    std::unique_ptr<Stream> out(new Stream());
    out->status_ = opened->status_;
    out->connect_ = opened->connect_;
    out->request_ = opened->request_;
    out->shared_ = opened->shared_;
    opened->connect_ = opened->request_ = nullptr;
    return out;
}

}  // namespace wardfix::detail
