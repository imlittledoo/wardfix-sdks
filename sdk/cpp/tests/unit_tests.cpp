// Unit tests of the C++ SDK: what the conformance check cannot see from outside ("[own test]" in sdk/SPEC.md), and the pure
// functions once more. A small program run by CTest; it prints each failed check and ends with status 1 if there was one.
// The network tests use a tiny HTTP server of their own on 127.0.0.1 with invented data.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "crypto.hpp"
#include "http.hpp"
#include "json.hpp"
#include "protocol.hpp"
#include "state.hpp"
#include "system.hpp"
#include "wardfix/wardfix.hpp"

using namespace wardfix;
using detail::Json;

namespace {

int failures = 0, checks = 0;

void check(bool ok, const std::string& what, int line) {
    ++checks;
    if (!ok) {
        ++failures;
        std::cout << "FAILED (line " << line << "): " << what << std::endl;
    }
}
#define CHECK(x) check((x), #x, __LINE__)

template <typename E, typename F>
bool throws(F f) {
    try {
        f();
    } catch (const E&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

template <typename F>
std::string error_text(F f) {
    try {
        f();
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

double seconds_of(const std::function<void()>& f) {
    const auto start = std::chrono::steady_clock::now();
    try {
        f();
    } catch (...) {
    }
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

/// A TCP server on 127.0.0.1 that hands each connection to `handler` in a thread of its own.
class FakeServer {
public:
    explicit FakeServer(std::function<void(SOCKET)> handler) : handler_(std::move(handler)) {
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        bind(listener_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        listen(listener_, 16);
        int size = sizeof a;
        getsockname(listener_, reinterpret_cast<sockaddr*>(&a), &size);
        port_ = ntohs(a.sin_port);
        thread_ = std::thread([this] {
            while (true) {
                SOCKET s = accept(listener_, nullptr, nullptr);
                if (s == INVALID_SOCKET) return;
                ++connections;
                std::thread([this, s] {
                    try {
                        handler_(s);
                    } catch (...) {
                    }
                    closesocket(s);
                }).detach();
            }
        });
    }
    ~FakeServer() {
        closesocket(listener_);
        thread_.join();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    std::string url(const std::string& path = "") const { return "http://127.0.0.1:" + std::to_string(port_) + path; }
    std::atomic<int> connections{0};

private:
    std::function<void(SOCKET)> handler_;
    SOCKET listener_;
    int port_ = 0;
    std::thread thread_;
};

/// Reads the request up to the end of its headers and its body (by Content-Length).
std::string read_request(SOCKET s) {
    std::string data;
    char buffer[4096];
    while (data.find("\r\n\r\n") == std::string::npos) {
        const int n = recv(s, buffer, sizeof buffer, 0);
        if (n <= 0) return data;
        data.append(buffer, static_cast<std::size_t>(n));
    }
    const auto end = data.find("\r\n\r\n") + 4;
    std::size_t length = 0;
    const auto at = data.find("Content-Length: ");
    if (at != std::string::npos && at < end) length = std::stoul(data.substr(at + 16));
    while (data.size() < end + length) {
        const int n = recv(s, buffer, sizeof buffer, 0);
        if (n <= 0) break;
        data.append(buffer, static_cast<std::size_t>(n));
    }
    return data;
}

void say(SOCKET s, const std::string& text) { send(s, text.data(), static_cast<int>(text.size()), 0); }

Config config_for(const std::string& url) {
    Config c;
    c.server_url = url;
    c.owner_id = std::string(26, 'a');
    c.app_id = std::string(26, 'b');
    c.public_keys = {{"k1", detail::b64u(std::string(32, '\x07'))}};
    return c;
}

Options quiet_options(double timeout = 1) {
    Options o;
    o.state_dir = std::filesystem::path();  // memory only
    o.fingerprint = "unit-test-device";
    o.client_hash = std::string();
    o.heartbeat_interval = std::chrono::milliseconds(0);
    o.timeout = std::chrono::milliseconds(static_cast<long long>(timeout * 1000));
    o.on_log = [](const std::string&) {};
    return o;
}

std::filesystem::path temp_folder(const std::string& name) {
    const auto folder = std::filesystem::temp_directory_path() / detail::widen("wardfix-cpp-test-" + name + "-" + detail::random_hex(6));
    std::filesystem::create_directories(folder);
    return folder;
}

// --- the pure functions ---

void test_encodings() {
    detail::Bytes out;
    CHECK(detail::b64u_decode("", out) && out.empty());
    CHECK(detail::b64u_decode("AQID", out) && out == std::string("\x01\x02\x03"));
    CHECK(!detail::b64u_decode("AQI=", out));
    CHECK(!detail::b64u_decode("AQ+D", out));
    CHECK(!detail::b64u_decode("AQ D", out));
    CHECK(!detail::b64u_decode("A", out));
    CHECK(!detail::b64u_decode("AR", out));  // bits left over that are not 0
    CHECK(detail::b64u(std::string("\xff\xfe", 2)) == "__4");
    CHECK(detail::lp("ab") == std::string("\0\0\0\x02" "ab", 6));
    CHECK(detail::u64(0x0102030405060708ULL) == "\x01\x02\x03\x04\x05\x06\x07\x08");
}

void test_versions_and_names() {
    CHECK(detail::version_older("1.0.0", "1.0.1"));
    CHECK(!detail::version_older("1.0.0", "1.0"));
    CHECK(!detail::version_older("1.0", "1.0.0"));
    CHECK(!detail::version_older("1.2.0-rc1", "1.2.0"));
    CHECK(detail::version_older("99999999999999999999999999999998", "99999999999999999999999999999999"));
    CHECK(detail::version_older("1.9", "1.10"));
    CHECK(detail::newer_version("", "1.0") == "1.0");
    CHECK(detail::newer_version("2.0", "1.0") == "2.0");
    CHECK(detail::safe_file_name(std::string_view("setup.exe")));
    CHECK(!detail::safe_file_name(std::string_view("..\\setup.exe")));
    CHECK(!detail::safe_file_name(std::string_view("CON.txt")));
    CHECK(!detail::safe_file_name(std::string_view("lpt9")));
    CHECK(detail::safe_file_name(std::string_view("lpt10")));
    CHECK(!detail::safe_file_name(std::string_view("setup.exe ")));
    CHECK(!detail::safe_file_name(std::string_view("a\xe2\x80\xaext.exe")));  // U+202E turns the text around
    CHECK(!detail::safe_file_name(std::string_view("\xed\xa0\x80.exe")));     // half of a surrogate pair, as UTF-8
    CHECK(!detail::safe_file_name(std::string_view("\xff.exe")));             // not UTF-8 at all
    CHECK(detail::safe_file_name(std::string_view("Gr\xc3\xb6\xc3\x9f" "e.exe")));
    CHECK(!detail::valid_version(std::string_view("1.0 beta")));
    CHECK(detail::valid_version(std::string_view("1.0.0+build-7")));
}

void test_addresses() {
    const std::string server = "https://license.example.com";
    CHECK(detail::download_address(server, Json("/api/v1/download/abc.def")).second);
    CHECK(throws<UpdateError>([&] { detail::download_address(server, Json("/api/v1/download/../x")); }));
    CHECK(throws<UpdateError>([&] { detail::download_address(server, Json("http://files.example.com/x")); }));
    CHECK(throws<UpdateError>([&] { detail::download_address(server, Json("https://u:p@files.example.com/x")); }));
    CHECK(throws<UpdateError>([&] { detail::download_address(server, Json("https://files.example.com:0/x")); }));
    CHECK(throws<UpdateError>([&] { detail::download_address(server, Json(5)); }));
    CHECK(!detail::download_address(server, Json("https://files.example.com/x")).second);
    CHECK(detail::join_url("https://a.example/b/c?q", "/d") == "https://a.example/d");
    CHECK(detail::join_url("https://a.example/b/c", "d/../e") == "https://a.example/b/e");
    CHECK(detail::join_url("https://a.example/b/c", "https://other.example/x") == "https://other.example/x");
    CHECK(detail::join_url("https://a.example/b/c", "//other.example/x") == "https://other.example/x");
}

void test_json() {
    CHECK(!detail::parse_object(std::string(100000, '[')));                        // deep: an error, not the end of the process
    CHECK(!detail::parse_object("{\"a\":\"\xff\"}"));                               // not UTF-8
    CHECK(!detail::parse_object("\xef\xbb\xbf{}"));                                  // a byte order mark
    CHECK(!detail::parse_object("[]"));                                              // not an object
    const auto o = detail::parse_object("{\"a\":5.0,\"b\":true,\"c\":\"5\",\"d\":5}");
    CHECK(o.has_value());
    if (o) {
        CHECK(!detail::is_int(detail::field(*o, "a"), 0, 10));
        CHECK(!detail::is_int(detail::field(*o, "b"), 0, 10));
        CHECK(!detail::is_int(detail::field(*o, "c"), 0, 10));
        CHECK(detail::is_int(detail::field(*o, "d"), 0, 10));
    }
    CHECK(throws<SDKError>([] { detail::dump(Json(std::string("\xff"))); }));
    const Json shown("a\x01" "b\tc\xe2\x80\xae" "d");
    CHECK(detail::plain(&shown) == "ab\tcd");
}

void test_crypto() {
    // RFC 8439 section 2.8.2
    detail::Bytes key, nonce, aad, plain;
    detail::unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key);
    detail::unhex("070000004041424344454647", nonce);
    detail::unhex("50515253c0c1c2c3c4c5c6c7", aad);
    const std::string text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const auto sealed = detail::chacha20poly1305_seal(key, nonce, text, aad);
    CHECK(detail::hex(sealed.substr(sealed.size() - 16)) == "1ae10b594f09e26a7e902ecbd0600691");
    CHECK(detail::chacha20poly1305_open(key, nonce, sealed, aad, plain) && plain == text);
    auto broken = sealed;
    broken[3] ^= 1;
    CHECK(!detail::chacha20poly1305_open(key, nonce, broken, aad, plain));
    // RFC 4231 test case 2
    CHECK(detail::hex(detail::hmac_sha256("Jefe", "what do ya want for nothing?")) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    // RFC 5869 test case 1
    detail::Bytes ikm, salt, info;
    detail::unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm);
    detail::unhex("000102030405060708090a0b0c", salt);
    detail::unhex("f0f1f2f3f4f5f6f7f8f9", info);
    CHECK(detail::hex(detail::hkdf_sha256(ikm, salt, info, 42)) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    // A signature whose second half is not below the group order is refused before the library sees it.
    CHECK(!detail::ed25519_verify(std::string(32, '\x01'), std::string(32, '\0') + std::string(32, '\xff'), "x"));
    CHECK(!detail::ed25519_verify(std::string(31, '\x01'), std::string(64, '\0'), "x"));
}

// --- settings ---

void test_settings() {
    const auto make = [](Config c, std::string version, Options o) { Client client(c, version, std::move(o)); };
    CHECK(throws<SDKError>([&] { make(config_for("http://127.0.0.1:9"), "1.0 beta", quiet_options()); }));   // [own test] version
    CHECK(throws<SDKError>([&] { make(config_for("http://127.0.0.1:9"), std::string(33, '1'), quiet_options()); }));
    CHECK(throws<SDKError>([&] { make(config_for("http://license.example.com"), "1.0.0", quiet_options()); }));
    CHECK(throws<SDKError>([&] { make(config_for("ftp://127.0.0.1"), "1.0.0", quiet_options()); }));
    CHECK(!throws<SDKError>([&] { make(config_for("http://localhost:9"), "1.0.0", quiet_options()); }));
    CHECK(!throws<SDKError>([&] { make(config_for("https://license.example.com"), "1.0.0", quiet_options()); }));
    auto bad_key = config_for("https://license.example.com");
    bad_key.public_keys[0].key = "short";
    CHECK(throws<SDKError>([&] { make(bad_key, "1.0.0", quiet_options()); }));
    auto bad_release = config_for("https://license.example.com");
    bad_release.release_public_key = detail::b64u("16 bytes only...");
    CHECK(throws<SDKError>([&] { make(bad_release, "1.0.0", quiet_options()); }));
    auto beta = quiet_options();
    beta.channel = "nightly";
    CHECK(throws<SDKError>([&] { make(config_for("https://license.example.com"), "1.0.0", beta); }));
    CHECK(throws<SDKError>([] { Config::from_json("[]"); }));
    const auto parsed = Config::from_json(
        "{\"server_url\":\"https://x.example\",\"owner_id\":\"o\",\"app_id\":\"a\",\"protocol\":1,\"public_keys\":[{\"kid\":\"k\",\"key\":\"AA\"}]}");
    CHECK(parsed.server_url == "https://x.example" && parsed.public_keys.size() == 1 && parsed.channel == "stable");
    // The device ID is the same one the other SDKs build: the parts of SPEC.md section 4.
    const auto raw = detail::raw_fingerprint();
    CHECK(raw.rfind("guid:", 0) == 0 || raw.rfind("vol:", 0) == 0 || raw.rfind("node:", 0) == 0);
}

// --- the network ---

void test_network() {
    detail::Http http("", {});
    const auto answer = [](const std::string& status, const std::string& headers, const std::string& body) {
        return [=](SOCKET s) {
            read_request(s);
            say(s, "HTTP/1.1 " + status + "\r\n" + headers + "Connection: close\r\n\r\n" + body);
        };
    };
    {
        FakeServer server(answer("200 OK", "Content-Length: 5\r\n", "hello"));
        const auto reply = http.post(server.url("/api/v1/init"), "application/json", "{}", 100, 2, 6);
        CHECK(reply.status == 200 && reply.body == "hello");
    }
    {  // [own test] an answer shorter than its Content-Length
        FakeServer server(answer("200 OK", "Content-Length: 50\r\n", "hello"));
        CHECK(throws<NetworkError>([&] { http.post(server.url("/x"), "application/json", "{}", 100, 2, 6); }));
    }
    {  // larger than allowed: stop reading there
        FakeServer server(answer("200 OK", "", std::string(5000, 'x')));
        CHECK(throws<NetworkError>([&] { http.post(server.url("/x"), "application/json", "{}", 1000, 2, 6); }));
    }
    {  // a redirect is handed back, not followed
        std::atomic<int> requests{0};
        FakeServer other([&](SOCKET s) {
            ++requests;
            read_request(s);
        });
        FakeServer server(answer("307 Temporary Redirect", "Location: " + other.url("/x") + "\r\nContent-Length: 0\r\n", ""));
        CHECK(http.post(server.url("/x"), "application/json", "{}", 100, 2, 6).status == 307);
        CHECK(requests == 0);
        Client client(config_for(server.url()), "1.0.0", quiet_options());
        CHECK(throws<NetworkError>([&] { client.license("ABCD-EFGH"); }));
        CHECK(requests == 0);
    }
    {  // silent: the time limit for one wait. WinHTTP keeps it only roughly (about 2.5 s late), so the whole call has a hard limit too
        FakeServer server([](SOCKET s) {
            read_request(s);
            std::this_thread::sleep_for(std::chrono::seconds(12));
        });
        const double loose = seconds_of([&] { http.post(server.url("/x"), "application/json", "{}", 100, 1, 30); });
        CHECK(loose < 5);
        const double hard = seconds_of([&] { http.post(server.url("/x"), "application/json", "{}", 100, 1, 1.2); });
        CHECK(hard < 1.8);
    }
    {  // one byte now and then: the limit for the whole call, from a second thread
        FakeServer server([](SOCKET s) {
            read_request(s);
            say(s, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
            for (int i = 0; i < 40; ++i) {
                say(s, "x");
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        });
        bool network = false;
        const double took = seconds_of([&] {
            try {
                http.post(server.url("/x"), "application/json", "{}", 4000, 1, 1.5);
            } catch (const NetworkError&) {
                network = true;
            }
        });
        CHECK(network);
        CHECK(took < 2.5);
    }
    {  // [own test] errors never say the address: a download address is a private link
        FakeServer server([](SOCKET) {});  // closes at once
        const std::string text = error_text([&] { http.get(server.url("/api/v1/download/SECRET-LINK-123"), {}, 1, 1, 3); });
        CHECK(!text.empty());
        CHECK(text.find("SECRET") == std::string::npos);
        CHECK(text.find("127.0.0.1") == std::string::npos);
    }
    {  // [own test] a sign-in that hangs: close() waits a few seconds at most, and the call ends with an error
        FakeServer server([](SOCKET s) {
            read_request(s);
            std::this_thread::sleep_for(std::chrono::seconds(12));
        });
        auto client = std::make_unique<Client>(config_for(server.url()), "1.0.0", quiet_options(10));
        std::atomic<bool> ended{false};
        std::thread call([&] {
            try {
                client->license("ABCD-EFGH");
            } catch (...) {
            }
            ended = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const double took = seconds_of([&] { client->close(); });
        CHECK(took < 8);
        call.join();
        CHECK(ended);
    }
    {  // a whole call never lasts longer than 3 x the limit, also when the server holds every byte back
        FakeServer server([](SOCKET s) {
            read_request(s);
            say(s, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
            for (int i = 0; i < 100; ++i) {
                say(s, "x");
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
            }
        });
        Client client(config_for(server.url()), "1.0.0", quiet_options(1));
        bool network = false;
        const double took = seconds_of([&] {
            try {
                client.license("ABCD-EFGH");
            } catch (const NetworkError& e) {
                network = e.offline() == "no_pass";
            }
        });
        CHECK(network);
        CHECK(took < 4.5);
    }
}

// --- the disk ---

void test_state() {
    const auto folder = temp_folder("state");
    const std::string app = std::string(26, 'b'), hwid = std::string(64, 'c');
    {
        detail::State state(folder, app, hwid);  // started before the other copy installed anything
        CHECK(state.error().empty());
        detail::State second(folder, app, hwid);  // a second copy of the program
        second.change([](Json& d) { detail::mark_installed(d, 7, "1.0.1"); });
        CHECK(detail::field(*state.data(), "installed_sequence") == nullptr);
        // The first copy still believes in nothing installed. What it writes keeps the higher number and version [D.4].
        state.change([](Json& d) { d["latest_seen"] = 5; });
        state.change([](Json& d) { detail::mark_installed(d, 3, "0.9"); });
        detail::State third(folder, app, hwid);
        CHECK(detail::int_field(*third.data(), "installed_sequence", 0, 100) == 7);
        CHECK(detail::text_or_empty(*third.data(), "installed_version") == "1.0.1");
    }
    {  // a damaged file is like an empty one; fields of the wrong kind are ignored one by one
        const auto path = folder / detail::widen(app) / L"state.json";
        detail::write_file_atomically(path, "{\"format\":\"wardfix/state/v1\",\"app_id\":\"" + app + "\",\"hwid\":\"" + hwid +
                                                "\",\"latest_seen\":\"x\",\"installed_sequence\":9,\"installation\":7}");
        detail::State state(folder, app, hwid);
        CHECK(detail::int_field(*state.data(), "installed_sequence", 0, 100) == 9);
        CHECK(detail::field(*state.data(), "latest_seen") == nullptr);
        CHECK(detail::field(*state.data(), "installation") == nullptr);
        detail::write_file_atomically(path, "\x00\x01garbage");
        detail::State damaged(folder, app, hwid);
        CHECK(damaged.data()->empty());
        // another hwid: copied from another computer, so only key_changes count
        detail::write_file_atomically(path, "{\"format\":\"wardfix/state/v1\",\"app_id\":\"" + app +
                                                "\",\"hwid\":\"other\",\"installed_sequence\":9,\"key_changes\":[{\"statement\":\"a\",\"signature\":\"b\"}]}");
        detail::State copied(folder, app, hwid);
        CHECK(detail::field(*copied.data(), "installed_sequence") == nullptr);
        CHECK(detail::field(*copied.data(), "key_changes") != nullptr);
    }
    {  // [D.3] no disk: never an error of a call
        const auto file = folder / L"a-file";
        detail::write_file_atomically(file, "not a folder");
        detail::State state(file, app, hwid);
        bool threw = false;
        try {
            state.change([](Json& d) { d["latest_seen"] = 5; });
        } catch (...) {
            threw = true;
        }
        CHECK(!threw);
        CHECK(!state.error().empty());
        CHECK(detail::int_field(*state.data(), "latest_seen", 0, 10) == 5);  // goes on from memory
    }
    {  // [own test] DOWNLOAD_BUSY: the lock is taken without waiting, and given back
        const auto lock_path = folder / L"wardfix-download.lock";
        auto first = std::make_unique<detail::FileLock>(lock_path, std::chrono::milliseconds(0));
        CHECK(first->held());
        detail::FileLock second(lock_path, std::chrono::milliseconds(0));
        CHECK(!second.held());
        first.reset();
        detail::FileLock third(lock_path, std::chrono::milliseconds(0));
        CHECK(third.held());
    }
    {  // file check reads from the disk
        const auto path = folder / L"file.bin";
        detail::write_file_atomically(path, "hello");
        const std::string sha = detail::hex(detail::sha256("hello"));
        CHECK(detail::file_problem(path, 5, sha).empty());
        CHECK(detail::file_problem(path, 4, sha) == "WRONG_SIZE");
        CHECK(detail::file_problem(path, 5, std::string(64, '0')) == "WRONG_HASH");
        CHECK(detail::file_problem(folder / L"missing", 5, sha) == "WRONG_SIZE");
    }
    std::error_code ignored;
    std::filesystem::remove_all(folder, ignored);
}

void test_offline_status_without_pass() {
    Client client(config_for("http://127.0.0.1:9"), "1.0.0", quiet_options());
    const auto status = client.offline_status();
    CHECK(!status.usable && status.reason == "no_pass" && status.seconds_left == 0);
    CHECK(!client.authenticated());
    CHECK(!client.user());
    CHECK(throws<SessionExpiredError>([&] { client.get_var("x"); }));
    CHECK(throws<SDKError>([&] {
        Update u;
        client.report_update(u, "maybe");
    }));
}

}  // namespace

/// `wardfix_tests --tls <https url> <ca file that signed its certificate> <another ca file>`: run by tests/tls_check.py, which starts a
/// TLS server on this computer. Checks that the program's own certificates are trusted, and that nothing else is.
int tls_check(const std::string& url, const std::string& right, const std::string& wrong) {
    const auto works = [&](const std::string& ca) {
        try {
            detail::Http http("", ca.empty() ? std::filesystem::path() : detail::path_of(ca));
            return http.post(url, "application/json", "{}", 100, 3, 9).status == 200;
        } catch (const NetworkError&) {
            return false;
        }
    };
    CHECK(works(right));
    CHECK(!works(""));
    CHECK(!works(wrong));
    CHECK(throws<SDKError>([] { detail::Http http("", detail::path_of("no-such-file.pem")); }));
    std::cout << checks - failures << " of " << checks << " TLS checks passed" << std::endl;
    return failures == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc == 5 && std::string(argv[1]) == "--tls") return tls_check(argv[2], argv[3], argv[4]);
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    test_encodings();
    test_versions_and_names();
    test_addresses();
    test_json();
    test_crypto();
    test_settings();
    test_state();
    test_offline_status_without_pass();
    test_network();
    WSACleanup();
    std::cout << checks - failures << " of " << checks << " checks passed" << std::endl;
    return failures == 0 ? 0 : 1;
}
