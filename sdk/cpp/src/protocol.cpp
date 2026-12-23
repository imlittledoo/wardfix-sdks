#include "protocol.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>

#include "wardfix/wardfix.hpp"

namespace wardfix::detail {

namespace {

constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

bool is_str(const Json* value) { return value != nullptr && value->is_string(); }
const std::string& str(const Json* value) { return value->get_ref<const std::string&>(); }
bool equals(const Json* value, std::string_view text) { return is_str(value) && str(value) == text; }

bool matches(std::string_view text, std::size_t low, std::size_t high, bool (*allowed)(char)) {
    if (text.size() < low || text.size() > high) return false;
    return std::all_of(text.begin(), text.end(), allowed);
}

bool ascii_alnum(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/// `raw` and `signature`: b64u, 1 to `limit` bytes and 64 bytes.
bool signed_pair(const Json* body, const Json* signature, std::size_t limit, Bytes& raw, Bytes& sig) {
    if (!b64u_decode(body, raw) || !b64u_decode(signature, sig)) return false;
    return !raw.empty() && raw.size() <= limit && sig.size() == 64;
}

std::string lower(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

/// The digits of a part of a version, without leading zeros; "0" for none.
std::vector<std::string> version_numbers(std::string_view version) {
    const auto cut = version.find_first_of("-+");
    if (cut != std::string_view::npos) version = version.substr(0, cut);
    std::vector<std::string> numbers;
    std::size_t start = 0;
    while (true) {
        const auto dot = version.find('.', start);
        const auto part = version.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start);
        std::size_t digits = 0;
        while (digits < part.size() && part[digits] >= '0' && part[digits] <= '9') ++digits;
        auto number = part.substr(0, digits);
        while (number.size() > 1 && number[0] == '0') number.remove_prefix(1);
        numbers.emplace_back(number.empty() ? "0" : std::string(number));
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    while (numbers.size() > 1 && numbers.back() == "0") numbers.pop_back();
    return numbers;
}

int compare_numbers(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
    return a.compare(b) < 0 ? -1 : a.compare(b) > 0 ? 1 : 0;
}

std::string remove_dot_segments(std::string path) {
    std::string out;
    while (!path.empty()) {
        if (path.rfind("../", 0) == 0) path.erase(0, 3);
        else if (path.rfind("./", 0) == 0) path.erase(0, 2);
        else if (path.rfind("/./", 0) == 0) path.replace(0, 3, "/");
        else if (path == "/.") path = "/";
        else if (path.rfind("/../", 0) == 0 || path == "/..") {
            path = path == "/.." ? "/" : path.substr(3);
            const auto slash = out.rfind('/');
            out.erase(slash == std::string::npos ? 0 : slash);
        } else if (path == "." || path == "..") path.clear();
        else {
            const auto next = path.find('/', path[0] == '/' ? 1 : 0);
            out += path.substr(0, next);
            path.erase(0, next == std::string::npos ? path.size() : next);
        }
    }
    return out;
}

}  // namespace

const Bytes* find_key(const Keys& keys, std::string_view kid) {
    for (const auto& [name, key] : keys)
        if (name == kid) return &key;
    return nullptr;
}

std::string b64u(std::string_view data) {
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    std::size_t i = 0;
    const auto at = [&](std::size_t k) { return static_cast<unsigned>(static_cast<unsigned char>(data[k])); };
    for (; i + 3 <= data.size(); i += 3) {
        const unsigned n = (at(i) << 16) | (at(i + 1) << 8) | at(i + 2);
        out += alphabet[(n >> 18) & 63];
        out += alphabet[(n >> 12) & 63];
        out += alphabet[(n >> 6) & 63];
        out += alphabet[n & 63];
    }
    if (data.size() - i == 1) {
        const unsigned n = at(i) << 16;
        out += alphabet[(n >> 18) & 63];
        out += alphabet[(n >> 12) & 63];
    } else if (data.size() - i == 2) {
        const unsigned n = (at(i) << 16) | (at(i + 1) << 8);
        out += alphabet[(n >> 18) & 63];
        out += alphabet[(n >> 12) & 63];
        out += alphabet[(n >> 6) & 63];
    }
    return out;
}

bool b64u_decode(std::string_view text, Bytes& out) {
    if (text.size() % 4 == 1) return false;
    Bytes result;
    result.reserve(text.size() * 3 / 4);
    unsigned buffer = 0;
    int bits = 0;
    for (const char c : text) {
        const int v = b64_value(c);
        if (v < 0) return false;
        buffer = (buffer << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            result.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    if (b64u(result) != text) return false;  // the bits left over in the last character must be 0
    out = std::move(result);
    return true;
}

bool b64u_decode(const Json* value, Bytes& out) { return is_str(value) && b64u_decode(str(value), out); }

Bytes lp(std::string_view data) {
    const auto n = static_cast<std::uint32_t>(data.size());
    Bytes out{static_cast<char>(n >> 24), static_cast<char>(n >> 16), static_cast<char>(n >> 8), static_cast<char>(n)};
    out.append(data.data(), data.size());
    return out;
}

Bytes u64(std::uint64_t n) {
    Bytes out(8, '\0');
    for (int i = 7; i >= 0; --i, n >>= 8) out[static_cast<std::size_t>(i)] = static_cast<char>(n & 0xFF);
    return out;
}

Bytes signed_message(std::string_view kind, std::string_view body) {
    return lp(std::string(proto) + "/" + std::string(kind)) + lp(body);
}

std::string key_id(std::string_view public_key) { return b64u(sha256(public_key)).substr(0, 16); }

Bytes compute_hwid(std::string_view app_id, std::string_view raw_fingerprint) {
    return sha256(lp(std::string(proto) + "/hwid") + lp(app_id) + lp(raw_fingerprint));
}

// --- texts ---

bool valid_version(std::string_view text) {
    return matches(text, 1, 32, [](char c) { return ascii_alnum(c) || c == '.' || c == '+' || c == '-'; });
}
bool valid_version(const Json* value) { return is_str(value) && valid_version(str(value)); }

bool valid_platform(std::string_view text) {
    return matches(text, 1, 32, [](char c) { return ascii_alnum(c) || c == '.' || c == '_' || c == '-'; });
}

bool valid_notice_id(const Json* value) {
    return is_str(value) && matches(str(value), 26, 26, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'); });
}

bool valid_sha256(const Json* value) {
    return is_str(value) && matches(str(value), 64, 64, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

bool version_older(std::string_view a, std::string_view b) {
    const auto x = version_numbers(a), y = version_numbers(b);
    for (std::size_t i = 0; i < x.size() && i < y.size(); ++i) {
        const int c = compare_numbers(x[i], y[i]);
        if (c != 0) return c < 0;
    }
    return x.size() < y.size();
}

std::string newer_version(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return a.empty() ? b : a;
    return version_older(a, b) ? b : a;
}

bool safe_file_name(const Json& name) { return name.is_string() && safe_file_name(std::string_view(name.get_ref<const std::string&>())); }

bool safe_file_name(std::string_view name) {
    if (name.empty() || name.size() > 255) return false;
    std::size_t at = 0;
    char32_t c = 0, first = 0, last = 0;
    bool started = false;
    while (at < name.size()) {
        if (!next_char(name, at, c)) return false;  // not UTF-8, which includes half of a surrogate pair
        if (!started) first = c, started = true;
        last = c;
        const bool bad = c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' ||
                         c <= 0x1F || (c >= 0x7F && c <= 0x9F) || c == 0xAD || c == 0x61C || (c >= 0x200B && c <= 0x200F) ||
                         (c >= 0x2028 && c <= 0x202E) || (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF;
        if (bad) return false;
    }
    if (first == ' ' || first == '.' || last == ' ' || last == '.') return false;
    const std::string low = lower(name);
    const std::string stem = low.substr(0, low.find('.'));
    if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return false;
    if (stem.size() == 4 && (stem.rfind("com", 0) == 0 || stem.rfind("lpt", 0) == 0) && stem[3] >= '0' && stem[3] <= '9') return false;
    return true;
}

// --- addresses ---

UrlParts split_url(std::string_view url) {
    UrlParts parts;
    std::string_view rest = url;
    const auto colon = url.find(':');
    if (colon != std::string_view::npos && colon > 0 && std::isalpha(static_cast<unsigned char>(url[0]))) {
        const auto scheme = url.substr(0, colon);
        if (std::all_of(scheme.begin(), scheme.end(), [](char c) { return ascii_alnum(c) || c == '+' || c == '-' || c == '.'; })) {
            parts.scheme = lower(scheme);
            rest = url.substr(colon + 1);
        }
    }
    if (rest.substr(0, 2) == "//") {
        rest.remove_prefix(2);
        const auto end = rest.find_first_of("/?#");
        parts.netloc = std::string(rest.substr(0, end));
        rest = end == std::string_view::npos ? std::string_view() : rest.substr(end);
    }
    parts.rest = std::string(rest);
    const auto at = parts.netloc.rfind('@');
    const std::string hostinfo = at == std::string::npos ? parts.netloc : parts.netloc.substr(at + 1);
    std::string host, port;
    const bool open = parts.netloc.find('[') != std::string::npos, close = parts.netloc.find(']') != std::string::npos;
    if (open != close) parts.port_bad = true;  // Python: "Invalid IPv6 URL"
    if (hostinfo.find('[') != std::string::npos) {
        const auto start = hostinfo.find('[') + 1;
        const auto end = hostinfo.find(']', start);
        host = hostinfo.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (end != std::string::npos) {
            const auto after = hostinfo.substr(end + 1);
            const auto c = after.find(':');
            if (c != std::string::npos) port = after.substr(c + 1);
        }
    } else {
        const auto c = hostinfo.find(':');
        host = hostinfo.substr(0, c);
        if (c != std::string::npos) port = hostinfo.substr(c + 1);
    }
    parts.hostname = lower(host);
    if (!port.empty()) {
        if (port.size() > 5 || !std::all_of(port.begin(), port.end(), [](char c) { return c >= '0' && c <= '9'; })) {
            parts.port_bad = true;
        } else {
            parts.port = std::stol(port);
            if (parts.port > 65535) parts.port_bad = true;
        }
    }
    return parts;
}

bool is_local_host(std::string_view host) { return host == "localhost" || host == "127.0.0.1" || host == "::1"; }

std::pair<std::string, bool> download_address(const std::string& server_url, const Json& url) {
    if (url.is_string()) {
        const auto& text = url.get_ref<const std::string&>();
        const std::string prefix = "/api/v1/download/";
        if (text.rfind(prefix, 0) == 0 &&
            matches(std::string_view(text).substr(prefix.size()), 1, 300, [](char c) { return ascii_alnum(c) || c == '.' || c == '_' || c == '-'; }))
            return {server_url + text, true};
        return {external_address(server_url, text), false};
    }
    throw UpdateError("BAD_LINK");
}

std::string external_address(const std::string& server_url, std::string_view url) {
    const bool printable = std::all_of(url.begin(), url.end(), [](char c) { return c >= '!' && c <= '~'; });
    if (url.empty() || url.size() > 4096 || !printable || url.find('\\') != std::string_view::npos) throw UpdateError("BAD_LINK");
    const auto parts = split_url(url), server = split_url(server_url);
    const bool local = parts.scheme == "http" && server.scheme == "http" && is_local_host(parts.hostname) && is_local_host(server.hostname);
    if (!(parts.scheme == "https" || local) || parts.hostname.empty() || parts.netloc.find('@') != std::string::npos || parts.port_bad ||
        parts.port == 0)
        throw UpdateError("BAD_LINK");
    return std::string(url);
}

std::string join_url(const std::string& base, const std::string& reference) {
    if (reference.empty()) return base;
    const auto b = split_url(base), r = split_url(reference);
    if (!r.scheme.empty()) return reference;
    const std::string origin = b.scheme + "://" + b.netloc;
    if (reference.rfind("//", 0) == 0) return b.scheme + ":" + reference;
    const auto query_at = b.rest.find_first_of("?#");
    const std::string base_path = b.rest.substr(0, query_at);
    if (reference[0] == '/') {
        const auto q = reference.find_first_of("?#");
        return origin + remove_dot_segments(reference.substr(0, q)) + (q == std::string::npos ? "" : reference.substr(q));
    }
    if (reference[0] == '?') return origin + base_path + reference;
    if (reference[0] == '#') return origin + b.rest.substr(0, b.rest.find('#')) + reference;
    const auto slash = base_path.rfind('/');
    const std::string merged = (slash == std::string::npos ? std::string("/") : base_path.substr(0, slash + 1)) + reference;
    const auto q = merged.find_first_of("?#");
    return origin + remove_dot_segments(merged.substr(0, q)) + (q == std::string::npos ? "" : merged.substr(q));
}

// --- handshake and calls ---

Handshake finish_handshake(std::string_view content, const Keys& keys, std::string_view owner_id, std::string_view app_id,
                           std::string_view version, std::string_view hwid, std::string_view client_private,
                           std::string_view client_nonce) {
    const auto envelope = parse_object(content);
    Bytes body, sig;
    if (!envelope) throw IntegrityError("malformed init response");
    const Json* kid = field(*envelope, "kid");
    const Json* v = field(*envelope, "v");
    if (kid == nullptr || !b64u_decode(field(*envelope, "body"), body) || !b64u_decode(field(*envelope, "sig"), sig) || !is_int(v, 1, 1))
        throw IntegrityError("malformed init response");
    const Bytes* pub = is_str(kid) ? find_key(keys, str(kid)) : nullptr;
    if (pub == nullptr) throw IntegrityError("init response signed with an unknown key");
    if (!ed25519_verify(*pub, sig, lp(std::string(proto) + "/init-resp") + lp(client_nonce) + lp(body)))
        throw IntegrityError("invalid init signature");
    auto data = parse_object(body);
    if (!data) throw IntegrityError("malformed init body");
    Handshake out;
    const Json* ok = field(*data, "ok");
    if (ok == nullptr || !ok->is_boolean() || !ok->get<bool>()) {
        out.body = std::move(*data);
        return out;
    }
    Session s;
    Bytes server_pub, server_nonce;
    const Json* app = field(*data, "app");
    if (!b64u_decode(field(*data, "session_id"), s.id) || !b64u_decode(field(*data, "server_pub"), server_pub) ||
        !b64u_decode(field(*data, "server_nonce"), server_nonce) || s.id.size() != 32 || server_pub.size() != 32 ||
        server_nonce.size() != 32 || app == nullptr || !app->is_object())
        throw IntegrityError("malformed init body");
    Bytes shared = x25519_shared(client_private, server_pub);
    if (shared == Bytes(32, '\0')) throw IntegrityError("invalid server key");
    const Bytes client_pub = x25519_public(client_private);
    const Bytes th = sha256(lp(std::string(proto) + "/init") + lp(owner_id) + lp(app_id) + lp(version) + lp(hwid) + lp(client_pub) +
                            lp(client_nonce) + lp(server_pub) + lp(server_nonce) + lp(s.id));
    Bytes okm = hkdf_sha256(shared, Bytes(client_nonce) + server_nonce, std::string(proto) + "/keys" + th, 64);
    wipe(shared);
    s.k_c2s = okm.substr(0, 32);
    s.k_s2c = okm.substr(32, 32);
    wipe(okm);
    s.pub = *pub;
    out.session = std::move(s);
    out.body = std::move(*data);
    return out;
}

Bytes encode_request(std::string_view k_c2s, std::string_view session_id, std::uint64_t counter, std::string_view plain) {
    const Bytes c = u64(counter);
    const Bytes nonce = Bytes(4, '\0') + c;
    const Bytes aad = "\x01" + Bytes(session_id) + c;
    return aad + chacha20poly1305_seal(k_c2s, nonce, plain, aad);
}

Bytes decode_response(std::string_view frame, std::string_view k_s2c, std::string_view public_key, std::string_view session_id,
                      std::uint64_t counter) {
    if (frame.size() < 1 + 8 + 16 + 64 || frame[0] != '\x01') throw IntegrityError("malformed response frame");
    const auto c = frame.substr(1, 8);
    if (c != u64(counter)) throw IntegrityError("response counter mismatch");
    const auto ct = frame.substr(9, frame.size() - 9 - 64), sig = frame.substr(frame.size() - 64);
    if (!ed25519_verify(public_key, sig, lp(std::string(proto) + "/rpc-resp") + Bytes(session_id) + Bytes(c) + Bytes(ct)))
        throw IntegrityError("invalid response signature");
    Bytes plain;
    if (!chacha20poly1305_open(k_s2c, Bytes(4, '\0') + Bytes(c), ct, "\x02" + Bytes(session_id) + Bytes(c), plain))
        throw IntegrityError("response decryption failed");
    return plain;
}

// --- releases ---

std::pair<Bytes, Json> follow_key_changes(const std::string& app_id, const Bytes& built_in, const Json& changes) {
    if (!changes.is_array() || changes.size() > max_key_changes) throw UpdateError("BAD_KEY_CHANGE");
    Bytes current = built_in;
    std::vector<Bytes> seen{built_in};
    Json used = Json::array();
    for (const auto& change : changes) {
        Bytes raw, signature, fresh;
        const Json* statement = field(change, "statement");
        const Json* sig = field(change, "signature");
        if (statement == nullptr || sig == nullptr || !signed_pair(statement, sig, max_signed, raw, signature))
            throw UpdateError("BAD_KEY_CHANGE");
        const auto data = parse_object(raw);
        if (!data) throw UpdateError("BAD_KEY_CHANGE");
        if (!equals(field(*data, "old_key_id"), key_id(current))) continue;  // from before this program was built, or of another key
        if (field(*data, "type") == nullptr || field(*data, "app_id") == nullptr || field(*data, "new_key_id") == nullptr ||
            !b64u_decode(field(*data, "new_public_key"), fresh))
            throw UpdateError("BAD_KEY_CHANGE");
        const bool genuine = ed25519_verify(current, signature, signed_message("release-key", raw)) &&
                             equals(field(*data, "type"), "wardfix/release-key/v1") && equals(field(*data, "app_id"), app_id) &&
                             fresh.size() == 32 && equals(field(*data, "new_key_id"), key_id(fresh)) &&
                             std::find(seen.begin(), seen.end(), fresh) == seen.end();
        if (!genuine) throw UpdateError("BAD_KEY_CHANGE");
        current = fresh;
        seen.push_back(fresh);
        used.push_back(Json{{"statement", *statement}, {"signature", *sig}});
    }
    return {current, used};
}

std::pair<Bytes, Json> current_release_key(const std::string& app_id, const Bytes& built_in, const Json& known, const Json& received) {
    if (built_in.empty()) throw UpdateError("NO_RELEASE_KEY");
    Bytes current;
    Json keep = known.is_array() ? known : Json::array();
    try {
        current = follow_key_changes(app_id, built_in, keep).first;
    } catch (const UpdateError&) {
        current = built_in;  // the file on the disk was damaged; the server sends the statements again
        keep = Json::array();
    }
    auto [last, fresh] = follow_key_changes(app_id, current, received);
    for (auto& entry : fresh) keep.push_back(std::move(entry));
    if (keep.size() > max_key_changes) keep.erase(keep.begin(), keep.begin() + static_cast<long>(keep.size() - max_key_changes));
    return {last, keep};
}

std::pair<std::string, Json> check_release(const Json& offer, const Bytes& release_key, const ReleaseContext& context) {
    if (!offer.is_object()) throw UpdateError("BAD_RELEASE");
    Bytes raw, signature;
    if (!signed_pair(field(offer, "manifest"), field(offer, "signature"), max_signed, raw, signature)) throw UpdateError("BAD_RELEASE");
    const std::string current_id = key_id(release_key);
    if (!equals(field(offer, "key_id"), current_id)) throw UpdateError("WRONG_KEY");
    if (!ed25519_verify(release_key, signature, signed_message("release", raw))) throw UpdateError("BAD_SIGNATURE");
    auto parsed = parse_object(raw);
    if (!parsed) throw UpdateError("BAD_RELEASE");
    const Json& m = *parsed;
    const auto text = [&](const char* name) { return is_str(field(m, name)); };
    const Json* channel = field(m, "channel");
    const Json* security = field(m, "security");
    const bool sound = equals(field(m, "type"), "wardfix/release/v1") && text("app_id") && text("key_id") && valid_version(field(m, "version")) &&
                       is_int(field(m, "sequence"), 1, max_sequence) && (equals(channel, "stable") || equals(channel, "beta")) &&
                       text("platform") && text("file_name") && is_int(field(m, "size"), 1, max_size) && valid_sha256(field(m, "sha256")) &&
                       security != nullptr && security->is_boolean() && is_int(field(m, "created_at"), 1, max_time) &&
                       is_int(field(m, "expires_at"), 1, max_time);
    if (!sound) throw UpdateError("BAD_RELEASE");
    const auto& version = str(field(m, "version"));
    const auto& platform = str(field(m, "platform"));
    if (str(field(m, "key_id")) != current_id) throw UpdateError("WRONG_KEY");
    if (str(field(m, "app_id")) != context.app_id) throw UpdateError("WRONG_PRODUCT");
    if (platform != context.platform && platform != "any") throw UpdateError("WRONG_PLATFORM");
    if (str(channel) == "beta" && context.channel != "beta") throw UpdateError("WRONG_CHANNEL");
    if (!equals(field(offer, "version"), version)) throw UpdateError("WRONG_VERSION");
    if (!safe_file_name(*field(m, "file_name"))) throw UpdateError("BAD_FILE_NAME");
    // Also when this version is installed already: an old answer may be hiding a newer release.
    if (field(m, "expires_at")->get<std::int64_t>() <= context.now) throw UpdateError("EXPIRED_MANIFEST");
    if (version == context.version) return {"current", m};
    // The version decides, against this program and against the newest version this computer ever installed. The signed number
    // decides only between equally old versions, and only when the number installed is known (SPEC.md section 10, rule 13).
    const std::string& floor = !context.installed_version.empty() && version_older(context.version, context.installed_version)
                                   ? context.installed_version
                                   : context.version;
    const auto sequence = field(m, "sequence")->get<std::int64_t>();
    if (version_older(version, floor) ||
        (!version_older(floor, version) && (context.highest_installed < 1 || sequence < context.highest_installed)))
        throw UpdateError("OLDER_VERSION");
    return {"update", m};
}

// --- offline pass ---

std::pair<std::string, std::optional<Json>> open_pass(const Json* answer, const Keys& keys, const std::string& app_id,
                                                      const std::string& hwid_hex) {
    if (answer == nullptr || !answer->is_object()) return {"no_pass", std::nullopt};
    Bytes raw, signature;
    if (!signed_pair(field(*answer, "pass"), field(*answer, "sig"), max_pass, raw, signature)) return {"malformed", std::nullopt};
    const Json* kid = field(*answer, "kid");
    const Bytes* key = is_str(kid) ? find_key(keys, str(kid)) : nullptr;
    if (key == nullptr) return {"unknown_key", std::nullopt};
    if (!ed25519_verify(*key, signature, signed_message("offline", raw))) return {"bad_signature", std::nullopt};
    auto doc = parse_object(raw);
    bool sound = doc.has_value();
    if (sound) {
        const Json& d = *doc;
        const Json* tiers = field(d, "tiers");
        sound = equals(field(d, "type"), "wardfix/offline/v1") && is_str(field(d, "app_id")) && is_str(field(d, "hwid")) &&
                is_str(field(d, "user")) && tiers != nullptr && tiers->is_array() && is_int(field(d, "issued_at"), 1, max_time) &&
                is_int(field(d, "valid_until"), 1, max_time);
        if (sound) {
            for (const auto& t : *tiers) {
                const Json* expires = field(t, "expires_at");
                if (!is_str(field(t, "name")) || !is_int(field(t, "level"), -2147483648LL, 2147483647LL) || expires == nullptr ||
                    !(expires->is_null() || is_int(expires, 0, max_time))) {
                    sound = false;
                    break;
                }
            }
        }
    }
    if (!sound) return {"malformed", std::nullopt};
    if (str(field(*doc, "app_id")) != app_id) return {"wrong_product", std::nullopt};
    if (str(field(*doc, "hwid")) != hwid_hex) return {"wrong_device", std::nullopt};
    return {"valid", std::move(doc)};
}

std::pair<std::string, std::int64_t> judge_pass(const Json& doc, std::int64_t now, std::optional<std::int64_t> latest_seen) {
    const auto issued = field(doc, "issued_at")->get<std::int64_t>();
    const auto until = field(doc, "valid_until")->get<std::int64_t>();
    if (now < std::max(issued, latest_seen.value_or(0)) - clock_tolerance) return {"clock_turned_back", 0};
    if (now >= until) return {"expired", 0};
    std::optional<std::int64_t> level;
    for (const auto& t : *field(doc, "tiers")) {
        const Json* expires = field(t, "expires_at");
        if (expires->is_null() || expires->get<std::int64_t>() > now) {
            const auto l = field(t, "level")->get<std::int64_t>();
            level = level ? std::max(*level, l) : l;
        }
    }
    return {"valid", level.value_or(0)};
}

// --- files ---

std::string file_problem(const std::filesystem::path& path, std::int64_t size, const std::string& sha256_hex) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return "WRONG_SIZE";
    Sha256 digest;
    std::int64_t seen = 0;
    std::string block(1 << 20, '\0');
    while (in) {
        in.read(&block[0], static_cast<std::streamsize>(block.size()));
        const auto got = in.gcount();
        if (got <= 0) break;
        seen += got;
        if (seen > size) break;
        digest.update(std::string_view(block.data(), static_cast<std::size_t>(got)));
    }
    if (in.bad()) return "WRONG_SIZE";
    if (seen != size) return "WRONG_SIZE";
    return hex(digest.finish()) == sha256_hex ? "" : "WRONG_HASH";
}

}  // namespace wardfix::detail
