// The client of SPEC.md sections 6 to 13. It follows sdk/python/wardfix_sdk.py step by step; the comments say why, the SPEC says what.
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <thread>

#include "http.hpp"
#include "protocol.hpp"
#include "state.hpp"
#include "system.hpp"
#include "wardfix/wardfix.hpp"

namespace wardfix {

namespace detail {

/// The signed statement of a release and the private link. Only the SDK looks inside.
struct Offer {
    Json offer;
};

struct ErrorAccess {
    static void set_offline(NetworkError& e, std::string reason) { e.offline_ = std::move(reason); }
    static Json data(const AuthError& e) {
        auto parsed = parse_object(e.data_json_);
        return parsed ? *parsed : Json::object();
    }
    static void set_data(AuthError& e, const Json& data) { e.data_json_ = dump(data); }
    static bool& handled(AuthError& e) { return e.handled_; }
};

}  // namespace detail

using detail::Bytes;
using detail::field;
using detail::Json;

namespace {

constexpr std::size_t small_answer = 4 * 1024 * 1024;
constexpr std::size_t large_answer = 700u * 1024 * 1024;
constexpr double stall_seconds = 30;
constexpr double slowest = 16 * 1024;  // bytes a second a download must reach on average, after 10 minutes of grace

const std::set<std::string> rate_codes = {"RATE_LIMITED", "BLOCKED"};
// The server is there but gave no verdict. For the offline pass this is the same as not reaching it.
const std::set<std::string> no_verdict = {"BUSY", "INTERNAL_ERROR"};
// Refusals that say nothing about whether this customer may use the program: the offline pass stays.
const std::set<std::string> pass_stays = {"BUSY",          "INTERNAL_ERROR",  "RATE_LIMITED",   "MAINTENANCE",
                                          "UPDATE_REQUIRED", "SESSION_LIMIT", "LIMIT_REACHED",  "INVALID_PARAMS",
                                          "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED", "NOT_AUTHENTICATED"};
// These may be about a typing mistake. They count only when the same details were accepted before.
const std::set<std::string> may_be_a_typo = {"INVALID_CREDENTIALS", "BLOCKED",        "KEY_USED",           "KEY_EXPIRED",
                                             "KEY_REQUIRED",        "USERNAME_TAKEN", "REGISTRATION_CLOSED"};
const std::set<std::string> report_waits = {"BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "BLOCKED", "INSTALLATION_UNKNOWN", "MAINTENANCE"};

bool in(const std::set<std::string>& codes, const std::string& code) { return codes.count(code) > 0; }

std::string text_of(const Json* value, const std::string& otherwise = "") {
    if (value == nullptr || value->is_null()) return otherwise;
    if (value->is_string()) return value->get<std::string>();
    return detail::dump(*value);
}

std::string lower_ascii(std::string text) {
    for (auto& c : text)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return text;
}

std::string strip(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

/// "license.example.com" -> "https://license.example.com"; plain http only on this computer.
std::string server_url_of(std::string domain) {
    domain = strip(domain);
    while (!domain.empty() && domain.back() == '/') domain.pop_back();
    if (domain.find("://") != std::string::npos) return domain;
    const bool local = detail::is_local_host(detail::split_url("//" + domain).hostname);
    return (local ? "http://" : "https://") + domain;
}

/// Standard base64 with padding, as the server sends payloads.
bool base64_decode(const std::string& text, Bytes& out) {
    if (text.size() % 4 != 0) return false;
    Bytes result;
    unsigned buffer = 0;
    int bits = 0;
    std::size_t padding = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        int v = -1;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else if (c == '=' && i + 2 >= text.size()) {
            ++padding;
            continue;
        }
        if (v < 0 || padding > 0) return false;
        buffer = (buffer << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            result.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    if (padding > 2) return false;
    out = std::move(result);
    return true;
}

std::optional<std::int64_t> optional_int(const Json* value, std::int64_t low, std::int64_t high) {
    if (!detail::is_int(value, low, high)) return std::nullopt;
    return value->get<std::int64_t>();
}

/// The user of an answer, or nothing if it does not have the right shape.
std::optional<User> user_from(const Json* d) {
    if (d == nullptr || !d->is_object()) return std::nullopt;
    User user;
    const Json* name = field(*d, "username");
    const Json* level = field(*d, "level");
    const Json* tiers = field(*d, "tiers");
    if (name != nullptr && !name->is_string()) return std::nullopt;
    if (level != nullptr && !detail::is_int(level, -2147483648LL, 2147483647LL)) return std::nullopt;
    if (tiers != nullptr && !tiers->is_array()) return std::nullopt;
    user.username = name ? name->get<std::string>() : "";
    user.level = level ? static_cast<int>(level->get<std::int64_t>()) : 0;
    if (tiers != nullptr) {
        for (const auto& t : *tiers) {
            if (!t.is_object()) return std::nullopt;
            const Json* tl = field(t, "level");
            if (tl != nullptr && !detail::is_int(tl, -2147483648LL, 2147483647LL)) return std::nullopt;
            Tier tier;
            tier.name = detail::text_or_empty(t, "name");
            tier.level = tl ? static_cast<int>(tl->get<std::int64_t>()) : 0;
            tier.expires_at = optional_int(field(t, "expires_at"), INT64_MIN, INT64_MAX);
            const Json* active = field(t, "active");
            tier.active = active != nullptr && ((active->is_boolean() && active->get<bool>()) ||
                                                (active->is_number() && active->get<double>() != 0));
            user.tiers.push_back(std::move(tier));
        }
    }
    user.created_at = optional_int(field(*d, "created_at"), INT64_MIN, INT64_MAX);
    user.last_login = optional_int(field(*d, "last_login"), INT64_MIN, INT64_MAX);
    return user;
}

std::string code_of(const SDKError& error) {
    if (const auto* a = dynamic_cast<const AuthError*>(&error)) return a->code();
    if (const auto* u = dynamic_cast<const UpdateError*>(&error)) return u->code();
    return {};
}

Json value_json(const Value& v) {
    switch (v.kind()) {
        case Value::Kind::text: return v.text();
        case Value::Kind::integer: return v.integer();
        case Value::Kind::number: return v.number();
        case Value::Kind::boolean: return v.boolean();
    }
    return nullptr;
}

/// Removes what earlier updates left behind. Only names this SDK makes.
void tidy(const std::filesystem::path& folder, const std::string& keep) {
    std::error_code error;
    std::vector<std::filesystem::path> names;
    for (std::filesystem::directory_iterator it(folder, error), end; !error && it != end; it.increment(error)) names.push_back(it->path());
    for (const auto& path : names) {
        const std::string name = detail::utf8_of(path.filename());
        std::string stem = name;
        const bool part = name.size() > 5 && name.compare(name.size() - 5, 5, ".part") == 0;
        if (part) stem = name.substr(0, name.size() - 5);
        const auto dash = stem.find('-');
        const bool pattern = dash != std::string::npos && dash >= 1 && dash <= 10 && stem.size() == dash + 17 &&
                             std::all_of(stem.begin(), stem.begin() + static_cast<long>(dash), [](char c) { return c >= '0' && c <= '9'; }) &&
                             std::all_of(stem.begin() + static_cast<long>(dash) + 1, stem.end(),
                                         [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
        if (!pattern || stem == keep) continue;
        if (part) detail::delete_file(path);
        else std::filesystem::remove_all(path, error);
    }
}

}  // namespace

UpdateError::UpdateError(std::string code) : SDKError(code), code_(std::move(code)) {
    static const std::pair<const char*, const char*> messages[] = {
        {"NO_RELEASE_KEY", "This program was built without a release key, so it cannot check updates."},
        {"BAD_KEY_CHANGE", "A change of the release key is not genuine."},
        {"BAD_RELEASE", "The description of the update is damaged."},
        {"WRONG_KEY", "The update is not signed with the current release key."},
        {"BAD_SIGNATURE", "The signature of the update is not genuine."},
        {"WRONG_PRODUCT", "The update belongs to another product."},
        {"WRONG_PLATFORM", "The update is for another system."},
        {"WRONG_CHANNEL", "The update is from a channel this program does not follow."},
        {"WRONG_VERSION", "The update is not the version it claims to be."},
        {"BAD_FILE_NAME", "The file name of the update is not allowed."},
        {"EXPIRED_MANIFEST", "The signature of the update has run out. Check the date of this computer, or ask the maker of this program."},
        {"OLDER_VERSION", "The update is older than what is installed."},
        {"LOGIN_REQUIRED", "Sign in to download this update."},
        {"LICENSE_EXPIRED", "This update needs a running license."},
        {"BAD_LINK", "The download address is not allowed."},
        {"LINK_EXPIRED", "The download is not available any more. Check for updates again."},
        {"DOWNLOAD_BUSY", "Another copy of this program is downloading at the moment."},
        {"DOWNLOAD_TOO_SLOW", "The download was too slow and was stopped."},
        {"WRONG_SIZE", "The downloaded file has the wrong size. It was deleted."},
        {"WRONG_HASH", "The downloaded file is not the signed one. It was deleted."},
        {"DISK_FULL", "There is not enough free space for the update."},
        {"CANNOT_WRITE", "The update could not be saved."},
    };
    message_ = code_;
    for (const auto& [c, m] : messages)
        if (code_ == c) message_ = m;
}

const Tier* User::tier(const std::string& name) const noexcept {
    for (const auto& t : tiers)
        if (t.name == name) return &t;
    return nullptr;
}

// --- settings ---

Config Config::from_json(const std::string& text) {
    const auto parsed = detail::parse_object(text);
    if (!parsed) throw SDKError("the configuration must be a JSON object");
    const Json& c = *parsed;
    Config config;
    const auto text_field = [&](const char* name, std::string& out, bool needed) {
        const Json* v = field(c, name);
        if (v == nullptr || v->is_null()) {
            if (needed) throw SDKError("invalid config: server_url, owner_id, app_id and public_keys are required");
            return;
        }
        if (!v->is_string()) throw SDKError(std::string("invalid config: ") + name + " must be text");
        out = v->get<std::string>();
    };
    text_field("server_url", config.server_url, field(c, "domain") == nullptr);
    text_field("owner_id", config.owner_id, true);
    text_field("app_id", config.app_id, true);
    text_field("release_public_key", config.release_public_key, false);
    text_field("channel", config.channel, false);
    text_field("domain", config.domain, false);
    if (config.channel.empty()) config.channel = "stable";
    if (const Json* p = field(c, "protocol")) {
        if (!detail::is_int(p, INT64_MIN, INT64_MAX)) throw SDKError("unsupported protocol version");
        config.protocol = p->get<std::int64_t>();
    }
    const Json* keys = field(c, "public_keys");
    if (keys == nullptr || !keys->is_array()) throw SDKError("invalid config: server_url, owner_id, app_id and public_keys are required");
    for (const auto& k : *keys) {
        const Json* kid = field(k, "kid");
        const Json* key = field(k, "key");
        if (kid == nullptr || key == nullptr || !kid->is_string() || !key->is_string())
            throw SDKError("invalid config: public_keys must contain Ed25519 keys");
        config.public_keys.push_back({kid->get<std::string>(), key->get<std::string>()});
    }
    return config;
}

Config Config::from_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw SDKError("cannot read the configuration file");
    std::stringstream text;
    text << in.rdbuf();
    return from_json(text.str());
}

// --- the client ---

class Client::Impl : public std::enable_shared_from_this<Impl> {
public:
    Impl(const Config& config, const std::string& version, Options options);
    void start() {
        load_pass();
        notice_installed_update();
    }

    struct Creds {
        std::string kind, a, b;  // ("license", key, "") or ("login", username, password)
        ~Creds() {
            detail::wipe(a);
            detail::wipe(b);
        }
    };
    struct Beat {
        std::mutex m;
        std::condition_variable cv;
        bool stop = false;
        std::atomic<bool> ended{false};
        std::thread::id thread;
    };

    // settings
    std::string server_, owner_id_, app_id_, platform_, channel_, version_, client_hash_;
    detail::Keys keys_;
    Bytes release_key_, hwid_;
    std::string hwid_hex_;
    double timeout_ = 10, heartbeat_ = 60;
    std::function<void(const std::string&)> on_invalid_, on_log_;
    std::unique_ptr<detail::Http> http_;
    std::unique_ptr<detail::State> state_;

    // Everything below is changed only with lock_ held. What the getters read is changed with view_ held as well.
    std::recursive_timed_mutex lock_;
    mutable std::mutex view_;
    std::optional<detail::Session> sess_;  // the session somebody signs in with
    std::optional<detail::Session> side_;  // a session without sign-in, for updates and notices
    std::optional<Creds> creds_;
    bool creds_accepted_ = false;  // false: typed in while offline, so they may be wrong
    std::optional<std::string> typed_name_;
    std::optional<std::int64_t> server_time_, latest_seen_;
    std::optional<User> user_;
    bool offline_ = false;
    std::optional<Json> held_fix_;  // the security release named in a refused sign-in
    int notices_waiting_ = 0;
    std::optional<Latest> latest_;
    std::optional<Support> support_;
    std::optional<Json> pass_, pass_answer_;
    std::shared_ptr<Beat> beat_;

    void log(const std::string& line) {
        try {
            if (on_log_) on_log_(line);
            else std::fprintf(stderr, "wardfix: %s\n", line.c_str());
        } catch (...) {
        }
    }

    // --- view ---
    template <typename F>
    void view(F f) {
        std::lock_guard<std::mutex> g(view_);
        f();
    }
    void drop_sess() { view([&] { sess_.reset(); }); }
    void destroy() {
        view([&] {
            sess_.reset();
            user_.reset();
            offline_ = false;
        });
    }

    // --- transport ---
    detail::Reply post(const std::string& path, const std::string& data, const std::string& type, std::size_t limit = small_answer,
                       std::optional<double> total = std::nullopt) {
        return http_->post(server_ + path, type, data, limit, timeout_, total.value_or(3 * timeout_));
    }

    detail::Session handshake(bool update) {
        auto pair = detail::x25519_new();
        const Bytes nonce = detail::random_bytes(32);
        Json kids = Json::array();
        for (const auto& k : keys_)
            if (kids.size() < 16) kids.push_back(k.first);
        Json request = {{"v", 1},
                        {"owner_id", owner_id_},
                        {"app_id", app_id_},
                        {"version", version_},
                        {"hwid", detail::b64u(hwid_)},
                        {"client_pub", detail::b64u(pair.public_key)},
                        {"client_nonce", detail::b64u(nonce)},
                        {"kids", kids}};
        if (update) request["update"] = true;
        detail::Handshake hs;
        try {
            const auto reply = post("/api/v1/init", detail::dump(request), "application/json");
            if (reply.status != 200) throw NetworkError("init failed with HTTP " + std::to_string(reply.status));
            hs = detail::finish_handshake(reply.body, keys_, owner_id_, app_id_, version_, hwid_, pair.private_key, nonce);
        } catch (...) {
            detail::wipe(pair.private_key);
            throw;
        }
        detail::wipe(pair.private_key);
        if (!hs.session) raise_for(hs.body);
        saw_server_time(field(hs.body, "server_time"));
        hs.session->opened = std::chrono::steady_clock::now();
        return *hs.session;
    }

    void open() {
        drop_sess();
        auto s = handshake(false);
        view([&] { sess_ = std::move(s); });
    }

    [[noreturn]] static void raise_for(const Json& data) {
        const std::string code = text_of(field(data, "code"), "ERROR");
        const std::string message = text_of(field(data, "message"));
        const Json* inner = field(data, "data");
        const Json extra = inner != nullptr && inner->is_object() ? *inner : data;
        if (in(rate_codes, code)) throw RateLimitedError(code, message, optional_int(field(extra, "retry_after"), 0, detail::max_time).value_or(0));
        if (code == "UPDATE_REQUIRED") throw UpdateRequiredError(message, text_of(field(extra, "download_url")));
        if (code == "MAINTENANCE") throw MaintenanceError(message);
        throw AuthError(code, message, detail::dump(extra));
    }

    // --- calls ---
    /// One call on `s`. SessionExpiredError and IntegrityError mean that this session must not be used again.
    Json exchange(detail::Session& s, const std::string& method, const Json& params, std::optional<double> total = std::nullopt) {
        s.counter += 1;
        const auto counter = s.counter;
        const Bytes frame = detail::encode_request(s.k_c2s, s.id, counter, detail::dump(Json{{"m", method}, {"p", params}}));
        const auto reply = method == "payload.get"
                               ? post("/api/v1/rpc", frame, "application/octet-stream", large_answer, std::max(600.0, 3 * timeout_))
                               : post("/api/v1/rpc", frame, "application/octet-stream", small_answer, total);
        if (reply.status == 401 || reply.status == 409) throw SessionExpiredError("session rejected (HTTP " + std::to_string(reply.status) + ")");
        if (reply.status == 400) throw IntegrityError("server rejected the request frame (tampered in transit?)");
        if (reply.status != 200) throw NetworkError("rpc failed with HTTP " + std::to_string(reply.status));
        const Bytes plain = detail::decode_response(reply.body, s.k_s2c, s.pub, s.id, counter);
        auto result = detail::parse_object(plain);
        if (!result || field(*result, "ok") == nullptr) throw IntegrityError("malformed response");
        return *result;
    }

    Json rpc_once(const std::string& method, const Json& params, std::optional<double> total = std::nullopt) {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        if (!sess_) throw SessionExpiredError("no session: nobody is signed in");
        try {
            return exchange(*sess_, method, params, total);
        } catch (const SessionExpiredError&) {
            destroy();
            throw;
        } catch (const IntegrityError&) {
            destroy();
            throw;
        }
    }

    Json data_of(const Json& result) {
        const Json* d = field(result, "data");
        Json data = d != nullptr && d->is_object() ? *d : Json::object();
        const Json* ok = field(result, "ok");
        if (ok == nullptr || !ok->is_boolean() || !ok->get<bool>()) {
            Json refusal = {{"data", data}};
            if (const Json* c = field(result, "code")) refusal["code"] = *c;
            if (const Json* m = field(result, "message")) refusal["message"] = *m;
            raise_for(refusal);
        }
        return data;
    }

    Json rpc(const std::string& method, const Json& params = Json::object(), bool retry = true) {
        Json result;
        {
            std::lock_guard<std::recursive_timed_mutex> lock(lock_);
            if (creds_ && sess_ && !sess_->signed_in) drop_sess();  // a sign-in did not come to an end in it: worth nothing here
            try {
                result = rpc_once(method, params);
            } catch (const SessionExpiredError&) {
                if (!retry || !creds_) throw;
                reauthenticate();
                result = rpc_once(method, params);
            }
        }
        return data_of(result);
    }

    void reauthenticate() {
        const Creds creds = *creds_;
        const bool typed = !creds_accepted_;
        drop_sess();
        if (!offline_) view([&] { user_.reset(); });
        Json params = creds.kind == "login" ? Json{{"username", creds.a}, {"password", creds.b}} : Json{{"key", creds.a}};
        try {
            sign_in(creds.kind, params, creds, typed);
        } catch (const NetworkError&) {
            throw;  // whoever was offline before still is: nothing new was learned
        } catch (const SDKError& e) {
            const auto code = code_of(e);
            if (!in(no_verdict, code) && code != "RATE_LIMITED") destroy();
            throw;
        }
    }

    /// One sign-in at the server. `typed`: a person just entered these details, so they may be wrong.
    void sign_in(const std::string& method, Json params, const Creds& creds, bool typed) {
        params["platform"] = platform_;
        if (!client_hash_.empty()) params["client_hash"] = client_hash_;
        Json data;
        try {
            if (!sess_) open();
            try {
                data = data_of(rpc_once(method, params));
            } catch (const SessionExpiredError&) {
                // The server drops a connection without sign-in after 60 s, e.g. while the user looks for the key.
                if (!typed) throw;
                open();
                data = data_of(rpc_once(method, params));
            }
        } catch (const NetworkError&) {
            drop_sess();  // the server may have signed the user in and only the answer was lost: nobody can tell
            throw;
        } catch (AuthError& e) {
            refused(e, typed);
            throw;
        }
        if (sess_) sess_->signed_in = true;
        absorb(data);
        creds_.emplace(creds);
        creds_accepted_ = true;
    }

    User auth(const std::string& method, const Json& params, const Creds& creds) {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        if (offline_ || !sess_) destroy();  // somebody new may be signing in
        const auto before = typed_name_;
        typed_name_ = creds.kind == "login" ? std::optional<std::string>(creds.a) : std::nullopt;
        const auto go_offline = [&](SDKError& e, bool network) {
            // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
            if (method == "register" || !continue_offline(e, network)) {
                typed_name_ = before;  // whoever was signed in still is
                return false;
            }
            creds_.emplace(creds);
            creds_accepted_ = false;  // tried again at every heartbeat
            return true;
        };
        try {
            sign_in(method, params, creds, true);
        } catch (NetworkError& e) {
            if (!go_offline(e, true)) throw;
        } catch (AuthError& e) {
            if (!go_offline(e, false)) throw;
        }
        User user = *user_;
        register_logged_in();
        start_heartbeat();
        if (!offline_) send_report();
        return user;
    }

    // --- what an answer changes ---
    void saw_server_time(const Json* value) {
        if (detail::is_int(value, 1, detail::max_time)) saw_server_time(value->get<std::int64_t>());
    }
    void saw_server_time(std::int64_t value) {
        view([&] {
            server_time_ = value;
            latest_seen_ = value;  // signed and fresh, so it also puts right a clock that once ran ahead
        });
    }

    /// Takes over the answer to a successful sign-in or check.
    void absorb(const Json& data) {
        auto user = user_from(field(data, "user"));
        if (!user) {
            destroy();
            throw IntegrityError("malformed answer");
        }
        view([&] {
            user_ = std::move(user);
            offline_ = false;
        });
        held_fix_.reset();
        saw_server_time(field(data, "server_time"));
        if (const Json* latest = field(data, "latest")) {
            std::optional<Latest> hint;
            if (latest->is_object()) {
                hint = Latest{detail::text_or_empty(*latest, "version"), optional_int(field(*latest, "sequence"), INT64_MIN, INT64_MAX).value_or(0),
                              field(*latest, "security") != nullptr && field(*latest, "security")->is_boolean() &&
                                  field(*latest, "security")->get<bool>()};
            }
            view([&] { latest_ = hint; });
        }
        absorb_installation(data);
        auto opened = detail::open_pass(field(data, "offline_pass"), keys_, app_id_, hwid_hex_);
        const std::string& reason = opened.first;
        const std::optional<Json>& doc = opened.second;
        view([&] {
            pass_ = doc;
            pass_answer_ = doc ? std::optional<Json>(*field(data, "offline_pass")) : std::nullopt;
        });
        if (doc) {
            saw_server_time(std::max(field(*doc, "issued_at")->get<std::int64_t>(), server_time_.value_or(0)));
        } else if (reason != "no_pass") {
            log("the server sent an offline pass that cannot be used: " + reason);
        }
        save_pass();
    }

    void absorb_installation(const Json& data) {
        const Json* inst = field(data, "installation");
        std::optional<Json> value;
        if (inst != nullptr && inst->is_object()) {
            const Json* id = field(*inst, "id");
            const Json* token = field(*inst, "token");
            if (id && token && id->is_string() && token->is_string() && detail::count_chars(id->get<std::string>()) <= 120 &&
                detail::count_chars(token->get<std::string>()) <= 120)
                value = Json{{"id", *id}, {"token", *token}};
        }
        const auto waiting = optional_int(field(data, "notices"), 0, std::int64_t{1} << 31).value_or(0);
        view([&] { notices_waiting_ = static_cast<int>(std::min<std::int64_t>(waiting, INT32_MAX)); });
        const auto stored = state_->data();
        if (value && (field(*stored, "installation") == nullptr || *field(*stored, "installation") != *value))
            state_->change([&](Json& d) { d["installation"] = *value; });
    }

    /// The real server said no. A pass must not outlive that, unless the answer was about something else.
    void refused(AuthError& e, bool typed) {
        auto& handled = detail::ErrorAccess::handled(e);
        if (handled) return;
        handled = true;
        Json data = detail::ErrorAccess::data(e);
        if (e.code() == "SUBSCRIPTION_EXPIRED") {
            const Json* fix = field(data, "security_release");
            held_fix_ = fix != nullptr && fix->is_object() ? std::optional<Json>(*fix) : std::nullopt;
            absorb_installation(data);
        }
        if (!in(pass_stays, e.code()) && !(typed && in(may_be_a_typo, e.code()))) drop_pass();
        // The installation token and a download link have no place in an error that a program may log.
        data.erase("installation");
        data.erase("security_release");
        detail::ErrorAccess::set_data(e, data);
    }

    // --- offline ---
    void load_pass() {
        const auto data = state_->data();
        const auto seen = optional_int(field(*data, "latest_seen"), 1, detail::max_time);
        const Json* answer = field(*data, "offline_pass");
        auto doc = detail::open_pass(answer, keys_, app_id_, hwid_hex_).second;
        view([&] {
            latest_seen_ = seen;
            pass_ = doc;
            pass_answer_ = doc ? std::optional<Json>(*answer) : std::nullopt;
        });
    }

    /// Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed.
    void save_pass(bool always = false) {
        const auto stored = state_->data();
        const Json* old = field(*stored, "offline_pass");
        if (!pass_answer_) {
            if (old != nullptr) drop_pass();
            return;
        }
        Json answer = Json::object();
        for (const char* k : {"pass", "sig", "kid"})
            if (const Json* v = field(*pass_answer_, k)) answer[k] = *v;
        const auto seen = latest_seen_;
        const auto stored_seen = optional_int(field(*stored, "latest_seen"), INT64_MIN, INT64_MAX);
        if (!always && old != nullptr) {
            const auto doc = detail::open_pass(old, keys_, app_id_, hwid_hex_).second;
            const auto rest = [](Json d) {
                d.erase("issued_at");
                d.erase("valid_until");
                return d;
            };
            const auto num = [](const Json& d, const char* n) { return field(d, n)->get<std::int64_t>(); };
            if (doc && rest(*doc) == rest(*pass_) && num(*pass_, "issued_at") - num(*doc, "issued_at") >= 0 &&
                num(*pass_, "issued_at") - num(*doc, "issued_at") < 3600 && num(*doc, "valid_until") <= num(*pass_, "valid_until") &&
                stored_seen.value_or(0) <= seen.value_or(0))
                return;
        }
        if (old == nullptr || *old != answer || stored_seen != seen) {
            state_->change([&](Json& d) {
                d["offline_pass"] = answer;
                if (seen) d["latest_seen"] = *seen;
                else d.erase("latest_seen");
            });
        }
    }

    void drop_pass() {
        view([&] {
            pass_.reset();
            pass_answer_.reset();
        });
        if (field(*state_->data(), "offline_pass") != nullptr) state_->change([](Json& d) { d.erase("offline_pass"); });
    }

    OfflineStatus offline_status() const {
        std::lock_guard<std::mutex> g(view_);
        OfflineStatus status;
        if (!pass_) return status;
        const auto now = detail::now();
        const auto until = field(*pass_, "valid_until")->get<std::int64_t>();
        const auto [reason, level] = detail::judge_pass(*pass_, now, latest_seen_);
        status.usable = reason == "valid";
        status.reason = reason;
        status.until = until;
        status.seconds_left = status.usable ? until - now : 0;
        status.level = static_cast<int>(level);
        return status;
    }

    /// After an error, go on with the offline pass if there is one. False: the error stands.
    bool continue_offline(SDKError& e, bool network) {
        if (!network && !in(no_verdict, code_of(e))) return false;
        const auto status = offline_status();
        auto* net = network ? static_cast<NetworkError*>(&e) : nullptr;
        if (net) detail::ErrorAccess::set_offline(*net, status.usable ? "" : status.reason);
        const auto doc = pass_;
        // The name can be compared here. A password or a key cannot be checked without the server; see SPEC.md section 9.
        if (!status.usable || !doc ||
            (typed_name_ && lower_ascii(*typed_name_) != lower_ascii(detail::text_or_empty(*doc, "user")))) {
            if (net && status.usable) detail::ErrorAccess::set_offline(*net, "other_user");
            return false;
        }
        const auto now = detail::now();
        User user;
        user.username = detail::text_or_empty(*doc, "user");
        user.level = status.level;
        user.offline = true;
        for (const auto& t : *field(*doc, "tiers")) {
            Tier tier;
            tier.name = detail::text_or_empty(t, "name");
            tier.level = static_cast<int>(field(t, "level")->get<std::int64_t>());
            const Json* expires = field(t, "expires_at");
            if (!expires->is_null()) tier.expires_at = expires->get<std::int64_t>();
            tier.active = !tier.expires_at || *tier.expires_at > now;
            user.tiers.push_back(std::move(tier));
        }
        view([&] {
            user_ = std::move(user);
            offline_ = true;
        });
        if (now > latest_seen_.value_or(0)) {
            view([&] { latest_seen_ = now; });
            const auto stored = optional_int(field(*state_->data(), "latest_seen"), INT64_MIN, INT64_MAX).value_or(0);
            if (now - stored >= detail::clock_tolerance) state_->change([&](Json& d) { d["latest_seen"] = now; });
        }
        return true;
    }

    // --- updates and notices: also without a sign-in ---
    /// A call that works before sign-in too. It uses the signed-in session if there is one, otherwise one of its own, so that asking
    /// for an update never disturbs a sign-in.
    Json open_call(const std::string& method, Json params) {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        if (sess_ && user_ && !offline_) {
            try {
                return data_of(rpc_once(method, params));
            } catch (const SessionExpiredError&) {
                // the next check signs in again; this call goes on without
            }
        }
        const Json* inst = field(*state_->data(), "installation");
        if (inst != nullptr) {
            const std::string token = detail::text_or_empty(*inst, "token");
            if (!token.empty()) params["installation"] = token;
        }
        Json result;
        for (const bool fresh : {false, true}) {
            if (fresh || !side_ || std::chrono::steady_clock::now() - side_->opened > std::chrono::seconds(50)) {  // it lives for 60 s
                side_.reset();
                side_ = handshake(true);
            }
            try {
                result = exchange(*side_, method, params);
                break;
            } catch (const SessionExpiredError&) {
                side_.reset();
                if (fresh) throw;
            } catch (const IntegrityError&) {
                side_.reset();
                throw;
            }
        }
        if (detail::text_or_empty(result, "code") == "INSTALLATION_UNKNOWN") state_->change([](Json& d) { d.erase("installation"); });
        return data_of(result);
    }

    /// The whole check of one release, with the clock and the numbers of this moment.
    std::pair<std::string, Json> judge(const Json* offer, const Json& changes) {
        const auto data = state_->data();
        const Json* stored = field(*data, "key_changes");
        const Json known = stored != nullptr ? *stored : Json::array();
        auto chain = detail::current_release_key(app_id_, release_key_, known, changes);
        const Bytes& current = chain.first;
        const Json& keep = chain.second;
        if (keep != known) state_->change([&](Json& d) { d["key_changes"] = keep; });  // before the release: often still the old key
        if (offer == nullptr || offer->is_null()) return {"none", Json::object()};
        detail::ReleaseContext context;
        context.app_id = app_id_;
        context.platform = platform_;
        context.channel = channel_;
        context.version = version_;
        const auto now_data = state_->data();
        context.highest_installed = optional_int(field(*now_data, "installed_sequence"), 0, detail::max_sequence).value_or(0);
        context.installed_version = detail::text_or_empty(*now_data, "installed_version");
        context.now = std::max(detail::now(), server_time_.value_or(0));
        auto result = detail::check_release(*offer, current, context);
        if (result.first == "current")
            remember_installed(field(result.second, "sequence")->get<std::int64_t>(), field(result.second, "version")->get<std::string>());
        return result;
    }

    void remember_installed(std::int64_t sequence, const std::string& version) {
        const auto data = state_->data();
        const auto highest = optional_int(field(*data, "installed_sequence"), 0, INT64_MAX).value_or(0);
        const Json* installed = field(*data, "installed_version");
        const std::string newest = detail::newer_version(detail::text_or_empty(*data, "installed_version"), version);
        if (sequence > highest || installed == nullptr || !installed->is_string() || newest != installed->get<std::string>())
            state_->change([&](Json& d) { detail::mark_installed(d, sequence, version); });
    }

    std::optional<Update> check_update(const std::string& key) {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        Json params = {{"platform", platform_}, {"channel", channel_}};
        if (!key.empty()) params["key"] = key;
        const Json data = open_call("release.latest", params);
        saw_server_time(field(data, "server_time"));
        if (const Json* support = field(data, "support"); support != nullptr && support->is_object()) {
            Support s;
            s.ends_at = optional_int(field(*support, "ends_at"), 0, detail::max_time);
            s.ended = field(*support, "ended") != nullptr && field(*support, "ended")->is_boolean() && field(*support, "ended")->get<bool>();
            view([&] { support_ = s; });
        }
        const Json* offer = field(data, "release");
        const Json* given = field(data, "key_changes");
        const Json changes = given != nullptr ? *given : Json::array();
        auto [result, manifest] = judge(offer, changes);
        Json chosen = offer != nullptr ? *offer : Json();
        const auto held = held_fix_;
        const Json* download = offer != nullptr && offer->is_object() ? field(*offer, "download") : nullptr;
        const bool free = download != nullptr && !download->is_null() && !(download->is_boolean() && !download->get<bool>()) &&
                          !(download->is_object() && download->empty()) && !(download->is_string() && download->empty());
        if (held && result != "current" && !free) {
            // The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
            auto [held_result, held_manifest] = judge(&*held, changes);
            if (held_result == "update") {
                chosen = *held;
                result = held_result;
                manifest = held_manifest;
            }
        }
        send_report();
        if (result != "update") return std::nullopt;
        return as_update(chosen, manifest);
    }

    static Update as_update(const Json& offer, const Json& manifest) {
        Update u;
        u.id = text_of(field(offer, "id"));
        u.version = field(manifest, "version")->get<std::string>();
        u.sequence = field(manifest, "sequence")->get<std::int64_t>();
        u.channel = field(manifest, "channel")->get<std::string>();
        u.security = field(manifest, "security")->get<bool>();
        u.file_name = field(manifest, "file_name")->get<std::string>();
        u.size = field(manifest, "size")->get<std::int64_t>();
        u.sha256 = field(manifest, "sha256")->get<std::string>();
        u.expires_at = field(manifest, "expires_at")->get<std::int64_t>();
        u.notes = detail::plain(field(offer, "notes"));
        u.published_at = optional_int(field(offer, "published_at"), 0, detail::max_time);
        const Json* download = field(offer, "download");
        u.download_refused = download != nullptr && download->is_object()
                                 ? ""
                                 : (detail::text_or_empty(offer, "download_refused") == "LICENSE_EXPIRED" ? "LICENSE_EXPIRED" : "LOGIN_REQUIRED");
        u.offer = std::make_shared<const detail::Offer>(detail::Offer{offer});
        return u;
    }

    Json manifest_of(const Update& update) {
        if (!update.offer) throw UpdateError("BAD_RELEASE");
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        return judge(&update.offer->offer, Json::array()).second;
    }

    std::filesystem::path download_update(const Update& update, const std::filesystem::path& wanted,
                                          const std::function<void(std::int64_t, std::int64_t)>& progress) {
        const Json manifest = manifest_of(update);
        if (!update.download_refused.empty()) throw UpdateError(update.download_refused);
        Json offer = update.offer->offer;
        std::filesystem::path folder = wanted;
        if (folder.empty()) {
            folder = !state_->folder().empty() ? state_->folder() / L"downloads"
                                               : std::filesystem::temp_directory_path() / detail::widen("wardfix-" + detail::random_hex(8));
        }
        std::error_code error;
        folder = std::filesystem::absolute(folder, error);
        const auto sequence = field(manifest, "sequence")->get<std::int64_t>();
        const auto sha = field(manifest, "sha256")->get<std::string>();
        const std::string name = std::to_string(sequence) + "-" + sha.substr(0, 16);
        const auto final_path = folder / detail::widen(name) / detail::widen(field(manifest, "file_name")->get<std::string>());
        const auto part = folder / detail::widen(name + ".part");
        try {
            detail::make_folders(folder);
            detail::FileLock busy(folder / L"wardfix-download.lock", std::chrono::milliseconds(0));
            if (!busy.held()) throw UpdateError("DOWNLOAD_BUSY");
            if (!detail::file_problem(final_path, field(manifest, "size")->get<std::int64_t>(), sha).empty()) {
                detail::delete_file(final_path);
                fetch(offer, manifest, part, progress);
                detail::make_folders(final_path.parent_path());
                detail::replace_file(part, final_path);
            }
            tidy(folder, name);
        } catch (const UpdateError& e) {
            if (e.code() == "WRONG_SIZE" || e.code() == "WRONG_HASH") report(update.id, "failed", e.code());
            throw;
        } catch (const detail::OsError& e) {
            throw UpdateError(e.disk_full() ? "DISK_FULL" : "CANNOT_WRITE");
        }
        {
            std::lock_guard<std::recursive_timed_mutex> lock(lock_);
            state_->change([&](Json& d) {
                d["update"] = Json{{"release_id", update.id}, {"version", field(manifest, "version")->get<std::string>()}, {"sequence", sequence}};
            });
            report(update.id, "downloaded", "");
        }
        return final_path;
    }

    /// Brings `part` to the signed size and content, or throws and leaves at most a piece that can be continued.
    void fetch(Json& offer, const Json& manifest, const std::filesystem::path& part,
               const std::function<void(std::int64_t, std::int64_t)>& progress) {
        const auto size = field(manifest, "size")->get<std::int64_t>();
        const auto sha = field(manifest, "sha256")->get<std::string>();
        bool refreshed = false;
        while (true) {
            auto have = detail::file_size(part);
            if (have > size) {
                detail::delete_file(part);
                have = 0;
            }
            try {
                if (have < size) stream(offer, manifest, part, have, progress);
            } catch (const UpdateError& e) {
                if (e.code() != "LINK_EXPIRED" || refreshed) throw;
                refreshed = true;
                refresh_link(offer, manifest);
                continue;
            }
            const auto problem = detail::file_problem(part, size, sha);
            if (problem.empty()) return;
            detail::delete_file(part);
            if (have == 0) throw UpdateError(problem);
            // The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
        }
    }

    void refresh_link(Json& offer, const Json& manifest) {
        const auto fresh = check_update("");
        if (!fresh || fresh->sha256 != field(manifest, "sha256")->get<std::string>() || !fresh->can_download())
            throw UpdateError("LINK_EXPIRED");
        offer = fresh->offer->offer;
    }

    std::unique_ptr<detail::Stream> open_download(const Json& offer, std::int64_t have) {
        const Json* download = field(offer, "download");
        const Json* url_json = download != nullptr && download->is_object() ? field(*download, "url") : nullptr;
        auto [url, own] = detail::download_address(server_, url_json != nullptr ? *url_json : Json());
        std::vector<std::pair<std::string, std::string>> headers;
        if (have > 0) headers.emplace_back("Range", "bytes=" + std::to_string(have) + "-");
        for (int i = 0; i < 6; ++i) {
            auto response = http_->get(url, headers, timeout_, stall_seconds, 3 * timeout_ + stall_seconds);
            const int status = response->status();
            if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) return response;
            const std::string location = response->header("Location");
            response.reset();
            if (own) throw UpdateError("BAD_LINK");  // the license server sends the file itself
            // Other servers may send us on, also to another host: no secret goes along, and the signature decides.
            url = detail::external_address(server_, detail::join_url(url, location));
        }
        throw UpdateError("BAD_LINK");
    }

    void stream(const Json& offer, const Json& manifest, const std::filesystem::path& part, std::int64_t have,
                const std::function<void(std::int64_t, std::int64_t)>& progress) {
        const auto size = field(manifest, "size")->get<std::int64_t>();
        auto response = open_download(offer, have);
        const int status = response->status();
        if (status == 206) {
            // bytes <start>-<end>/<total>
            const std::string range = response->header("Content-Range");
            std::int64_t start = -1, total = -1;
            bool ok = false;
            if (range.rfind("bytes ", 0) == 0) {
                const auto dash = range.find('-', 6), slash = range.find('/', 6);
                const auto digits = [](const std::string& s) {
                    return !s.empty() && s.size() <= 18 && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
                };
                if (dash != std::string::npos && slash != std::string::npos && dash < slash) {
                    const std::string a = range.substr(6, dash - 6), b = range.substr(dash + 1, slash - dash - 1), c = range.substr(slash + 1);
                    if (digits(a) && digits(b) && digits(c)) {
                        start = std::stoll(a);
                        total = std::stoll(c);
                        ok = true;
                    }
                }
            }
            if (have == 0 || !ok || start != have || total != size) {
                response.reset();
                detail::delete_file(part);
                throw NetworkError("the server sent another part of the file");
            }
        } else if (status == 200) {
            have = 0;
        } else if (status == 416) {
            response.reset();
            detail::delete_file(part);
            throw NetworkError("the download cannot be continued; try again");
        } else if (status == 404 || status == 410) {
            throw UpdateError("LINK_EXPIRED");
        } else if (status == 429) {
            const std::string wait = response->header("Retry-After");
            const bool number = !wait.empty() && wait.size() <= 9 && std::all_of(wait.begin(), wait.end(), [](char c) { return c >= '0' && c <= '9'; });
            throw RateLimitedError("RATE_LIMITED", "Too many downloads. Try again later.", number ? std::stoll(wait) : 0);
        } else {
            throw NetworkError("download failed with HTTP " + std::to_string(status));
        }
        const auto expected = response->content_length();
        if (expected && have + *expected != size) {
            response.reset();
            detail::delete_file(part);
            throw UpdateError("WRONG_SIZE");
        }
        const auto space = detail::free_space(part.parent_path());
        if (space >= 0 && space < size - have) throw UpdateError("DISK_FULL");
        if (have == 0) detail::delete_file(part);
        const auto give_up = std::chrono::steady_clock::now() +
                             std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                 std::chrono::duration<double>(600.0 + static_cast<double>(size - have) / slowest));
        try {
            {
                detail::AppendFile file(part, have == 0);
                while (true) {
                    const std::string block = response->next_block();
                    if (block.empty()) break;
                    have += static_cast<std::int64_t>(block.size());
                    if (have > size) break;
                    file.write(block);
                    if (progress) progress(have, size);
                    if (std::chrono::steady_clock::now() > give_up) throw UpdateError("DOWNLOAD_TOO_SLOW");
                }
                file.flush();
            }
            response.reset();
            if (have > size) {
                detail::delete_file(part);
                throw UpdateError("WRONG_SIZE");
            }
            if (have < size) throw NetworkError("the download was cut short");
        } catch (const detail::OsError& e) {
            if (e.disk_full()) detail::delete_file(part);
            throw;
        }
    }

    void verify_file(const std::filesystem::path& path, const Update& update) {
        const Json manifest = manifest_of(update);
        const auto problem =
            detail::file_problem(path, field(manifest, "size")->get<std::int64_t>(), field(manifest, "sha256")->get<std::string>());
        if (!problem.empty()) throw UpdateError(problem);
    }

    bool report_update(const Update& update, const std::string& state, const std::string& detail_text) {
        if (state != "downloaded" && state != "installed" && state != "failed")
            throw SDKError("state must be downloaded, installed or failed");
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        if (state == "installed") {
            remember_installed(update.sequence, update.version);
            state_->change([](Json& d) { d.erase("update"); });
        }
        return report(update.id, state, detail_text);
    }

    bool report(const std::string& release_id, const std::string& state, const std::string& detail_text) {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        const Json entry = {{"release_id", release_id}, {"state", state}, {"detail", detail::first_chars(detail_text, 200)}};
        state_->change([&](Json& d) { d["report"] = entry; });
        return send_report();
    }

    /// Delivers the waiting report. Never throws: a lost report must not stop an update or a sign-in.
    bool send_report() noexcept {
        try {
            std::lock_guard<std::recursive_timed_mutex> lock(lock_);
            const Json* waiting = field(*state_->data(), "report");
            if (waiting == nullptr) return true;
            const Json entry = *waiting;
            try {
                open_call("update.result", entry);
            } catch (const AuthError& e) {
                if (in(report_waits, e.code())) return false;
            } catch (const SDKError&) {
                return false;
            }
            state_->change([&](Json& d) {
                const Json* now = field(d, "report");
                if (now != nullptr && *now == entry) d.erase("report");
            });
            return true;
        } catch (...) {
            return false;
        }
    }

    /// The version that was downloaded is the one that runs now: the installation worked.
    void notice_installed_update() {
        const Json* update = field(*state_->data(), "update");
        if (update == nullptr || detail::text_or_empty(*update, "version") != version_) return;
        const Json u = *update;
        state_->change([&](Json& d) {
            detail::mark_installed(d, field(u, "sequence")->get<std::int64_t>(), detail::text_or_empty(u, "version"));
            d["report"] = Json{{"release_id", detail::text_or_empty(u, "release_id")}, {"state", "installed"}, {"detail", ""}};
            d.erase("update");
        });
    }

    std::vector<Notice> notices(const std::string& language) {
        const Json data = open_call("notice.list", {{"language", detail::first_chars(language, 16)}});
        std::vector<Notice> out;
        const Json* found = field(data, "notices");
        if (found == nullptr || !found->is_array()) return out;
        for (const auto& n : *found) {
            if (!n.is_object() || !detail::valid_notice_id(field(n, "id"))) continue;
            Notice notice;
            notice.id = field(n, "id")->get<std::string>();
            notice.created_at = optional_int(field(n, "created_at"), 0, detail::max_time).value_or(0);
            notice.severity = detail::plain(field(n, "severity"));
            notice.exploited = field(n, "exploited") != nullptr && field(n, "exploited")->is_boolean() && field(n, "exploited")->get<bool>();
            notice.subject = detail::plain(field(n, "subject"));
            notice.body = detail::plain(field(n, "body"));
            if (const Json* versions = field(n, "versions"); versions != nullptr && versions->is_array())
                for (const auto& v : *versions) notice.versions.push_back(detail::plain(&v));
            notice.fixed_in = detail::plain(field(n, "fixed_in"));
            notice.release_id = detail::plain(field(n, "release_id"));
            out.push_back(std::move(notice));
        }
        return out;
    }

    void notice_shown(const Notice& notice) {
        open_call("notice.shown", {{"id", notice.id}});
        view([&] { notices_waiting_ = std::max(0, notices_waiting_ - 1); });
    }

    // --- the public calls that need a sign-in ---
    User check() {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        try {
            absorb(rpc("check", {{"platform", platform_}}));
        } catch (NetworkError& e) {
            if (!creds_ || !continue_offline(e, true)) throw;
        } catch (AuthError& e) {
            refused(e, false);
            if (!creds_ || !continue_offline(e, false)) throw;
        }
        return *user_;
    }

    // --- the end ---
    void logout() {
        stop_heartbeat();
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);  // in one piece: a heartbeat still waiting cannot sign in again
        try {
            if (sess_ && sess_->signed_in) rpc("logout", Json::object(), false);
        } catch (...) {
            destroy();
            creds_.reset();
            throw;
        }
        destroy();
        creds_.reset();
    }

    void selfban(const std::string& reason) {
        rpc("selfban", {{"reason", detail::first_chars(reason, 256)}}, false);
        stop_heartbeat();
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        drop_pass();
        destroy();
        creds_.reset();
    }

    void forget() {
        std::lock_guard<std::recursive_timed_mutex> lock(lock_);
        view([&] {
            pass_.reset();
            pass_answer_.reset();
        });
        state_->change([](Json& d) {
            d.erase("offline_pass");
            d.erase("installation");
            d.erase("report");
        });
    }

    /// A sign-out that never throws and does not wait long: 3 s for a call that is still running, then 4 s for the sign-out.
    void end_session() noexcept {
        try {
            if (auto beat = std::atomic_load(&beat_)) {
                std::lock_guard<std::mutex> g(beat->m);
                beat->stop = true;
                beat->cv.notify_all();
            }
            unregister_logged_in();
            if (!lock_.try_lock_for(std::chrono::seconds(3))) return;
            const double limit = timeout_;
            try {
                if (sess_ && sess_->signed_in && user_) {
                    save_pass(true);
                    timeout_ = std::min(timeout_, 3.0);
                    rpc_once("logout", Json::object(), 4.0);
                }
            } catch (...) {
            }
            timeout_ = limit;
            destroy();
            lock_.unlock();
        } catch (...) {
        }
    }

    void close() noexcept {
        end_session();
        stop_heartbeat();
        try {
            // Without waiting: a call that is still running keeps the lock, and close() must not wait for it.
            if (lock_.try_lock()) {
                creds_.reset();
                lock_.unlock();
            }
        } catch (...) {
        }
    }

    // --- heartbeat ---
    void start_heartbeat() {
        if (heartbeat_ <= 0) return;
        auto current = std::atomic_load(&beat_);
        if (current && !current->ended) return;
        auto beat = std::make_shared<Beat>();
        std::atomic_store(&beat_, beat);
        std::weak_ptr<Impl> weak = shared_from_this();
        try {
            std::thread([weak, beat] { heartbeat_thread(weak, beat); }).detach();
        } catch (const std::system_error&) {
            beat->ended = true;  // no thread: the program calls check() itself
        }
    }

    void stop_heartbeat() {
        auto beat = std::atomic_load(&beat_);
        if (!beat) return;
        {
            std::lock_guard<std::mutex> g(beat->m);
            beat->stop = true;
            beat->cv.notify_all();
        }
        if (beat->thread != std::this_thread::get_id()) {
            const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (!beat->ended && std::chrono::steady_clock::now() < give_up) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::shared_ptr<Beat> none;
        std::atomic_compare_exchange_strong(&beat_, &beat, none);
    }

    /// The edge of the background thread: nothing gets out of here.
    static void heartbeat_thread(std::weak_ptr<Impl> weak, std::shared_ptr<Beat> beat) noexcept {
        {
            std::lock_guard<std::mutex> g(beat->m);
            beat->thread = std::this_thread::get_id();
        }
        try {
            heartbeat_loop(weak, beat);
        } catch (...) {
            if (auto self = weak.lock()) self->log("heartbeat failed");
        }
        beat->ended = true;
    }

    static void heartbeat_loop(const std::weak_ptr<Impl>& weak, const std::shared_ptr<Beat>& beat) {
        std::mt19937_64 random(std::random_device{}());
        std::uniform_real_distribution<double> spread(0.9, 1.1);  // keeps thousands of programs from asking in the same second
        double interval;
        {
            auto self = weak.lock();
            if (!self) return;
            interval = self->heartbeat_;
        }
        int failures = 0;
        auto last = detail::now();
        while (true) {
            {
                std::unique_lock<std::mutex> g(beat->m);
                const auto wait = std::chrono::duration<double>(interval * spread(random));
                if (beat->cv.wait_for(g, wait, [&] { return beat->stop; })) return;
            }
            auto self = weak.lock();
            if (!self) return;
            if (static_cast<double>(detail::now() - last) > 2 * interval + 60) failures = 0;  // the computer slept
            std::string reason = self->beat_once();
            last = detail::now();
            {
                std::lock_guard<std::mutex> g(beat->m);
                if (beat->stop) return;  // closed while the call was running
            }
            if (reason == "again") {
                if (++failures < 3) continue;
                const auto status = self->offline_status();
                reason = status.reason == "expired" ? "OFFLINE_EXPIRED" : status.reason == "clock_turned_back" ? "CLOCK_TURNED_BACK" : "NETWORK";
            } else if (reason.empty()) {
                failures = 0;
                continue;
            }
            self->invalid(reason, beat);
            return;
        }
    }

    /// "" = fine, "again" = nobody answered and the pass does not help, anything else = access ended for this reason.
    std::string beat_once() noexcept {
        try {
            check();
            return "";
        } catch (const NetworkError&) {
            return "again";
        } catch (const AuthError& e) {
            if (e.code() == "RATE_LIMITED") return "";  // asked too often, e.g. many users behind one address: no verdict
            return in(no_verdict, e.code()) ? "again" : e.code();
        } catch (const SDKError& e) {
            return e.name();
        } catch (const std::exception&) {
            log("heartbeat failed: unexpected error");
            return "again";
        } catch (...) {
            log("heartbeat failed: unexpected error");
            return "again";
        }
    }

    void invalid(const std::string& reason, const std::shared_ptr<Beat>& beat) {
        {
            std::lock_guard<std::recursive_timed_mutex> lock(lock_);
            destroy();
        }
        auto same = beat;
        std::shared_ptr<Beat> none;
        std::atomic_compare_exchange_strong(&beat_, &same, none);  // a sign-in inside on_invalid starts a new thread
        beat->ended = true;
        try {
            if (on_invalid_) on_invalid_(reason);
            else std::_Exit(1);
        } catch (const std::exception&) {
            log("on_invalid failed: std::exception");
        } catch (...) {
            log("on_invalid failed: unknown error");
        }
    }

    // --- signing out when the process ends ---
    static std::mutex& registry_mutex() {
        static std::mutex m;
        return m;
    }
    static std::vector<std::weak_ptr<Impl>>& registry() {
        static std::vector<std::weak_ptr<Impl>> list;
        static const bool registered = [] {
            std::atexit(+[] {
                std::vector<std::shared_ptr<Impl>> open;
                {
                    std::lock_guard<std::mutex> g(registry_mutex());
                    for (auto& w : registry())
                        if (auto s = w.lock()) open.push_back(s);
                }
                // A session left open counts against the customer's limit until it times out.
                for (auto& s : open) s->end_session();
            });
            return true;
        }();
        (void)registered;
        return list;
    }
    void register_logged_in() {
        registry_mutex();
        auto& list = registry();
        std::lock_guard<std::mutex> g(registry_mutex());
        list.erase(std::remove_if(list.begin(), list.end(), [&](const std::weak_ptr<Impl>& w) {
                       auto s = w.lock();
                       return !s || s.get() == this;
                   }),
                   list.end());
        list.push_back(shared_from_this());
    }
    void unregister_logged_in() {
        registry_mutex();
        auto& list = registry();
        std::lock_guard<std::mutex> g(registry_mutex());
        list.erase(std::remove_if(list.begin(), list.end(), [&](const std::weak_ptr<Impl>& w) {
                       auto s = w.lock();
                       return !s || s.get() == this;
                   }),
                   list.end());
    }
};

Client::Impl::Impl(const Config& given, const std::string& version, Options options) {
    Config config = given;
    std::string override_domain = strip(config.domain);
    if (override_domain.empty()) override_domain = strip(detail::environment("WARDFIX_DOMAIN"));
    if (!override_domain.empty()) config.server_url = server_url_of(override_domain);
    server_ = config.server_url;
    while (!server_.empty() && server_.back() == '/') server_.pop_back();
    owner_id_ = config.owner_id;
    app_id_ = config.app_id;
    if (server_.empty() || owner_id_.empty() || app_id_.empty())
        throw SDKError("invalid config: server_url, owner_id, app_id and public_keys are required");
    if (config.protocol != 1) throw SDKError("unsupported protocol version");
    for (const auto& k : config.public_keys) {
        Bytes key;
        if (!detail::b64u_decode(k.key, key) || key.size() != 32) throw SDKError("invalid config: public_keys must contain Ed25519 keys");
        keys_.emplace_back(k.kid, key);
    }
    if (keys_.empty()) throw SDKError("invalid config: public_keys must contain Ed25519 keys");
    if (!detail::b64u_decode(config.release_public_key, release_key_) || (release_key_.size() != 0 && release_key_.size() != 32))
        throw SDKError("invalid config: release_public_key must be an Ed25519 public key");
    const auto parts = detail::split_url(server_);
    if (parts.hostname.empty() || parts.port_bad ||
        (parts.scheme != "https" && !(parts.scheme == "http" && detail::is_local_host(parts.hostname))))
        throw SDKError("server_url must use https://");
    if (!detail::valid_version(version)) throw SDKError("version may contain letters, digits, dots, plus and minus, at most 32 characters");
    version_ = version;
    platform_ = options.platform.empty() ? detail::detect_platform() : options.platform;
    if (!detail::valid_platform(platform_)) throw SDKError("platform must be a name such as windows-x64");
    channel_ = !options.channel.empty() ? options.channel : config.channel.empty() ? "stable" : config.channel;
    if (channel_ != "stable" && channel_ != "beta") throw SDKError("channel must be stable or beta");
    timeout_ = static_cast<double>(options.timeout.count()) / 1000.0;
    if (timeout_ <= 0) throw SDKError("timeout must be more than 0");
    heartbeat_ = static_cast<double>(options.heartbeat_interval.count()) / 1000.0;
    on_invalid_ = std::move(options.on_invalid);
    on_log_ = std::move(options.on_log);
    hwid_ = detail::compute_hwid(app_id_, options.fingerprint ? *options.fingerprint : detail::raw_fingerprint());
    hwid_hex_ = detail::hex(hwid_);
    client_hash_ = options.client_hash ? *options.client_hash : detail::program_hash();
    http_ = std::make_unique<detail::Http>(options.proxy, options.ca_file);
    state_ = std::make_unique<detail::State>(options.state_dir ? *options.state_dir : detail::default_state_folder(), app_id_, hwid_hex_);
}

// --- the public interface: each call is a thin wrapper ---

Client::Client(const Config& config, const std::string& version, Options options)
    : impl_(std::make_shared<Impl>(config, version, std::move(options))) {
    impl_->start();
}
Client::~Client() {
    if (impl_) impl_->close();
}
Client::Client(Client&&) noexcept = default;
Client& Client::operator=(Client&& other) noexcept {
    if (this != &other) {
        if (impl_) impl_->close();
        impl_ = std::move(other.impl_);
    }
    return *this;
}

namespace {
void need(const std::shared_ptr<Client::Impl>& impl) {
    if (!impl) throw SDKError("this client was moved away");
}
}  // namespace

User Client::license(const std::string& key) {
    need(impl_);
    return impl_->auth("license", {{"key", key}}, Impl::Creds{"license", key, ""});
}
User Client::login(const std::string& username, const std::string& password) {
    need(impl_);
    return impl_->auth("login", {{"username", username}, {"password", password}}, Impl::Creds{"login", username, password});
}
User Client::register_user(const std::string& username, const std::string& password, const std::string& key) {
    need(impl_);
    Json params = {{"username", username}, {"password", password}};
    if (!key.empty()) params["key"] = key;
    return impl_->auth("register", params, Impl::Creds{"login", username, password});
}
User Client::redeem(const std::string& key) {
    need(impl_);
    const Json data = impl_->rpc("redeem", {{"key", key}});
    auto user = user_from(field(data, "user"));
    if (!user) throw IntegrityError("malformed answer");
    std::lock_guard<std::recursive_timed_mutex> lock(impl_->lock_);
    impl_->view([&] { impl_->user_ = user; });
    return *user;
}
User Client::check() {
    need(impl_);
    return impl_->check();
}
std::string Client::get_var(const std::string& name) {
    need(impl_);
    return text_of(field(impl_->rpc("var.get", {{"name", name}}), "value"));
}
std::string Client::get_user_var(const std::string& name) {
    need(impl_);
    return text_of(field(impl_->rpc("uservar.get", {{"name", name}}), "value"));
}
void Client::set_user_var(const std::string& name, const std::string& value) {
    need(impl_);
    impl_->rpc("uservar.set", {{"name", name}, {"value", value}});
}
std::string Client::get_payload(const std::string& name) {
    need(impl_);
    const Json data = impl_->rpc("payload.get", {{"name", name}});
    Bytes out;
    const Json* d = field(data, "data");
    if (d == nullptr || !d->is_string() || !base64_decode(d->get<std::string>(), out)) throw IntegrityError("malformed payload");
    return out;
}
ProxyResponse Client::call(const std::string& name, const Params& params) {
    Json p = Json::object();
    for (const auto& [k, v] : params) p[k] = value_json(v);
    return call_json(name, detail::dump(p));
}
ProxyResponse Client::call_json(const std::string& name, const std::string& params_json) {
    need(impl_);
    const auto params = detail::parse_object(params_json);
    if (!params) throw SDKError("the parameters must be a JSON object");
    const Json data = impl_->rpc("proxy.call", {{"name", name}, {"params", *params}});
    ProxyResponse response;
    Bytes body;
    const Json* b = field(data, "body");
    if (b != nullptr && (!b->is_string() || !base64_decode(b->get<std::string>(), body))) throw IntegrityError("malformed proxy response");
    response.body = body;
    response.status = static_cast<int>(optional_int(field(data, "status"), 0, 999).value_or(0));
    response.content_type = detail::text_or_empty(data, "content_type");
    return response;
}
void Client::log(const std::string& message) {
    need(impl_);
    impl_->rpc("log", {{"message", detail::first_chars(message, 256)}});
}
void Client::selfban(const std::string& reason) {
    need(impl_);
    impl_->selfban(reason);
}
void Client::logout() {
    need(impl_);
    impl_->logout();
}
void Client::forget() {
    need(impl_);
    impl_->forget();
}
void Client::close() noexcept {
    if (impl_) impl_->close();
}
std::optional<Update> Client::check_update(const std::string& key) {
    need(impl_);
    return impl_->check_update(key);
}
std::filesystem::path Client::download_update(const Update& update, const std::filesystem::path& folder,
                                              const std::function<void(std::int64_t, std::int64_t)>& progress) {
    need(impl_);
    return impl_->download_update(update, folder, progress);
}
void Client::verify_file(const std::filesystem::path& path, const Update& update) {
    need(impl_);
    impl_->verify_file(path, update);
}
bool Client::report_update(const Update& update, const std::string& state, const std::string& detail_text) {
    need(impl_);
    return impl_->report_update(update, state, detail_text);
}
std::vector<Notice> Client::notices(const std::string& language) {
    need(impl_);
    return impl_->notices(language);
}
void Client::notice_shown(const Notice& notice) {
    need(impl_);
    impl_->notice_shown(notice);
}
OfflineStatus Client::offline_status() const {
    need(impl_);
    return impl_->offline_status();
}
std::optional<User> Client::user() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->user_;
}
bool Client::authenticated() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->user_.has_value() && (impl_->sess_.has_value() || impl_->offline_);
}
bool Client::offline() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->offline_;
}
int Client::notices_waiting() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->notices_waiting_;
}
std::optional<Latest> Client::latest() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->latest_;
}
std::optional<Support> Client::support() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->support_;
}
std::optional<std::int64_t> Client::server_time() const {
    need(impl_);
    std::lock_guard<std::mutex> g(impl_->view_);
    return impl_->server_time_;
}
std::string Client::state_error() const {
    need(impl_);
    return impl_->state_->error();
}
std::string Client::hwid() const {
    need(impl_);
    return impl_->hwid_hex_;
}
const std::string& Client::platform() const {
    need(impl_);
    return impl_->platform_;
}

}  // namespace wardfix
