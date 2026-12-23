// The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
// One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.
#include <cstdio>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <fcntl.h>
#include <io.h>

#include "crypto.hpp"
#include "json.hpp"
#include "protocol.hpp"
#include "system.hpp"
#include "wardfix/wardfix.hpp"

using namespace wardfix;
using detail::Bytes;
using detail::Json;

namespace {

/// download, verify_file or report without an update from check_update.
class NoUpdate : public SDKError {
public:
    NoUpdate() : SDKError("NoUpdate") {}
    const char* name() const noexcept override { return "NoUpdate"; }
};

/// A wrong input of the runner, not an answer of the SDK.
class BadInput : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

const Json& arg(const Json& o, const char* name) {
    const Json* v = detail::field(o, name);
    if (v == nullptr) throw BadInput(std::string("missing argument ") + name);
    return *v;
}
std::string text(const Json& o, const char* name) {
    const Json& v = arg(o, name);
    if (!v.is_string()) throw BadInput(std::string("not text: ") + name);
    return v.get<std::string>();
}
Bytes hex_arg(const Json& o, const char* name) {
    Bytes out;
    if (!detail::unhex(text(o, name), out)) throw BadInput(std::string("not hex: ") + name);
    return out;
}
Bytes b64u_arg(const std::string& value) {
    Bytes out;
    if (!detail::b64u_decode(value, out)) throw BadInput("not base64url");
    return out;
}
detail::Keys pinned(const Json& keys) {
    detail::Keys out;
    for (auto it = keys.begin(); it != keys.end(); ++it) out.emplace_back(it.key(), b64u_arg(it.value().get<std::string>()));
    return out;
}

// --- vectors ---

Json vector(const std::string& group, const Json& c) {
    try {
        if (group == "base64url") {
            Bytes out;
            if (!detail::b64u_decode(&arg(c, "text"), out)) return {{"error", "INVALID"}};
            return {{"hex", detail::hex(out)}};
        }
        if (group == "device_id") return {{"hwid", detail::hex(detail::compute_hwid(text(c, "app_id"), hex_arg(c, "raw_fingerprint_hex")))}};
        if (group == "version_order") return {{"older", detail::version_older(text(c, "a"), text(c, "b"))}};
        if (group == "file_name") return {{"allowed", detail::safe_file_name(arg(c, "name"))}};
        if (group == "download_address") {
            const auto [address, own] = detail::download_address(text(c, "server_url"), arg(c, "url"));
            return {{"address", address}, {"own", own}};
        }
        if (group == "file") {
            const auto folder = std::filesystem::temp_directory_path() / detail::widen("wardfix-cpp-vector-" + detail::random_hex(8));
            std::filesystem::create_directories(folder);
            const auto path = folder / L"file";
            detail::write_file_atomically(path, b64u_arg(text(c, "content_b64u")));
            const auto problem = detail::file_problem(path, arg(c, "size").get<std::int64_t>(), text(c, "sha256"));
            std::error_code ignored;
            std::filesystem::remove_all(folder, ignored);
            return {{"result", problem.empty() ? "ok" : problem}};
        }
        if (group == "handshake") {
            const auto hs = detail::finish_handshake(text(c, "answer_utf8"), pinned(arg(c, "public_keys")), text(c, "owner_id"), text(c, "app_id"),
                                                     text(c, "version"), hex_arg(c, "hwid"), hex_arg(c, "client_private"),
                                                     hex_arg(c, "client_nonce"));
            if (!hs.session) {
                const Json* code = detail::field(hs.body, "code");
                return {{"ok", false}, {"code", code != nullptr ? *code : Json("ERROR")}};
            }
            return {{"ok", true},
                    {"k_c2s", detail::hex(hs.session->k_c2s)},
                    {"k_s2c", detail::hex(hs.session->k_s2c)},
                    {"session_id", detail::hex(hs.session->id)},
                    {"server_time", arg(hs.body, "server_time")}};
        }
        if (group == "call_request")
            return {{"frame", detail::hex(detail::encode_request(hex_arg(c, "k_c2s"), hex_arg(c, "session_id"), arg(c, "counter").get<std::uint64_t>(),
                                                                 text(c, "plaintext_utf8")))}};
        if (group == "call_answer")
            return {{"plaintext_utf8", detail::decode_response(hex_arg(c, "frame"), hex_arg(c, "k_s2c"), b64u_arg(text(c, "public_key")),
                                                               hex_arg(c, "session_id"), arg(c, "counter").get<std::uint64_t>())}};
        if (group == "key_changes")
            return {{"key_id", detail::key_id(detail::follow_key_changes(text(c, "app_id"), b64u_arg(text(c, "built_in")), arg(c, "changes")).first)}};
        if (group == "release") {
            const Json& answer = arg(c, "answer");
            const auto key = detail::current_release_key(text(c, "app_id"), b64u_arg(text(c, "built_in")), Json::array(), arg(answer, "key_changes")).first;
            if (arg(answer, "release").is_null()) return {{"result", "none"}};
            detail::ReleaseContext context;
            context.app_id = text(c, "app_id");
            context.platform = text(c, "platform");
            context.channel = text(c, "channel");
            context.version = text(c, "version");
            context.highest_installed = arg(c, "highest_installed").get<std::int64_t>();
            context.installed_version = text(c, "installed_version");
            context.now = arg(c, "now").get<std::int64_t>();
            return {{"result", detail::check_release(arg(answer, "release"), key, context).first}};
        }
        if (group == "offline_pass") {
            const auto [reason, doc] = detail::open_pass(&arg(c, "answer"), pinned(arg(c, "public_keys")), text(c, "app_id"), text(c, "hwid"));
            if (!doc) return {{"reason", reason}, {"level", 0}};
            const Json& seen = arg(c, "latest_seen");
            const auto judged = detail::judge_pass(*doc, arg(c, "now").get<std::int64_t>(),
                                                   seen.is_null() ? std::nullopt : std::optional<std::int64_t>(seen.get<std::int64_t>()));
            return {{"reason", judged.first}, {"level", judged.second}};
        }
        return {{"error", "UNSUPPORTED"}};
    } catch (const UpdateError& e) {
        return {{"error", e.code()}};
    } catch (const SDKError& e) {
        return {{"error", e.name()}};
    }
}

// --- the live part ---

class Driver {
public:
    std::unique_ptr<Client> client;
    std::optional<Update> update;
    std::map<std::string, Notice> notices;
    std::mutex invalid_mutex;
    std::shared_ptr<std::vector<std::string>> invalid = std::make_shared<std::vector<std::string>>();

    static Json user_json(const User& u) { return {{"username", u.username}, {"level", u.level}, {"offline", u.offline}}; }
    Client& c() {
        if (!client) throw SDKError("no client: call start first");
        return *client;
    }

    Json run(const std::string& cmd, const Json& r) {
        if (cmd == "hello") {
            std::string language = "C++17";
#if defined(__clang__)
            language += ", clang " __clang_version__;
#elif defined(__GNUC__)
            language += ", g++ " __VERSION__;
#endif
            return {{"sdk", "cpp"}, {"sdk_version", sdk_version}, {"language", language}, {"platform", detail::detect_platform()},
                    {"missing", Json::array()}};
        }
        if (cmd == "vector") return vector(text(r, "group"), arg(r, "case"));
        if (cmd == "start") {
            close();
            const Json* offset = detail::field(r, "clock_offset");
            detail::set_clock_offset(offset != nullptr && offset->is_number() ? offset->get<double>() : 0);
            update.reset();
            {
                std::lock_guard<std::mutex> g(invalid_mutex);
                invalid = std::make_shared<std::vector<std::string>>();
            }
            Options options;
            const Json* platform = detail::field(r, "platform");
            options.platform = platform != nullptr && platform->is_string() ? platform->get<std::string>() : "windows-x64";
            const Json* channel = detail::field(r, "channel");
            if (channel != nullptr && channel->is_string()) options.channel = channel->get<std::string>();
            const Json* timeout = detail::field(r, "timeout");
            options.timeout = std::chrono::milliseconds(static_cast<long long>((timeout && timeout->is_number() ? timeout->get<double>() : 5) * 1000));
            const Json* heartbeat = detail::field(r, "heartbeat");
            options.heartbeat_interval =
                std::chrono::milliseconds(static_cast<long long>((heartbeat && heartbeat->is_number() ? heartbeat->get<double>() : 0) * 1000));
            options.state_dir = detail::path_of(text(r, "state_dir"));
            options.fingerprint = hex_arg(r, "fingerprint_hex");
            options.client_hash = std::string();
            auto list = invalid;
            options.on_invalid = [this, list](const std::string& reason) {
                std::lock_guard<std::mutex> g(invalid_mutex);
                list->push_back(reason);
            };
            client = std::make_unique<Client>(Config::from_json(detail::dump(arg(r, "config"))), text(r, "version"), std::move(options));
            return {{"hwid", client->hwid()}};
        }
        if (cmd == "clock") {
            detail::set_clock_offset(arg(r, "offset").get<double>());
            return Json::object();
        }
        if (cmd == "license") return user_json(c().license(text(r, "key")));
        if (cmd == "login") return user_json(c().login(text(r, "username"), text(r, "password")));
        if (cmd == "register") {
            const Json* key = detail::field(r, "key");
            return user_json(c().register_user(text(r, "username"), text(r, "password"), key && key->is_string() ? key->get<std::string>() : ""));
        }
        if (cmd == "check") return user_json(c().check());
        if (cmd == "status") {
            const auto o = c().offline_status();
            const auto latest = c().latest();
            Json reasons;
            {
                std::lock_guard<std::mutex> g(invalid_mutex);
                reasons = *invalid;
            }
            return {{"authenticated", c().authenticated()},
                    {"offline", c().offline()},
                    {"notices_waiting", c().notices_waiting()},
                    {"latest", latest ? Json{{"version", latest->version}, {"sequence", latest->sequence}, {"security", latest->security}} : Json()},
                    {"invalid", reasons},
                    {"state_ok", c().state_error().empty()},
                    {"pass", {{"usable", o.usable}, {"reason", o.reason}, {"seconds_left", o.seconds_left}, {"level", o.level}}}};
        }
        if (cmd == "check_update") {
            update.reset();
            const Json* key = detail::field(r, "key");
            update = c().check_update(key && key->is_string() ? key->get<std::string>() : "");
            if (!update) return {{"update", nullptr}};
            const auto& u = *update;
            return {{"update",
                     {{"id", u.id}, {"version", u.version}, {"sequence", u.sequence}, {"security", u.security}, {"file_name", u.file_name},
                      {"size", u.size}, {"sha256", u.sha256}, {"download_refused", u.download_refused}}}};
        }
        if (cmd == "download") {
            if (!update) throw NoUpdate();
            const Json* folder = detail::field(r, "folder");
            const auto path = c().download_update(*update, folder && folder->is_string() ? detail::path_of(folder->get<std::string>())
                                                                                          : std::filesystem::path());
            return {{"path", detail::utf8_of(path)}};
        }
        if (cmd == "verify_file") {
            if (!update) throw NoUpdate();
            c().verify_file(detail::path_of(text(r, "path")), *update);
            return Json::object();
        }
        if (cmd == "report") {
            if (!update) throw NoUpdate();
            const Json* d = detail::field(r, "detail");
            return {{"delivered", c().report_update(*update, text(r, "state"), d && d->is_string() ? d->get<std::string>() : "")}};
        }
        if (cmd == "list_notices") {
            const Json* l = detail::field(r, "language");
            const auto found = c().notices(l && l->is_string() ? l->get<std::string>() : "en");
            notices.clear();
            Json list = Json::array();
            for (const auto& n : found) {
                notices[n.id] = n;
                list.push_back({{"id", n.id}, {"created_at", n.created_at}, {"severity", n.severity}, {"exploited", n.exploited},
                                {"subject", n.subject}, {"body", n.body}, {"versions", n.versions}, {"fixed_in", n.fixed_in},
                                {"release_id", n.release_id}});
            }
            return {{"notices", list}};
        }
        if (cmd == "notice_shown") {
            const auto found = notices.find(text(r, "notice"));
            if (found == notices.end()) throw BadInput("unknown notice");
            c().notice_shown(found->second);
            return Json::object();
        }
        if (cmd == "forget") {
            c().forget();
            return Json::object();
        }
        if (cmd == "logout") {
            c().logout();
            return Json::object();
        }
        if (cmd == "close") return close();
        throw std::out_of_range("UnknownCommand");
    }

    Json close() {
        if (client) {
            client->close();
            client.reset();
        }
        return Json::object();
    }
};

Json answer(Driver& driver, const std::string& line) {
    Json number = nullptr;
    try {
        auto request = detail::parse_object(line);
        if (!request) return {{"id", nullptr}, {"ok", false}, {"error", {{"name", "Unexpected input"}}}};
        if (const Json* id = detail::field(*request, "id")) number = *id;
        const std::string cmd = detail::text_or_empty(*request, "cmd");
        return {{"id", number}, {"ok", true}, {"result", driver.run(cmd, *request)}};
    } catch (const SDKError& e) {
        Json error = {{"name", e.name()}};
        if (const auto* a = dynamic_cast<const AuthError*>(&e)) error["code"] = a->code();
        if (const auto* u = dynamic_cast<const UpdateError*>(&e)) error["code"] = u->code();
        if (const auto* n = dynamic_cast<const NetworkError*>(&e); n != nullptr && !n->offline().empty()) error["offline"] = n->offline();
        if (const auto* r = dynamic_cast<const RateLimitedError*>(&e); r != nullptr && r->retry_after() != 0) error["retry_after"] = r->retry_after();
        return {{"id", number}, {"ok", false}, {"error", error}};
    } catch (const std::out_of_range& e) {
        if (std::string(e.what()) == "UnknownCommand") return {{"id", number}, {"ok", false}, {"error", {{"name", "UnknownCommand"}}}};
        return {{"id", number}, {"ok", false}, {"error", {{"name", "Unexpected std::out_of_range"}}}};
    } catch (const BadInput&) {
        return {{"id", number}, {"ok", false}, {"error", {{"name", "Unexpected BadInput"}}}};
    } catch (const std::exception&) {
        return {{"id", number}, {"ok", false}, {"error", {{"name", "Unexpected std::exception"}}}};
    } catch (...) {
        return {{"id", number}, {"ok", false}, {"error", {{"name", "Unexpected error"}}}};
    }
}

}  // namespace

int main() {
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    Driver driver;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos) continue;
        const std::string out = detail::dump(answer(driver, line)) + "\n";
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
    }
    driver.close();
    return 0;
}
