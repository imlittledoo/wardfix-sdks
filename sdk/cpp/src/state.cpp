#include "state.hpp"

#include <algorithm>

#include "protocol.hpp"
#include "system.hpp"

namespace wardfix::detail {

namespace {

constexpr std::size_t max_state = 1024 * 1024;

/// The named text fields of an object, each at most `limit` characters; nothing if one is missing or of another kind.
std::optional<Json> strings(const Json* value, std::initializer_list<const char*> names, std::size_t limit) {
    if (value == nullptr || !value->is_object()) return std::nullopt;
    Json out = Json::object();
    for (const char* name : names) {
        const Json* v = field(*value, name);
        if (v == nullptr || !v->is_string() || count_chars(v->get_ref<const std::string&>()) > limit) return std::nullopt;
        out[name] = *v;
    }
    return out;
}

bool valid_app_folder(const std::string& app_id) {
    return !app_id.empty() && app_id.size() <= 64 && std::all_of(app_id.begin(), app_id.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-';
    });
}

std::int64_t int_or_zero(const Json& data, const char* name) { return int_field(data, name, 0, max_time).value_or(0); }

}  // namespace

void mark_installed(Json& data, std::int64_t sequence, const std::string& version) {
    data["installed_sequence"] = std::max(sequence, int_or_zero(data, "installed_sequence"));
    if (valid_version(version)) data["installed_version"] = newer_version(text_or_empty(data, "installed_version"), version);
}

State::State(const std::filesystem::path& folder, std::string app_id, std::string hwid_hex)
    : app_id_(std::move(app_id)), hwid_(std::move(hwid_hex)) {
    if (!folder.empty() && valid_app_folder(app_id_)) folder_ = folder / widen(app_id_);
    data_ = std::make_shared<const Json>(read().value_or(Json::object()));
}

std::shared_ptr<const Json> State::data() const {
    std::lock_guard<std::mutex> lock(view_);
    return data_;
}

std::string State::error() const {
    std::lock_guard<std::mutex> lock(view_);
    return error_;
}

void State::set_error(std::string text) {
    std::lock_guard<std::mutex> lock(view_);
    error_ = std::move(text);
}

Json State::clean(const Json& raw) const {
    Json out = Json::object();
    if (!raw.is_object() || text_or_empty(raw, "format") != state_format || !field(raw, "app_id") || !field(raw, "app_id")->is_string() ||
        text_or_empty(raw, "app_id") != app_id_)
        return out;
    const Json* changes = field(raw, "key_changes");
    if (changes != nullptr && changes->is_array() && !changes->empty() && changes->size() <= max_key_changes) {
        Json kept = Json::array();
        for (const auto& c : *changes) {
            auto one = strings(&c, {"statement", "signature"}, 6000);
            if (!one) {
                kept = Json();
                break;
            }
            kept.push_back(std::move(*one));
        }
        if (kept.is_array()) out["key_changes"] = std::move(kept);
    }
    const Json* hwid = field(raw, "hwid");
    if (hwid == nullptr || !hwid->is_string() || *hwid != hwid_) return out;  // copied from another computer: only what proves itself
    if (auto v = strings(field(raw, "installation"), {"id", "token"}, 120)) out["installation"] = std::move(*v);
    if (auto v = strings(field(raw, "offline_pass"), {"pass", "sig", "kid"}, 100000)) out["offline_pass"] = std::move(*v);
    if (auto v = strings(field(raw, "report"), {"release_id", "state", "detail"}, 200)) out["report"] = std::move(*v);
    const Json* update = field(raw, "update");
    if (update != nullptr && update->is_object()) {
        const auto sequence = int_field(*update, "sequence", 1, max_sequence);
        auto v = strings(update, {"release_id", "version"}, 64);
        if (sequence && v) {
            (*v)["sequence"] = *sequence;
            out["update"] = std::move(*v);
        }
    }
    if (auto v = int_field(raw, "latest_seen", 1, max_time)) out["latest_seen"] = *v;
    if (auto v = int_field(raw, "installed_sequence", 1, max_sequence)) out["installed_sequence"] = *v;
    if (valid_version(field(raw, "installed_version"))) out["installed_version"] = *field(raw, "installed_version");
    return out;
}

std::optional<Json> State::read() {
    if (folder_.empty()) return std::nullopt;
    try {
        const auto raw = read_file(path(), max_state);
        if (!raw || raw->size() > max_state) return std::nullopt;
        const auto parsed = parse_object(*raw);
        if (!parsed) return std::nullopt;  // damaged: start again
        return clean(*parsed);
    } catch (const OsError& error) {
        set_error(error.kind());
        return std::nullopt;
    }
}

void State::write(const Json& data) {
    Json whole = data;
    whole["format"] = state_format;
    whole["app_id"] = app_id_;
    whole["hwid"] = hwid_;
    write_file_atomically(path(), dump(whole));
}

void State::change(const std::function<void(Json&)>& edit) {
    std::lock_guard<std::mutex> lock(change_);
    const auto memory = data();
    Json result;
    if (folder_.empty()) {
        result = *memory;
        edit(result);
    } else {
        try {
            make_folders(folder_);
            FileLock file_lock(folder_ / L"state.lock", std::chrono::milliseconds(2000));  // not held after 2 s: go on without it
            const auto disk = read();
            result = disk ? *disk : *memory;
            const auto highest = std::max(int_or_zero(*memory, "installed_sequence"), int_or_zero(result, "installed_sequence"));
            if (highest > 0) result["installed_sequence"] = highest;
            const auto newest = newer_version(text_or_empty(*memory, "installed_version"), text_or_empty(result, "installed_version"));
            if (!newest.empty()) result["installed_version"] = newest;
            edit(result);
            if (!disk || result != *disk) write(result);
            set_error("");
        } catch (const OsError& error) {
            set_error(error.kind());
            result = *memory;
            edit(result);
        }
    }
    std::lock_guard<std::mutex> view(view_);
    data_ = std::make_shared<const Json>(std::move(result));
}

}  // namespace wardfix::detail
