// The state file of SPEC.md section 13. A problem with the disk never stops the program: then the values live in memory until it
// ends, and error() says why.
#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "json.hpp"

namespace wardfix::detail {

inline constexpr const char* state_format = "wardfix/state/v1";

/// installed_sequence never goes down, installed_version never becomes older.
void mark_installed(Json& data, std::int64_t sequence, const std::string& version);

class State {
public:
    /// `folder` empty: memory only.
    State(const std::filesystem::path& folder, std::string app_id, std::string hwid_hex);
    /// The state as it is now. Never waits for the disk.
    std::shared_ptr<const Json> data() const;
    /// Read again, edit, write: a second copy of the program may have written in the meantime.
    void change(const std::function<void(Json&)>& edit);
    std::string error() const;
    const std::filesystem::path& folder() const noexcept { return folder_; }
    std::filesystem::path path() const { return folder_ / L"state.json"; }
    /// Only what has the right shape. The file belongs to the user, so it can contain anything.
    Json clean(const Json& raw) const;

private:
    std::optional<Json> read();
    void write(const Json& data);
    void set_error(std::string text);

    std::filesystem::path folder_;
    std::string app_id_, hwid_;
    std::mutex change_;
    mutable std::mutex view_;
    std::shared_ptr<const Json> data_;
    std::string error_;
};

}  // namespace wardfix::detail
