// Wardfix SDK for C++17, protocol wardfix/v1. The rules it follows are in sdk/SPEC.md; how to use it is in README.md.
//
// All text is UTF-8. Paths are std::filesystem::path. Times are Unix times in seconds.
// Every error the SDK raises is a wardfix::SDKError. No error text contains a license key, a password, a token or a download link.
#ifndef WARDFIX_WARDFIX_HPP
#define WARDFIX_WARDFIX_HPP

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace wardfix {

inline constexpr const char* sdk_version = "1.0.0";

namespace detail {
struct Offer;
struct ErrorAccess;
}

// --- errors ---------------------------------------------------------------------------------------------------------

/// The base of all others. Used by itself for wrong settings.
class SDKError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
    /// The name of the error as in SPEC.md, for example "NetworkError".
    virtual const char* name() const noexcept { return "SDKError"; }
};

/// Nobody answered, or not in the right form for HTTP.
class NetworkError : public SDKError {
public:
    explicit NetworkError(const std::string& what, std::string offline = {}) : SDKError(what), offline_(std::move(offline)) {}
    const char* name() const noexcept override { return "NetworkError"; }
    /// After a sign-in or check(): why the offline pass did not help ("no_pass", "expired", "clock_turned_back", "other_user" ...).
    /// Empty for every other call.
    const std::string& offline() const noexcept { return offline_; }

private:
    friend struct detail::ErrorAccess;
    std::string offline_;
};

/// The answer is not genuine. Never try again by yourself, and never go on as if it were fine.
class IntegrityError : public SDKError {
public:
    using SDKError::SDKError;
    const char* name() const noexcept override { return "IntegrityError"; }
};

/// The session is over and could not be renewed, or nobody is signed in.
class SessionExpiredError : public SDKError {
public:
    using SDKError::SDKError;
    const char* name() const noexcept override { return "SessionExpiredError"; }
};

/// The real license server refused. `message()` is a text of the company: show it.
class AuthError : public SDKError {
public:
    AuthError(std::string code, std::string message, std::string data_json = "{}")
        : SDKError(message.empty() ? code : code + ": " + message), code_(std::move(code)), message_(std::move(message)),
          data_json_(std::move(data_json)) {}
    const char* name() const noexcept override { return "AuthError"; }
    const std::string& code() const noexcept { return code_; }
    const std::string& message() const noexcept { return message_; }
    /// More about the refusal, as a JSON object.
    const std::string& data_json() const noexcept { return data_json_; }

private:
    friend struct detail::ErrorAccess;
    std::string code_, message_, data_json_;
    bool handled_ = false;
};

/// Codes RATE_LIMITED and BLOCKED.
class RateLimitedError : public AuthError {
public:
    RateLimitedError(std::string code, std::string message, std::int64_t retry_after)
        : AuthError(std::move(code), std::move(message), "{\"retry_after\":" + std::to_string(retry_after) + "}"),
          retry_after_(retry_after) {}
    const char* name() const noexcept override { return "RateLimitedError"; }
    /// Seconds to wait, 0 if the server did not say.
    std::int64_t retry_after() const noexcept { return retry_after_; }

private:
    std::int64_t retry_after_;
};

/// Code UPDATE_REQUIRED: this version of the program is below the minimum. check_update() still works.
class UpdateRequiredError : public AuthError {
public:
    UpdateRequiredError(std::string message, std::string download_url)
        : AuthError("UPDATE_REQUIRED", std::move(message)), download_url_(std::move(download_url)) {}
    const char* name() const noexcept override { return "UpdateRequiredError"; }
    const std::string& download_url() const noexcept { return download_url_; }

private:
    std::string download_url_;
};

/// Code MAINTENANCE.
class MaintenanceError : public AuthError {
public:
    explicit MaintenanceError(std::string message) : AuthError("MAINTENANCE", std::move(message)) {}
    const char* name() const noexcept override { return "MaintenanceError"; }
};

/// An update was refused or could not be fetched. This is not "no update": somebody may be holding a fix back, so show it.
class UpdateError : public SDKError {
public:
    explicit UpdateError(std::string code);
    const char* name() const noexcept override { return "UpdateError"; }
    const std::string& code() const noexcept { return code_; }
    const std::string& message() const noexcept { return message_; }

private:
    std::string code_, message_;
};

// --- settings ---------------------------------------------------------------------------------------------------------

struct PublicKey {
    std::string kid;
    std::string key;  ///< base64url of 32 bytes
};

/// What the dashboard writes into sdk-config.json. Public values only. Build them into the program or ship the file with it, but
/// never load them from the server while the program runs: the keys are what makes a false server visible.
struct Config {
    std::string server_url;
    std::string owner_id;
    std::string app_id;
    std::int64_t protocol = 1;
    std::vector<PublicKey> public_keys;
    std::string release_public_key;  ///< empty: every update check fails with NO_RELEASE_KEY
    std::string channel = "stable";
    std::string domain;  ///< if set, replaces server_url, like the environment variable WARDFIX_DOMAIN

    static Config from_json(const std::string& text);
    static Config from_file(const std::filesystem::path& path);
};

struct Options {
    /// Which file an update must have, for example "windows-x64". Empty: the system this process runs as.
    std::string platform;
    /// "stable" or "beta". Empty: as in the configuration.
    std::string channel;
    /// Time limit for one wait. A whole call takes at most three times that (get_payload: at least 10 minutes).
    std::chrono::milliseconds timeout{10000};
    /// How often access is checked again in the background. 0: never.
    std::chrono::milliseconds heartbeat_interval{60000};
    /// Called once, from the background thread, when access ended while the program was running. The reason is an error code such as
    /// USER_BANNED or NETWORK. If this is empty, the process ends with status 1.
    std::function<void(const std::string& reason)> on_invalid;
    /// Receives a line now and then about something that went wrong in the background. Do not call the client from here.
    std::function<void(const std::string& line)> on_log;
    /// Folder for the state file. Not set: the usual folder of the system. An empty path: keep everything in memory.
    std::optional<std::filesystem::path> state_dir;
    /// "system" uses the proxy of the system, "" none, "http://host:port" names one. A proxy that asks for a password is not supported.
    std::string proxy = "system";
    /// More certificates to trust (PEM), for a company network. Those of the system are trusted already.
    std::filesystem::path ca_file;
    /// Your own fingerprint of this computer (any bytes) instead of the one the SDK builds.
    std::optional<std::string> fingerprint;
    /// Hex SHA-256 of the program file. Not set: the SDK reads the running program. Empty: send none.
    std::optional<std::string> client_hash;
};

// --- answers ------------------------------------------------------------------------------------------------------------

struct Tier {
    std::string name;
    int level = 0;
    std::optional<std::int64_t> expires_at;  ///< not set: never
    bool active = false;
};

struct User {
    std::string username;
    int level = 0;  ///< the highest level among the active tiers
    std::vector<Tier> tiers;
    std::optional<std::int64_t> created_at;
    std::optional<std::int64_t> last_login;
    bool offline = false;  ///< true: read from the offline pass, because the server could not be reached

    bool has_level(int wanted) const noexcept { return level >= wanted; }
    /// The tier with this name, or nullptr.
    const Tier* tier(const std::string& name) const noexcept;
};

struct OfflineStatus {
    bool usable = false;
    std::string reason = "no_pass";  ///< "valid", "no_pass", "expired", "clock_turned_back", ...
    std::optional<std::int64_t> until;
    std::int64_t seconds_left = 0;
    int level = 0;
};

struct Latest {
    std::string version;
    std::int64_t sequence = 0;
    bool security = false;
};

struct Support {
    std::optional<std::int64_t> ends_at;
    bool ended = false;
};

/// A message about a security flaw. `subject` and `body` are plain text: never show them as HTML.
struct Notice {
    std::string id;
    std::int64_t created_at = 0;
    std::string severity;
    bool exploited = false;
    std::string subject;
    std::string body;
    std::vector<std::string> versions;
    std::string fixed_in;
    std::string release_id;
};

/// A newer version whose signature was checked. `notes` and `published_at` are not covered by that signature.
struct Update {
    std::string id;
    std::string version;
    std::int64_t sequence = 0;
    std::string channel;
    bool security = false;
    std::string file_name;
    std::int64_t size = 0;
    std::string sha256;
    std::int64_t expires_at = 0;
    std::string notes;
    std::optional<std::int64_t> published_at;
    std::string download_refused;  ///< "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED"

    bool can_download() const noexcept { return download_refused.empty(); }

    /// The signed statement and the private link. Only the SDK looks inside.
    std::shared_ptr<const detail::Offer> offer;
};

struct ProxyResponse {
    int status = 0;
    std::string content_type;
    std::string body;
};

/// A parameter of Client::call().
class Value {
public:
    enum class Kind { text, integer, number, boolean };
    Value(const char* v) : kind_(Kind::text), text_(v ? v : "") {}
    Value(std::string v) : kind_(Kind::text), text_(std::move(v)) {}
    Value(int v) : kind_(Kind::integer), integer_(v) {}
    Value(long v) : kind_(Kind::integer), integer_(v) {}
    Value(long long v) : kind_(Kind::integer), integer_(v) {}
    Value(double v) : kind_(Kind::number), number_(v) {}
    Value(bool v) : kind_(Kind::boolean), integer_(v ? 1 : 0) {}
    Kind kind() const noexcept { return kind_; }
    const std::string& text() const noexcept { return text_; }
    std::int64_t integer() const noexcept { return integer_; }
    double number() const noexcept { return number_; }
    bool boolean() const noexcept { return integer_ != 0; }

private:
    Kind kind_;
    std::string text_;
    std::int64_t integer_ = 0;
    double number_ = 0;
};
using Params = std::map<std::string, Value>;

// --- client ---------------------------------------------------------------------------------------------------------------

/// One connection of your program to its license server. All functions can be called from every thread. Calls to the server wait for
/// each other and block; the functions that only tell something (user(), offline_status() ...) never wait for the network.
///
/// The destructor signs out and waits a few seconds at most. Let it run, or call close(), before the program ends.
class Client {
public:
    /// `version` is the version of your program. Sends nothing yet. SDKError if a setting is wrong.
    Client(const Config& config, const std::string& version, Options options = {});
    ~Client();
    Client(Client&&) noexcept;
    Client& operator=(Client&&) noexcept;
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    /// Sign in with a license key alone. Without a connection the offline pass of this computer stands in.
    User license(const std::string& key);
    /// Sign in with an account. Without a connection the pass of the same account stands in; the password cannot be checked then.
    User login(const std::string& username, const std::string& password);
    /// Make an account and sign in ("register" is a reserved word in C++). Needs the server.
    User register_user(const std::string& username, const std::string& password, const std::string& key = {});
    /// Add another key to the account that is signed in.
    User redeem(const std::string& key);
    /// Ask now whether access is still valid. The heartbeat does this by itself.
    User check();

    std::string get_var(const std::string& name);
    std::string get_user_var(const std::string& name);
    void set_user_var(const std::string& name, const std::string& value);
    /// A protected file, decrypted, in memory.
    std::string get_payload(const std::string& name);
    /// A call to an API of the company through the license server.
    ProxyResponse call(const std::string& name, const Params& params = {});
    /// The same with the parameters as a JSON object.
    ProxyResponse call_json(const std::string& name, const std::string& params_json);
    /// One line for the event log of the product, at most 256 characters.
    void log(const std::string& message);
    /// Ban this customer and this computer for good, if the company allows it. There is no way back from here.
    void selfban(const std::string& reason = {});

    /// End the session and the heartbeat. The offline pass stays; see forget(). Afterwards somebody can sign in again. If the server
    /// could not be told, this throws, but nobody is signed in here any more all the same.
    void logout();
    /// Remove the offline pass and the installation token from this computer.
    void forget();
    /// Sign out and stop everything. Never throws. Afterwards the client cannot be used any more.
    void close() noexcept;

    /// The newest release for this computer if it is newer than this program, otherwise nothing. Works without a sign-in. `key`: a
    /// license key somebody typed in, for a computer that never signed in. UpdateError if an update cannot be trusted.
    std::optional<Update> check_update(const std::string& key = {});
    /// Fetch the file, check its size and hash, and return its path. Starts, installs and unpacks nothing. Waits until the file is
    /// there, so call it from a worker thread. `progress(done, total)` is called now and then from the same thread; an exception from
    /// it stops the download and reaches you, and the next attempt goes on from there.
    std::filesystem::path download_update(const Update& update, const std::filesystem::path& folder = {},
                                          const std::function<void(std::int64_t done, std::int64_t total)>& progress = {});
    /// Check a downloaded file again, right before you start it. UpdateError if it is not the signed one.
    void verify_file(const std::filesystem::path& path, const Update& update);
    /// `state` is "downloaded", "installed" or "failed". The SDK reports the first two by itself; use this when your installer failed.
    /// `detail`: at most 200 characters, no personal data. False: not delivered yet, the SDK tries again later.
    bool report_update(const Update& update, const std::string& state, const std::string& detail = {});

    /// Security notices for this installation, oldest first. `language` is "en" or "fr".
    std::vector<Notice> notices(const std::string& language = "en");
    /// A person has seen this notice.
    void notice_shown(const Notice& notice);

    /// Could the program go on without a connection, and for how long? Asks nobody.
    OfflineStatus offline_status() const;
    std::optional<User> user() const;
    bool authenticated() const;
    bool offline() const;
    int notices_waiting() const;
    /// A hint from the last check that check_update() is worth a call. Not checked.
    std::optional<Latest> latest() const;
    std::optional<Support> support() const;
    /// Time of the last signed answer.
    std::optional<std::int64_t> server_time() const;
    /// Why the state file could not be read or written the last time, or "".
    std::string state_error() const;
    /// The device ID, 64 hex digits, as the dashboard shows it.
    std::string hwid() const;
    const std::string& platform() const;

    /// The inside of the client. Not part of the interface; it is named here only so that the SDK's own files can reach it.
    class Impl;

private:
    std::shared_ptr<Impl> impl_;
};

}  // namespace wardfix

#endif
