// The pure functions behind the vectors of SPEC.md section 14: no clock, no disk (except file_problem), no network.
// The conformance driver uses them directly; they are not part of the public interface.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "crypto.hpp"
#include "json.hpp"

namespace wardfix::detail {

inline constexpr const char* proto = "wardfix/v1";
inline constexpr std::size_t max_signed = 4096;
inline constexpr std::size_t max_pass = 65536;
inline constexpr std::size_t max_key_changes = 100;
inline constexpr std::int64_t max_sequence = 2000000000;
inline constexpr std::int64_t max_size = (std::int64_t{1} << 53) - 1;
inline constexpr std::int64_t max_time = std::int64_t{1} << 40;
inline constexpr std::int64_t clock_tolerance = 300;

/// The keys built into the program, in the order of the settings.
using Keys = std::vector<std::pair<std::string, Bytes>>;
const Bytes* find_key(const Keys& keys, std::string_view kid);

// --- encodings ---
std::string b64u(std::string_view data);
/// False for everything SPEC.md section 2 does not allow.
bool b64u_decode(std::string_view text, Bytes& out);
/// The same for a JSON value: false if it is not a string.
bool b64u_decode(const Json* value, Bytes& out);
Bytes lp(std::string_view data);
Bytes u64(std::uint64_t n);
Bytes signed_message(std::string_view kind, std::string_view body);
std::string key_id(std::string_view public_key);
Bytes compute_hwid(std::string_view app_id, std::string_view raw_fingerprint);

// --- texts ---
bool valid_version(const Json* value);
bool valid_version(std::string_view text);
bool valid_platform(std::string_view text);
bool valid_notice_id(const Json* value);
bool valid_sha256(const Json* value);
bool version_older(std::string_view a, std::string_view b);
/// The newer of two versions; "" stands for none.
std::string newer_version(const std::string& a, const std::string& b);
bool safe_file_name(const Json& name);
bool safe_file_name(std::string_view name);

// --- addresses ---
struct UrlParts {
    std::string scheme;    ///< small letters
    std::string netloc;
    std::string rest;      ///< path, query and fragment
    std::string hostname;  ///< small letters, without [ ]; empty: none
    long port = -1;        ///< -1: none
    bool port_bad = false; ///< not a number, or out of range
};
UrlParts split_url(std::string_view url);
bool is_local_host(std::string_view host);
/// (full address, is it on the license server) for the `url` of a download. UpdateError BAD_LINK when it is not allowed.
std::pair<std::string, bool> download_address(const std::string& server_url, const Json& url);
std::string external_address(const std::string& server_url, std::string_view url);
/// RFC 3986 section 5: `reference` read against `base`.
std::string join_url(const std::string& base, const std::string& reference);

// --- handshake and calls ---
struct Session {
    Bytes id, k_c2s, k_s2c, pub;
    std::uint64_t counter = 0;
    bool signed_in = false;
    std::chrono::steady_clock::time_point opened = std::chrono::steady_clock::now();
    Session() = default;
    Session(const Session&) = default;
    Session& operator=(const Session&) = default;
    ~Session() {
        wipe(k_c2s);
        wipe(k_s2c);
    }
};

struct Handshake {
    std::optional<Session> session;  ///< not set: the server refused, and `body` says why
    Json body;
};
/// The body is read only after its signature was checked. IntegrityError for everything that is not genuine.
Handshake finish_handshake(std::string_view content, const Keys& keys, std::string_view owner_id, std::string_view app_id,
                           std::string_view version, std::string_view hwid, std::string_view client_private, std::string_view client_nonce);
Bytes encode_request(std::string_view k_c2s, std::string_view session_id, std::uint64_t counter, std::string_view plain);
/// Checks counter and signature, then decrypts. IntegrityError on any failure.
Bytes decode_response(std::string_view frame, std::string_view k_s2c, std::string_view public_key, std::string_view session_id,
                      std::uint64_t counter);

// --- releases ---
/// (the key that counts, the statements followed). UpdateError BAD_KEY_CHANGE.
std::pair<Bytes, Json> follow_key_changes(const std::string& app_id, const Bytes& built_in, const Json& changes);
/// (the key that counts now, the statements to keep). The kept ones go first. UpdateError NO_RELEASE_KEY, BAD_KEY_CHANGE.
std::pair<Bytes, Json> current_release_key(const std::string& app_id, const Bytes& built_in, const Json& known, const Json& received);

struct ReleaseContext {
    std::string app_id, platform, channel, version;
    std::int64_t highest_installed = 0;
    std::int64_t now = 0;
    std::string installed_version;
};
/// ("update" or "current", manifest) for the `release` part of an answer; UpdateError for everything else.
std::pair<std::string, Json> check_release(const Json& offer, const Bytes& release_key, const ReleaseContext& context);

// --- offline pass ---
/// ("valid", document) for a genuine pass of this product and device, otherwise (reason, nothing). No dates yet.
std::pair<std::string, std::optional<Json>> open_pass(const Json* answer, const Keys& keys, const std::string& app_id,
                                                      const std::string& hwid_hex);
/// (reason, access level) of an opened pass at this moment.
std::pair<std::string, std::int64_t> judge_pass(const Json& doc, std::int64_t now, std::optional<std::int64_t> latest_seen);

// --- files ---
/// "" when the file on the disk has this size and SHA-256, otherwise WRONG_SIZE or WRONG_HASH.
std::string file_problem(const std::filesystem::path& path, std::int64_t size, const std::string& sha256_hex);

}  // namespace wardfix::detail
