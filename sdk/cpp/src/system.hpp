// What the SDK needs from the operating system: clock, texts in the system's form, files, locks, the device and the program.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace wardfix::detail {

// --- clock ---
/// The computer's clock in Unix seconds, plus the offset the conformance driver sets. Everything that depends on the date asks here.
std::int64_t now();
void set_clock_offset(double seconds);

// --- texts ---
std::wstring widen(std::string_view utf8);
std::string narrow(std::wstring_view wide);
std::filesystem::path path_of(std::string_view utf8);
std::string utf8_of(const std::filesystem::path& path);
/// An environment variable, "" if it is not set.
std::string environment(const char* name);

// --- errors of the disk ---
/// A failure of the system. `kind` is a short name without any path in it ("PermissionError", "FileNotFoundError", "OSError").
class OsError : public std::runtime_error {
public:
    OsError(unsigned long code, const char* what);
    unsigned long code() const noexcept { return code_; }
    const char* kind() const noexcept;
    bool not_found() const noexcept;
    bool disk_full() const noexcept;

private:
    unsigned long code_;
};

// --- files ---
/// The content, at most `limit` + 1 bytes. Nothing if the file is not there. OsError for other problems.
std::optional<std::string> read_file(const std::filesystem::path& path, std::size_t limit);
/// Complete or not at all: a new file under a random name, created exclusively, flushed to the disk, then renamed over the old one.
void write_file_atomically(const std::filesystem::path& path, std::string_view data);
/// Creates the folder and its parents. OsError if that does not work.
void make_folders(const std::filesystem::path& folder);
/// Deletes a file, trying for up to a second when a virus scanner holds it. Never throws.
void delete_file(const std::filesystem::path& path) noexcept;
/// Moves a file over another one, trying for up to a second. OsError.
void replace_file(const std::filesystem::path& from, const std::filesystem::path& to);
/// The size of a file, 0 if it is not there.
std::int64_t file_size(const std::filesystem::path& path) noexcept;
/// Free bytes for the user in this folder, or -1 if unknown.
std::int64_t free_space(const std::filesystem::path& folder) noexcept;

/// A file that is open for appending a download.
class AppendFile {
public:
    /// `fresh`: create it, and fail if it is there already. Otherwise open what is there.
    AppendFile(const std::filesystem::path& path, bool fresh);
    ~AppendFile();
    AppendFile(const AppendFile&) = delete;
    AppendFile& operator=(const AppendFile&) = delete;
    void write(std::string_view data);
    void flush();
    void close() noexcept;

private:
    void* handle_;
};

/// A lock between processes on a file, given back by the system when the process dies (LockFileEx). `held()` is false when it could
/// not be taken within `wait`; then the caller decides.
class FileLock {
public:
    FileLock(const std::filesystem::path& path, std::chrono::milliseconds wait);
    ~FileLock();
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    bool held() const noexcept { return held_; }

private:
    void* handle_ = nullptr;
    bool held_ = false;
};

// --- the device and the program ---
/// SPEC.md section 3: the system the process runs as.
std::string detect_platform();
/// SPEC.md section 4.
std::string raw_fingerprint();
/// SPEC.md section 13. Empty if there is none.
std::filesystem::path default_state_folder();
/// Hex SHA-256 of the running program file, or "" if it cannot be read.
std::string program_hash();
/// A random name piece for temporary files.
std::string random_hex(std::size_t bytes);

}  // namespace wardfix::detail
