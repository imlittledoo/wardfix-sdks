#include "system.hpp"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <thread>
#include <vector>

#include "crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

namespace wardfix::detail {

namespace {

std::atomic<std::int64_t> clock_offset_ms{0};

void pause_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

bool held_by_somebody(DWORD code) { return code == ERROR_ACCESS_DENIED || code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION; }

/// On Windows a virus scanner or a second copy can hold a file for a moment: try again for about a second.
template <typename Action>
bool patiently(Action action, DWORD& code) {
    for (const int pause : {20, 50, 100, 200, 400, 300, 0}) {
        if (action()) return true;
        code = GetLastError();
        if (!held_by_somebody(code) || pause == 0) return false;
        pause_ms(pause);
    }
    return false;
}

struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

std::wstring registry_text(HKEY root, const wchar_t* path, const wchar_t* name, bool& ok) {
    ok = false;
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) return {};
    DWORD type = 0, size = 0;
    std::wstring out;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 2, L'\0');
        DWORD got = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
        if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(buffer.data()), &got) == ERROR_SUCCESS) {
            out.assign(buffer.data(), got / sizeof(wchar_t));
            while (!out.empty() && out.back() == L'\0') out.pop_back();
            ok = true;
        }
    }
    RegCloseKey(key);
    return out;
}

bool registry_key_exists(HKEY root, const wchar_t* path) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

/// Python's str.strip() for the characters a registry value can sensibly carry.
std::wstring trimmed(std::wstring text) {
    const auto space = [](wchar_t c) {
        return c == L' ' || c == L'\t' || c == L'\n' || c == L'\r' || c == L'\v' || c == L'\f' || c == 0x1C || c == 0x1D || c == 0x1E ||
               c == 0x1F || c == 0x85 || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 ||
               c == 0x202F || c == 0x205F || c == 0x3000;
    };
    std::size_t start = 0, end = text.size();
    while (start < end && space(text[start])) ++start;
    while (end > start && space(text[end - 1])) --end;
    return text.substr(start, end - start);
}

}  // namespace

// --- clock ---

std::int64_t now() {
    using namespace std::chrono;
    const double seconds = duration<double>(system_clock::now().time_since_epoch()).count();
    return static_cast<std::int64_t>(std::floor(seconds + static_cast<double>(clock_offset_ms.load()) / 1000.0));
}

void set_clock_offset(double seconds) { clock_offset_ms.store(static_cast<std::int64_t>(std::llround(seconds * 1000.0))); }

// --- texts ---

std::wstring widen(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), &out[0], n);
    return out;
}

std::string narrow(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), &out[0], n, nullptr, nullptr);
    return out;
}

std::filesystem::path path_of(std::string_view utf8) { return std::filesystem::path(widen(utf8)); }
std::string utf8_of(const std::filesystem::path& path) { return narrow(path.native()); }

std::string environment(const char* name) {
    const std::wstring wide = widen(name);
    const DWORD n = GetEnvironmentVariableW(wide.c_str(), nullptr, 0);
    if (n == 0) return {};
    std::wstring value(n, L'\0');
    const DWORD got = GetEnvironmentVariableW(wide.c_str(), &value[0], n);
    value.resize(got);
    return narrow(value);
}

// --- errors ---

OsError::OsError(unsigned long code, const char* what) : std::runtime_error(what), code_(code) {}

const char* OsError::kind() const noexcept {
    if (held_by_somebody(code_)) return "PermissionError";
    if (not_found()) return "FileNotFoundError";
    if (disk_full()) return "DiskFull";
    return "OSError";
}

bool OsError::not_found() const noexcept { return code_ == ERROR_FILE_NOT_FOUND || code_ == ERROR_PATH_NOT_FOUND; }
bool OsError::disk_full() const noexcept { return code_ == ERROR_DISK_FULL || code_ == ERROR_HANDLE_DISK_FULL; }

// --- files ---

std::optional<std::string> read_file(const std::filesystem::path& path, std::size_t limit) {
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD code = 0;
    const bool opened = patiently(
        [&] {
            h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
            return h != INVALID_HANDLE_VALUE;
        },
        code);
    if (!opened) {
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND || code == ERROR_DIRECTORY) return std::nullopt;
        throw OsError(code, "cannot open the file");
    }
    Handle file(h);
    std::string out;
    std::string block(64 * 1024, '\0');
    while (out.size() <= limit) {
        DWORD got = 0;
        if (!ReadFile(file.h, &block[0], static_cast<DWORD>(block.size()), &got, nullptr)) throw OsError(GetLastError(), "cannot read the file");
        if (got == 0) break;
        out.append(block.data(), got);
    }
    if (out.size() > limit + 1) out.resize(limit + 1);
    return out;
}

void write_file_atomically(const std::filesystem::path& path, std::string_view data) {
    std::filesystem::path part = path;
    part += widen("." + std::to_string(GetCurrentProcessId()) + "-" + random_hex(4) + ".tmp");
    HANDLE h = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw OsError(GetLastError(), "cannot create the file");
    {
        Handle file(h);
        DWORD written = 0;
        const bool ok = WriteFile(file.h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size() &&
                        FlushFileBuffers(file.h);
        if (!ok) {
            const DWORD code = GetLastError();
            CloseHandle(file.h);
            file.h = INVALID_HANDLE_VALUE;
            delete_file(part);
            throw OsError(code, "cannot write the file");
        }
    }
    try {
        replace_file(part, path);
    } catch (...) {
        delete_file(part);
        throw;
    }
}

void make_folders(const std::filesystem::path& folder) {
    std::error_code error;
    std::filesystem::create_directories(folder, error);
    if (std::filesystem::is_directory(folder, error)) return;
    throw OsError(error ? static_cast<unsigned long>(error.value()) : ERROR_DIRECTORY, "cannot make the folder");
}

void delete_file(const std::filesystem::path& path) noexcept {
    DWORD code = 0;
    patiently([&] { return DeleteFileW(path.c_str()) != 0; }, code);
}

void replace_file(const std::filesystem::path& from, const std::filesystem::path& to) {
    DWORD code = 0;
    if (!patiently([&] { return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0; }, code))
        throw OsError(code, "cannot rename the file");
}

std::int64_t file_size(const std::filesystem::path& path) noexcept {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) return 0;
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    return static_cast<std::int64_t>((static_cast<std::uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow);
}

std::int64_t free_space(const std::filesystem::path& folder) noexcept {
    ULARGE_INTEGER available;
    if (!GetDiskFreeSpaceExW(folder.c_str(), &available, nullptr, nullptr)) return -1;
    return static_cast<std::int64_t>(available.QuadPart > static_cast<ULONGLONG>(INT64_MAX) ? INT64_MAX : available.QuadPart);
}

AppendFile::AppendFile(const std::filesystem::path& path, bool fresh) {
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, nullptr, fresh ? CREATE_NEW : OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw OsError(GetLastError(), "cannot open the file");
    handle_ = h;
}

AppendFile::~AppendFile() { close(); }

void AppendFile::write(std::string_view data) {
    while (!data.empty()) {
        DWORD written = 0;
        const DWORD piece = static_cast<DWORD>(std::min<std::size_t>(data.size(), 1u << 24));
        if (!WriteFile(static_cast<HANDLE>(handle_), data.data(), piece, &written, nullptr) || written == 0)
            throw OsError(GetLastError(), "cannot write the file");
        data.remove_prefix(written);
    }
}

void AppendFile::flush() {
    if (!FlushFileBuffers(static_cast<HANDLE>(handle_))) throw OsError(GetLastError(), "cannot write the file");
}

void AppendFile::close() noexcept {
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) CloseHandle(static_cast<HANDLE>(handle_));
    handle_ = nullptr;
}

FileLock::FileLock(const std::filesystem::path& path, std::chrono::milliseconds wait) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    handle_ = h;
    const auto give_up = std::chrono::steady_clock::now() + wait;
    while (true) {
        OVERLAPPED where{};
        if (LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &where)) {
            held_ = true;
            return;
        }
        if (std::chrono::steady_clock::now() >= give_up) return;
        pause_ms(50);
    }
}

FileLock::~FileLock() {
    if (handle_ == nullptr) return;
    if (held_) {
        OVERLAPPED where{};
        UnlockFileEx(static_cast<HANDLE>(handle_), 0, 1, 0, &where);
    }
    CloseHandle(static_cast<HANDLE>(handle_));
}

// --- the device and the program ---

std::string detect_platform() {
#if defined(_M_X64) || defined(__x86_64__)
    return "windows-x64";
#elif defined(_M_IX86) || defined(__i386__)
    return "windows-x86";
#elif defined(_M_ARM64) || defined(__aarch64__)
    return "windows-arm64";
#else
    return "other";
#endif
}

std::string raw_fingerprint() {
    std::vector<std::wstring> parts;
    bool ok = false;
    const std::wstring guid = registry_text(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", ok);
    // Without MachineGuid both cpu: parts are left out too: programs in use already do it this way (SPEC.md section 4).
    if (ok) {
        parts.push_back(L"guid:" + guid);
        const wchar_t* cpu = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
        if (registry_key_exists(HKEY_LOCAL_MACHINE, cpu)) {
            for (const wchar_t* name : {L"Identifier", L"ProcessorNameString"}) {
                const std::wstring value = registry_text(HKEY_LOCAL_MACHINE, cpu, name, ok);
                if (ok) parts.push_back(std::wstring(L"cpu:") + name + L":" + trimmed(value));
            }
        }
    }
    std::wstring drive = widen(environment("SystemDrive"));
    if (drive.empty()) drive = L"C:";
    DWORD serial = 0;
    if (GetVolumeInformationW((drive + L"\\").c_str(), nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
        wchar_t text[16];
        std::swprintf(text, 16, L"vol:%08lx", static_cast<unsigned long>(serial));
        parts.emplace_back(text);
    }
    if (parts.empty()) {
        ULONG size = 16 * 1024;
        std::vector<unsigned char> buffer(size);
        auto* list = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, list, &size) == NO_ERROR) {
            for (auto* a = list; a != nullptr; a = a->Next) {
                if (a->PhysicalAddressLength == 6) {
                    wchar_t text[32];
                    std::swprintf(text, 32, L"node:%02x%02x%02x%02x%02x%02x", a->PhysicalAddress[0], a->PhysicalAddress[1],
                                  a->PhysicalAddress[2], a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
                    parts.emplace_back(text);
                    break;
                }
            }
        }
    }
    std::wstring joined;
    for (std::size_t i = 0; i < parts.size(); ++i) joined += (i ? L"|" : L"") + parts[i];
    return narrow(joined);
}

std::filesystem::path default_state_folder() {
    std::string override_dir = environment("WARDFIX_STATE_DIR");
    const auto first = override_dir.find_first_not_of(" \t\r\n");
    const auto last = override_dir.find_last_not_of(" \t\r\n");
    if (first != std::string::npos) return path_of(override_dir.substr(first, last - first + 1));
    std::filesystem::path base = path_of(environment("LOCALAPPDATA"));
    if (base.empty()) {
        const std::filesystem::path home = path_of(environment("USERPROFILE"));
        if (home.is_absolute()) base = home / L"AppData" / L"Local";
    }
    if (!base.is_absolute()) return {};
    return base / L"Wardfix";
}

std::string program_hash() {
    std::vector<wchar_t> name(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, name.data(), static_cast<DWORD>(name.size()));
    if (n == 0 || n >= name.size()) return {};
    HANDLE h = CreateFileW(name.data(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    Handle file(h);
    try {
        Sha256 digest;
        std::string block(1 << 20, '\0');
        while (true) {
            DWORD got = 0;
            if (!ReadFile(file.h, &block[0], static_cast<DWORD>(block.size()), &got, nullptr)) return {};
            if (got == 0) break;
            digest.update(std::string_view(block.data(), got));
        }
        return hex(digest.finish());
    } catch (...) {
        return {};
    }
}

std::string random_hex(std::size_t bytes) { return hex(random_bytes(bytes)); }

}  // namespace wardfix::detail
