// HTTP for SPEC.md section 5, on WinHTTP. Error texts never contain an address: a download address is a private link.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace wardfix::detail {

struct HttpShared;

struct Reply {
    int status = 0;
    std::string body;
};

/// An answer whose body is read piece by piece (downloads).
class Stream {
public:
    ~Stream();
    Stream(const Stream&) = delete;
    Stream& operator=(const Stream&) = delete;
    int status() const noexcept { return status_; }
    /// A header of the answer, "" if there is none.
    std::string header(const char* name) const;
    /// Content-Length if it is a plain number.
    std::optional<std::int64_t> content_length() const;
    /// Whatever has arrived, at most 64 KiB; empty at the end. NetworkError if nothing came within the time limit for a wait.
    std::string next_block();

private:
    friend class Http;
    Stream() = default;
    void* connect_ = nullptr;
    void* request_ = nullptr;
    int status_ = 0;
    std::shared_ptr<HttpShared> shared_;
};

class Http {
public:
    /// `proxy`: "system", "" (none) or an address. `ca_file`: more certificates (PEM) to trust. SDKError if it cannot be read.
    Http(const std::string& proxy, const std::filesystem::path& ca_file);
    ~Http();
    Http(const Http&) = delete;
    Http& operator=(const Http&) = delete;

    /// One POST, redirects not followed. `wait`: time limit for one wait, `total`: for the whole call including the name lookup,
    /// enforced by a second thread. NetworkError if it takes longer, if the answer is larger than `limit` or shorter than its
    /// Content-Length.
    Reply post(const std::string& url, const std::string& content_type, const std::string& body, std::size_t limit, double wait,
               double total);
    /// A GET whose answer is read with Stream::next_block. Opening it (up to the headers) takes at most `total`; each later wait for
    /// data at most `stall` seconds.
    std::unique_ptr<Stream> get(const std::string& url, const std::vector<std::pair<std::string, std::string>>& headers, double wait,
                                double stall, double total);

private:
    std::shared_ptr<HttpShared> shared_;
};

}  // namespace wardfix::detail
