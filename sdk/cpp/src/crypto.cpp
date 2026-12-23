#include "crypto.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "wardfix/wardfix.hpp"

extern "C" {
#include "monocypher.h"
#include "monocypher-ed25519.h"
}

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif
#else
#error "This SDK uses BCrypt and WinHTTP; it builds on Windows only for now (README.md, 'Systems')"
#endif

namespace wardfix::detail {

namespace {

const auto* u8(std::string_view s) { return reinterpret_cast<const std::uint8_t*>(s.data()); }
auto* u8(Bytes& s) { return reinterpret_cast<std::uint8_t*>(&s[0]); }

// The algorithm handles are opened once and never closed: the system gives them back when the process ends.
BCRYPT_ALG_HANDLE algorithm(bool hmac) {
    static BCRYPT_ALG_HANDLE plain = [] {
        BCRYPT_ALG_HANDLE h = nullptr;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) h = nullptr;
        return h;
    }();
    static BCRYPT_ALG_HANDLE keyed = [] {
        BCRYPT_ALG_HANDLE h = nullptr;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) h = nullptr;
        return h;
    }();
    BCRYPT_ALG_HANDLE h = hmac ? keyed : plain;
    if (h == nullptr) throw SDKError("SHA-256 is not available on this system");
    return h;
}

BCRYPT_HASH_HANDLE new_hash(std::string_view key, bool hmac) {
    BCRYPT_HASH_HANDLE h = nullptr;
    auto* secret = hmac ? reinterpret_cast<PUCHAR>(const_cast<char*>(key.data())) : nullptr;
    if (!NT_SUCCESS(BCryptCreateHash(algorithm(hmac), &h, nullptr, 0, secret, hmac ? static_cast<ULONG>(key.size()) : 0, 0)))
        throw SDKError("SHA-256 is not available on this system");
    return h;
}

void feed(BCRYPT_HASH_HANDLE h, std::string_view data) {
    while (!data.empty()) {
        const ULONG piece = static_cast<ULONG>(std::min<std::size_t>(data.size(), 1u << 30));
        if (!NT_SUCCESS(BCryptHashData(h, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), piece, 0)))
            throw SDKError("SHA-256 failed");
        data.remove_prefix(piece);
    }
}

Bytes finish_hash(BCRYPT_HASH_HANDLE h) {
    Bytes out(32, '\0');
    const auto status = BCryptFinishHash(h, u8(out), 32, 0);
    BCryptDestroyHash(h);
    if (!NT_SUCCESS(status)) throw SDKError("SHA-256 failed");
    return out;
}

// The order of the group of Ed25519, little-endian.
constexpr std::uint8_t group_order[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                          0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

bool below_group_order(const std::uint8_t* s) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < group_order[i]) return true;
        if (s[i] > group_order[i]) return false;
    }
    return false;  // equal
}

}  // namespace

Bytes random_bytes(std::size_t count) {
    Bytes out(count, '\0');
    if (count > 0 && !NT_SUCCESS(BCryptGenRandom(nullptr, u8(out), static_cast<ULONG>(count), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        throw SDKError("the system gave no random numbers");
    return out;
}

Sha256::Sha256() : handle_(new_hash({}, false)) {}
Sha256::~Sha256() {
    if (handle_ != nullptr) BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(handle_));
}
void Sha256::update(std::string_view data) { feed(static_cast<BCRYPT_HASH_HANDLE>(handle_), data); }
Bytes Sha256::finish() {
    auto* h = static_cast<BCRYPT_HASH_HANDLE>(handle_);
    handle_ = nullptr;
    return finish_hash(h);
}

Bytes sha256(std::string_view data) {
    Sha256 h;
    h.update(data);
    return h.finish();
}

Bytes hmac_sha256(std::string_view key, std::string_view data) {
    auto* h = new_hash(key, true);
    try {
        feed(h, data);
    } catch (...) {
        BCryptDestroyHash(h);
        throw;
    }
    return finish_hash(h);
}

Bytes hkdf_sha256(std::string_view ikm, std::string_view salt, std::string_view info, std::size_t length) {
    if (length > 255 * 32) throw SDKError("HKDF: too long");
    const Bytes zero_salt(32, '\0');
    Bytes prk = hmac_sha256(salt.empty() ? std::string_view(zero_salt) : salt, ikm);
    Bytes out, block;
    for (unsigned char counter = 1; out.size() < length; ++counter) {
        Bytes input = block;
        input.append(info.data(), info.size());
        input.push_back(static_cast<char>(counter));
        block = hmac_sha256(prk, input);
        out += block;
        wipe(input);
    }
    wipe(prk);
    wipe(block);
    out.resize(length);
    return out;
}

bool ed25519_verify(std::string_view public_key, std::string_view signature, std::string_view message) {
    if (public_key.size() != 32 || signature.size() != 64) return false;
    if (!below_group_order(u8(signature) + 32)) return false;
    return crypto_ed25519_check(u8(signature), u8(public_key), u8(message), message.size()) == 0;
}

X25519Pair x25519_new() {
    X25519Pair pair;
    pair.private_key = random_bytes(32);
    pair.public_key = x25519_public(pair.private_key);
    return pair;
}

Bytes x25519_public(std::string_view private_key) {
    if (private_key.size() != 32) throw SDKError("X25519: the private key must have 32 bytes");
    Bytes out(32, '\0');
    crypto_x25519_public_key(u8(out), u8(private_key));
    return out;
}

Bytes x25519_shared(std::string_view private_key, std::string_view peer_public) {
    if (private_key.size() != 32 || peer_public.size() != 32) throw SDKError("X25519: keys must have 32 bytes");
    Bytes out(32, '\0');
    crypto_x25519(u8(out), u8(private_key), u8(peer_public));
    return out;
}

Bytes chacha20poly1305_seal(std::string_view key, std::string_view nonce, std::string_view plain, std::string_view aad) {
    if (key.size() != 32 || nonce.size() != 12) throw SDKError("ChaCha20-Poly1305: wrong key or nonce");
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, u8(key), u8(nonce));
    Bytes out(plain.size() + 16, '\0');
    // One message per context: Monocypher changes the key after each message of a context.
    crypto_aead_write(&ctx, u8(out), u8(out) + plain.size(), u8(aad), aad.size(), u8(plain), plain.size());
    crypto_wipe(&ctx, sizeof ctx);
    return out;
}

bool chacha20poly1305_open(std::string_view key, std::string_view nonce, std::string_view sealed, std::string_view aad, Bytes& plain) {
    if (key.size() != 32 || nonce.size() != 12 || sealed.size() < 16) return false;
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, u8(key), u8(nonce));
    const std::size_t size = sealed.size() - 16;
    Bytes out(size, '\0');
    const int status = crypto_aead_read(&ctx, size ? u8(out) : nullptr, u8(sealed) + size, u8(aad), aad.size(), u8(sealed), size);
    crypto_wipe(&ctx, sizeof ctx);
    if (status != 0) return false;
    plain = std::move(out);
    return true;
}

void wipe(Bytes& secret) noexcept {
    if (!secret.empty()) crypto_wipe(&secret[0], secret.size());
}

std::string hex(std::string_view data) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const char c : data) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

bool unhex(std::string_view text, Bytes& out) {
    if (text.size() % 2 != 0) return false;
    const auto value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes result;
    result.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int hi = value(text[i]), lo = value(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        result.push_back(static_cast<char>(hi * 16 + lo));
    }
    out = std::move(result);
    return true;
}

}  // namespace wardfix::detail
