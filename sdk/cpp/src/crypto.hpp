// The building blocks of SPEC.md section 2. Ed25519, X25519 and ChaCha20-Poly1305 come from Monocypher (third_party/monocypher),
// SHA-256, HMAC-SHA256 and random bytes from the system (BCrypt on Windows). Nothing here is written by hand except HKDF, which is
// RFC 5869 put together from HMAC-SHA256.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace wardfix::detail {

/// Bytes are kept in std::string: it is what the JSON library and the network give us.
using Bytes = std::string;

Bytes random_bytes(std::size_t count);
Bytes sha256(std::string_view data);

/// SHA-256 over several pieces, without joining them first.
class Sha256 {
public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void update(std::string_view data);
    Bytes finish();

private:
    void* handle_ = nullptr;
};

Bytes hmac_sha256(std::string_view key, std::string_view data);
Bytes hkdf_sha256(std::string_view ikm, std::string_view salt, std::string_view info, std::size_t length);

/// False for every signature that is not valid, also for keys or signatures of the wrong length and for a second half that is
/// not below the group order (checked before the library is asked: libraries differ exactly there).
bool ed25519_verify(std::string_view public_key, std::string_view signature, std::string_view message);

struct X25519Pair {
    Bytes private_key;
    Bytes public_key;
};
X25519Pair x25519_new();
Bytes x25519_public(std::string_view private_key);
/// The raw shared secret. The caller refuses 32 zero bytes.
Bytes x25519_shared(std::string_view private_key, std::string_view peer_public);

/// RFC 8439 with a 12 byte nonce: the cipher text with the 16 byte tag at its end.
Bytes chacha20poly1305_seal(std::string_view key, std::string_view nonce, std::string_view plain, std::string_view aad);
/// False if the tag is wrong.
bool chacha20poly1305_open(std::string_view key, std::string_view nonce, std::string_view sealed, std::string_view aad, Bytes& plain);

/// Overwrites a secret before its memory is given back.
void wipe(Bytes& secret) noexcept;

std::string hex(std::string_view data);
/// Empty optional-like: returns false if `text` is not hex of even length.
bool unhex(std::string_view text, Bytes& out);

}  // namespace wardfix::detail
