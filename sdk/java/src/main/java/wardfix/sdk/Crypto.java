package wardfix.sdk;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The building blocks of SPEC.md section 2, all from the JDK (Java 15 and later have Ed25519, X25519 and ChaCha20-Poly1305). */
final class Crypto {
    private Crypto() {
    }

    static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] ED_PREFIX = hex("302a300506032b6570032100");
    private static final byte[] X_PUBLIC_PREFIX = hex("302a300506032b656e032100");
    private static final byte[] X_PRIVATE_PREFIX = hex("302e020100300506032b656e04220420");
    /** The order of the group of Ed25519. A signature whose second half is not below it is refused. */
    private static final BigInteger ORDER = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));

    static byte[] hex(String text) {
        if (text.length() % 2 != 0) {
            throw new IllegalArgumentException("odd hex");
        }
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int high = Character.digit(text.charAt(2 * i), 16), low = Character.digit(text.charAt(2 * i + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("not hex");
            }
            out[i] = (byte) (high * 16 + low);
        }
        return out;
    }

    static String hex(byte[] data) {
        StringBuilder out = new StringBuilder(data.length * 2);
        for (byte b : data) {
            out.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        }
        return out.toString();
    }

    static byte[] random(int size) {
        byte[] out = new byte[size];
        RANDOM.nextBytes(out);
        return out;
    }

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    // --- base64url --------------------------------------------------------------------------------------------

    static String b64u(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    /** Only A-Z a-z 0-9 - _, no padding, and only the one way of writing each value. */
    static byte[] b64uDecode(Object value) {
        if (!(value instanceof String)) {
            throw new IllegalArgumentException("invalid base64url");
        }
        String text = (String) value;
        if (text.length() % 4 == 1) {
            throw new IllegalArgumentException("invalid base64url");
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("invalid base64url");
            }
        }
        byte[] data = Base64.getUrlDecoder().decode(text);
        if (!b64u(data).equals(text)) {
            throw new IllegalArgumentException("non-canonical base64url"); // bits left over in the last character
        }
        return data;
    }

    // --- framing ----------------------------------------------------------------------------------------------

    static byte[] lp(byte[] data) {
        byte[] out = new byte[4 + data.length];
        out[0] = (byte) (data.length >>> 24);
        out[1] = (byte) (data.length >>> 16);
        out[2] = (byte) (data.length >>> 8);
        out[3] = (byte) data.length;
        System.arraycopy(data, 0, out, 4, data.length);
        return out;
    }

    static byte[] lp(String text) {
        return lp(utf8(text));
    }

    static byte[] u64(long n) {
        byte[] out = new byte[8];
        for (int i = 7; i >= 0; i--) {
            out[i] = (byte) n;
            n >>>= 8;
        }
        return out;
    }

    static long readU64(byte[] data, int offset) {
        long n = 0;
        for (int i = 0; i < 8; i++) {
            n = (n << 8) | (data[offset + i] & 0xff);
        }
        return n;
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    // --- hashes -----------------------------------------------------------------------------------------------

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is missing");
        }
    }

    static byte[] sha256(byte[]... parts) {
        MessageDigest digest = sha256();
        for (byte[] part : parts) {
            digest.update(part);
        }
        return digest.digest();
    }

    private static byte[] hmac(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.length == 0 ? new byte[32] : key, "HmacSHA256"));
            for (byte[] part : parts) {
                mac.update(part);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is missing");
        }
    }

    /** HKDF-SHA256 of RFC 5869, made of the JDK's HMAC. */
    static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int length) {
        byte[] prk = hmac(salt, ikm);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] block = new byte[0];
        for (int i = 1; out.size() < length; i++) {
            block = hmac(prk, block, info, new byte[] {(byte) i});
            out.write(block, 0, block.length);
        }
        return Arrays.copyOf(out.toByteArray(), length);
    }

    // --- Ed25519 ----------------------------------------------------------------------------------------------

    /** False for every signature that is not valid, also for a stretched one and for a key that is no key. */
    static boolean verify(byte[] publicKey, byte[] signature, byte[] message) {
        if (publicKey == null || publicKey.length != 32 || signature == null || signature.length != 64) {
            return false;
        }
        byte[] s = new byte[32];
        for (int i = 0; i < 32; i++) {
            s[i] = signature[63 - i]; // little-endian
        }
        if (new BigInteger(1, s).compareTo(ORDER) >= 0) {
            return false;
        }
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(concat(ED_PREFIX, publicKey)));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    // --- X25519 -----------------------------------------------------------------------------------------------

    static KeyPair x25519KeyPair() {
        try {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 is missing");
        }
    }

    static PrivateKey x25519Private(byte[] raw) {
        try {
            return KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(concat(X_PRIVATE_PREFIX, raw)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("not an X25519 key");
        }
    }

    static byte[] x25519PublicBytes(PublicKey key) {
        byte[] encoded = key.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    /** The public half of a private key: the key times the base point 9. */
    static byte[] x25519PublicOf(PrivateKey key) {
        byte[] nine = new byte[32];
        nine[0] = 9;
        byte[] out = x25519(key, nine);
        if (out == null) {
            throw new IllegalArgumentException("not an X25519 key");
        }
        return out;
    }

    /** The shared secret, or null when it is all zero or the other key is no key. */
    static byte[] x25519(PrivateKey key, byte[] otherPublic) {
        if (otherPublic == null || otherPublic.length != 32) {
            return null;
        }
        try {
            PublicKey other = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(concat(X_PUBLIC_PREFIX, otherPublic)));
            KeyAgreement agreement = KeyAgreement.getInstance("X25519");
            agreement.init(key);
            agreement.doPhase(other, true);
            byte[] shared = agreement.generateSecret();
            int any = 0;
            for (byte b : shared) {
                any |= b;
            }
            return any == 0 ? null : shared;
        } catch (GeneralSecurityException | RuntimeException e) {
            return null; // the JDK refuses a key of small order itself
        }
    }

    // --- ChaCha20-Poly1305 ------------------------------------------------------------------------------------

    static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ChaCha20-Poly1305 failed: " + e.getClass().getSimpleName());
        }
    }

    /** Null when the tag does not fit. */
    static byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException e) {
            return null;
        } catch (GeneralSecurityException e) {
            return null;
        }
    }
}
