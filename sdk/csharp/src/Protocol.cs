using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Wardfix
{
    /// <summary>
    /// The bytes of protocol wardfix/v1 (sdk/SPEC.md, sections 2, 4, 6 and 7). All cryptography comes from BouncyCastle; only the
    /// random numbers come from the system. SHA-256 is taken from BouncyCastle too, because the class of .NET Framework refuses to
    /// work on Windows computers in "FIPS mode".
    /// </summary>
    internal static class Protocol
    {
        internal const string Name = "wardfix/v1";
        internal const long MaxTime = 1L << 40;

        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

        internal static byte[] Bytes(string text)
        {
            return Utf8.GetBytes(text);
        }

        internal static byte[] Join(params byte[][] parts)
        {
            int length = 0;
            foreach (byte[] part in parts) length = checked(length + part.Length);
            var all = new byte[length];
            int at = 0;
            foreach (byte[] part in parts)
            {
                Buffer.BlockCopy(part, 0, all, at, part.Length);
                at += part.Length;
            }
            return all;
        }

        internal static byte[] Slice(byte[] from, int start, int length)
        {
            var part = new byte[length];
            Buffer.BlockCopy(from, start, part, 0, length);
            return part;
        }

        internal static byte[] Random(int length)
        {
            var bytes = new byte[length];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
            return bytes;
        }

        internal static string Hex(byte[] bytes)
        {
            var text = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) text.Append("0123456789abcdef"[b >> 4]).Append("0123456789abcdef"[b & 15]);
            return text.ToString();
        }

        // -- base64url --

        internal static string Encode(byte[] bytes)
        {
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <summary>null when the text is not exactly what <see cref="Encode"/> writes.</summary>
        internal static byte[] Decode(object value)
        {
            var text = value as string;
            if (text == null || text.Length % 4 == 1) return null;
            foreach (char c in text)
                if (!IsLetterOrDigit(c) && c != '-' && c != '_') return null;
            byte[] bytes = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4));
            return Encode(bytes) == text ? bytes : null; // the bits left over must be 0
        }

        internal static byte[] Decode(object value, int length)
        {
            byte[] bytes = Decode(value);
            return bytes != null && bytes.Length == length ? bytes : null;
        }

        internal static bool IsLetterOrDigit(char c)
        {
            return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z';
        }

        // -- building blocks --

        internal static byte[] U64(long number)
        {
            var bytes = new byte[8];
            for (int i = 7; i >= 0; i--, number >>= 8) bytes[i] = (byte)number;
            return bytes;
        }

        internal static byte[] LP(byte[] bytes)
        {
            int n = bytes.Length;
            return Join(new[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n }, bytes);
        }

        internal static byte[] LP(string text)
        {
            return LP(Bytes(text));
        }

        internal static byte[] SignedMessage(string kind, byte[] body)
        {
            return Join(LP(Name + "/" + kind), LP(body));
        }

        internal static byte[] Sha256(params byte[][] parts)
        {
            var digest = new Sha256Digest();
            foreach (byte[] part in parts) digest.BlockUpdate(part, 0, part.Length);
            return Finish(digest);
        }

        internal static byte[] Finish(Sha256Digest digest)
        {
            var hash = new byte[32];
            digest.DoFinal(hash, 0);
            return hash;
        }

        internal static bool Verify(byte[] publicKey, byte[] signature, byte[] message)
        {
            if (publicKey.Length != 32 || signature.Length != 64) return false;
            try
            {
                var signer = new Ed25519Signer();
                signer.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
                signer.BlockUpdate(message, 0, message.Length);
                return signer.VerifySignature(signature);
            }
            catch (Exception e)
            {
                if (e is OutOfMemoryException) throw;
                return false; // a key that is not a point
            }
        }

        internal static byte[] DeviceId(string appId, byte[] rawFingerprint)
        {
            return Sha256(LP(Name + "/hwid"), LP(appId), LP(rawFingerprint));
        }

        internal static string KeyId(byte[] publicKey)
        {
            return Encode(Sha256(publicKey)).Substring(0, 16);
        }

        // -- handshake --

        /// <summary>One key pair for one handshake.</summary>
        internal static X25519PrivateKeyParameters NewPrivateKey()
        {
            return new X25519PrivateKeyParameters(Random(32), 0);
        }

        /// <summary>
        /// The session, or null and in <paramref name="body"/> a refusal the server signed. The body is read only after its signature
        /// was checked. IntegrityException for everything that is not genuine.
        /// </summary>
        internal static Session FinishHandshake(byte[] answer, Dictionary<string, byte[]> publicKeys, string ownerId, string appId, string version,
                                                byte[] hwid, X25519PrivateKeyParameters privateKey, byte[] clientNonce,
                                                out Dictionary<string, object> body)
        {
            Dictionary<string, object> envelope;
            try
            {
                envelope = Json.ReadObject(answer);
            }
            catch (FormatException)
            {
                throw new IntegrityException("malformed answer to the handshake");
            }
            byte[] raw = Decode(Json.Get(envelope, "body")), signature = Decode(Json.Get(envelope, "sig"));
            if (Json.Whole(envelope, "v", 1, 1) == null || raw == null || signature == null)
                throw new IntegrityException("malformed answer to the handshake");
            string kid = Json.Text(envelope, "kid");
            byte[] publicKey;
            if (kid == null || !publicKeys.TryGetValue(kid, out publicKey))
                throw new IntegrityException("the answer to the handshake is signed with an unknown key");
            if (!Verify(publicKey, signature, Join(LP(Name + "/init-resp"), LP(clientNonce), LP(raw))))
                throw new IntegrityException("the signature of the handshake is not genuine");
            try
            {
                body = Json.ReadObject(raw);
            }
            catch (FormatException)
            {
                throw new IntegrityException("malformed body of the handshake");
            }
            if (!Json.IsTrue(body, "ok")) return null;

            byte[] id = Decode(Json.Get(body, "session_id"), 32), serverPublic = Decode(Json.Get(body, "server_pub"), 32),
                   serverNonce = Decode(Json.Get(body, "server_nonce"), 32);
            if (id == null || serverPublic == null || serverNonce == null || Json.Child(body, "app") == null)
                throw new IntegrityException("malformed body of the handshake");
            var shared = new byte[32];
            try
            {
                privateKey.GenerateSecret(new X25519PublicKeyParameters(serverPublic, 0), shared, 0);
            }
            catch (InvalidOperationException) // what BouncyCastle says to a shared secret of zeros
            {
                throw new IntegrityException("the key of the server is not valid");
            }
            if (AllZero(shared)) throw new IntegrityException("the key of the server is not valid");
            byte[] transcript = Sha256(LP(Name + "/init"), LP(ownerId), LP(appId), LP(version), LP(hwid), LP(privateKey.GeneratePublicKey().GetEncoded()),
                                       LP(clientNonce), LP(serverPublic), LP(serverNonce), LP(id));
            var okm = new byte[64];
            var hkdf = new HkdfBytesGenerator(new Sha256Digest());
            hkdf.Init(new HkdfParameters(shared, Join(clientNonce, serverNonce), Join(Bytes(Name + "/keys"), transcript)));
            hkdf.GenerateBytes(okm, 0, okm.Length);
            return new Session(id, Slice(okm, 0, 32), Slice(okm, 32, 32), publicKey);
        }

        private static bool AllZero(byte[] bytes)
        {
            int all = 0;
            foreach (byte b in bytes) all |= b;
            return all == 0;
        }

        // -- calls --

        private static byte[] ChaCha(bool encrypt, byte[] key, long counter, byte[] aad, byte[] input, int start, int length)
        {
            var cipher = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), 128, Join(new byte[4], U64(counter)), aad));
            var output = new byte[cipher.GetOutputSize(length)];
            int done = cipher.ProcessBytes(input, start, length, output, 0);
            done += cipher.DoFinal(output, done);
            return done == output.Length ? output : Slice(output, 0, done);
        }

        internal static byte[] EncodeRequest(byte[] key, byte[] sessionId, long counter, byte[] plaintext)
        {
            byte[] head = Join(new byte[] { 1 }, sessionId, U64(counter));
            return Join(head, ChaCha(true, key, counter, head, plaintext, 0, plaintext.Length));
        }

        internal static byte[] DecodeResponse(byte[] frame, byte[] key, byte[] publicKey, byte[] sessionId, long counter)
        {
            if (frame.Length < 1 + 8 + 16 + 64 || frame[0] != 1) throw new IntegrityException("malformed answer");
            byte[] number = U64(counter);
            for (int i = 0; i < 8; i++)
                if (frame[1 + i] != number[i]) throw new IntegrityException("the answer belongs to another call");
            int length = frame.Length - 9 - 64;
            byte[] ciphertext = Slice(frame, 9, length);
            if (!Verify(publicKey, Slice(frame, 9 + length, 64), Join(LP(Name + "/rpc-resp"), sessionId, number, ciphertext)))
                throw new IntegrityException("the signature of the answer is not genuine");
            try
            {
                return ChaCha(false, key, counter, Join(new byte[] { 2 }, sessionId, number), ciphertext, 0, length);
            }
            catch (CryptoException)
            {
                throw new IntegrityException("the answer cannot be decrypted");
            }
        }
    }

    /// <summary>One connection of the protocol. The counter is the nonce: whoever sends holds the lock of the client.</summary>
    internal sealed class Session
    {
        internal readonly byte[] Id, ClientKey, ServerKey, PublicKey;
        internal readonly System.Diagnostics.Stopwatch Age = System.Diagnostics.Stopwatch.StartNew();
        internal long Counter;
        internal bool SignedIn;

        internal Session(byte[] id, byte[] clientKey, byte[] serverKey, byte[] publicKey)
        {
            Id = id;
            ClientKey = clientKey;
            ServerKey = serverKey;
            PublicKey = publicKey;
        }
    }
}
