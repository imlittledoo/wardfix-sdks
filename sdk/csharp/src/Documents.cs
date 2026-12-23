using System;
using System.Collections.Generic;
using System.Text;

namespace Wardfix
{
    /// <summary>A release after all checks of sdk/SPEC.md, section 10.</summary>
    internal sealed class Manifest
    {
        internal string AppId, KeyId, Version, Channel, Platform, FileName, Sha256;
        internal long Sequence, Size, ExpiresAt;
        internal bool Security;

        /// <summary>The name of everything this release puts on the disk.</summary>
        internal string DiskName
        {
            get { return Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture) + "-" + Sha256.Substring(0, 16); }
        }
    }

    /// <summary>A statement "this key follows that one", exactly as it was signed.</summary>
    internal sealed class KeyChange
    {
        internal readonly string Statement, Signature;

        internal KeyChange(string statement, string signature)
        {
            Statement = statement;
            Signature = signature;
        }

        internal Dictionary<string, object> ToJson()
        {
            return new Dictionary<string, object> { { "statement", Statement }, { "signature", Signature } };
        }
    }

    internal sealed class PassTier
    {
        internal string Name;
        internal int Level;
        internal long? ExpiresAt;

        internal bool ActiveAt(long now)
        {
            return ExpiresAt == null || ExpiresAt > now;
        }
    }

    /// <summary>An offline pass whose signature was checked, for this product and this device.</summary>
    internal sealed class Pass
    {
        internal string User;
        internal long IssuedAt, ValidUntil;
        internal readonly List<PassTier> Tiers = new List<PassTier>();
        internal string WithoutDates; // to see whether anything else than the dates changed
    }

    /// <summary>
    /// The rules for signed documents, without network, disk or clock: sdk/SPEC.md, sections 9 to 11, checked with
    /// sdk/conformance/vectors.json. The order of the checks is part of the rules.
    /// </summary>
    internal static class Documents
    {
        internal const int MaxSigned = 4096, MaxPass = 65536, MaxKeyChanges = 100;
        internal const long MaxSequence = 2000000000, MaxSize = (1L << 53) - 1;
        internal const long ClockTolerance = 300;

        // -- text --

        internal static bool Only(string text, int max, string extra)
        {
            if (string.IsNullOrEmpty(text) || text.Length > max) return false;
            foreach (char c in text)
                if (!Protocol.IsLetterOrDigit(c) && extra.IndexOf(c) < 0) return false;
            return true;
        }

        internal static bool IsVersion(string text)
        {
            return Only(text, 32, ".+-");
        }

        internal static bool IsLowerHex(string text, int length)
        {
            if (text == null || text.Length != length) return false;
            foreach (char c in text)
                if (!(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')) return false;
            return true;
        }

        /// <summary>26 of a-z2-7, the form of every ID of the server.</summary>
        internal static bool IsId(string text)
        {
            if (text == null || text.Length != 26) return false;
            foreach (char c in text)
                if (!(c >= 'a' && c <= 'z' || c >= '2' && c <= '7')) return false;
            return true;
        }

        private static bool In(char c, char first, char last)
        {
            return c >= first && c <= last;
        }

        private static bool Invisible(char c)
        {
            return c < ' ' || In(c, '\u007f', '\u009f') || c == '\u00ad' || c == '\u061c' || In(c, '\u200b', '\u200f') || In(c, '\u2028', '\u202e')
                   || In(c, '\u2060', '\u206f') || c == '\ufeff';
        }

        /// <summary>A plain name: no folder, no drive, nothing invisible, nothing Windows reserves for a device.</summary>
        internal static bool IsSafeFileName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 255) return false;
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (Invisible(c) || "/\\:*?\"<>|".IndexOf(c) >= 0) return false;
                if (char.IsHighSurrogate(c) && i + 1 < name.Length && char.IsLowSurrogate(name[i + 1])) i++;
                else if (char.IsSurrogate(c)) return false;
            }
            if (Encoding.UTF8.GetByteCount(name) > 255) return false;
            char first = name[0], last = name[name.Length - 1];
            if (first == ' ' || first == '.' || last == ' ' || last == '.') return false;
            int dot = name.IndexOf('.');
            string stem = (dot < 0 ? name : name.Substring(0, dot)).ToLowerInvariant();
            if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return false;
            return !(stem.Length == 4 && (stem.StartsWith("com", StringComparison.Ordinal) || stem.StartsWith("lpt", StringComparison.Ordinal))
                     && In(stem[3], '0', '9'));
        }

        /// <summary>Text to show: without control and direction characters, whatever the server sends. Tab and line feed stay.</summary>
        internal static string Plain(object value)
        {
            var text = value as string;
            if (text == null) return "";
            var clean = new StringBuilder(text.Length);
            foreach (char c in text)
                if (c == '\t' || c == '\n' || !(c < ' ' || In(c, '\u007f', '\u009f') || c == '\u061c' || c == '\u200e' || c == '\u200f'
                                                 || In(c, '\u2028', '\u202e') || In(c, '\u2066', '\u2069')))
                    clean.Append(c);
            return clean.ToString();
        }

        /// <summary>The numbers before the first "-" or "+", as digits without zeros in front, because they may be longer than any number type.</summary>
        private static List<string> Numbers(string version)
        {
            int end = version.IndexOfAny(new[] { '-', '+' });
            var numbers = new List<string>();
            foreach (string part in (end < 0 ? version : version.Substring(0, end)).Split('.'))
            {
                int n = 0;
                while (n < part.Length && In(part[n], '0', '9')) n++;
                numbers.Add(part.Substring(0, n).TrimStart('0'));
            }
            while (numbers.Count > 0 && numbers[numbers.Count - 1].Length == 0) numbers.RemoveAt(numbers.Count - 1);
            return numbers;
        }

        /// <summary>The newer of two versions; null or "" stands for none.</summary>
        internal static string NewerVersion(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return string.IsNullOrEmpty(a) ? (b ?? "") : a;
            return IsOlder(a, b) ? b : a;
        }

        internal static bool IsOlder(string a, string b)
        {
            List<string> left = Numbers(a), right = Numbers(b);
            for (int i = 0; i < left.Count && i < right.Count; i++)
            {
                int order = left[i].Length != right[i].Length ? left[i].Length - right[i].Length : string.CompareOrdinal(left[i], right[i]);
                if (order != 0) return order < 0;
            }
            return left.Count < right.Count;
        }

        // -- addresses --

        internal static bool IsLocal(string host)
        {
            return host == "localhost" || host == "127.0.0.1" || host == "::1";
        }

        /// <summary>Takes an absolute address apart and refuses everything two programs could read in different ways.</summary>
        internal static bool TryParseAddress(string address, out string scheme, out string host)
        {
            scheme = host = "";
            if (string.IsNullOrEmpty(address) || address.Length > 4096) return false;
            foreach (char c in address)
                if (!In(c, '!', '~') || c == '\\') return false;
            int colon = address.IndexOf("://", StringComparison.Ordinal);
            if (colon < 1) return false;
            scheme = address.Substring(0, colon).ToLowerInvariant();
            string rest = address.Substring(colon + 3);
            int end = rest.IndexOfAny(new[] { '/', '?', '#' });
            string authority = end < 0 ? rest : rest.Substring(0, end);
            if (authority.IndexOf('@') >= 0) return false;
            string port = null;
            int bracket = authority.IndexOf(']');
            int portAt = authority.IndexOf(':', bracket < 0 ? 0 : bracket);
            if (portAt >= 0)
            {
                port = authority.Substring(portAt + 1);
                authority = authority.Substring(0, portAt);
            }
            if (!string.IsNullOrEmpty(port))
            {
                int number;
                foreach (char c in port)
                    if (!In(c, '0', '9')) return false;
                if (!int.TryParse(port, out number) || number < 1 || number > 65535) return false;
            }
            Uri uri;
            if (authority.Length == 0 || !Uri.TryCreate(address, UriKind.Absolute, out uri) || uri.UserInfo.Length > 0) return false;
            host = authority.Trim('[', ']').ToLowerInvariant();
            // What .NET will connect to must be what was read here.
            string seen = uri.Host.Trim('[', ']').ToLowerInvariant();
            if (host.IndexOf(':') < 0) return uri.Scheme == scheme && seen == host;
            System.Net.IPAddress a, b; // .NET Framework writes ::1 with all its zeros, depending on the version the program was made for
            return uri.Scheme == scheme && System.Net.IPAddress.TryParse(host, out a) && System.Net.IPAddress.TryParse(seen, out b) && a.Equals(b);
        }

        private static bool IsOwnDownload(string url)
        {
            const string start = "/api/v1/download/";
            return url != null && url.StartsWith(start, StringComparison.Ordinal) && Only(url.Substring(start.Length), 300, "._-");
        }

        /// <summary>The full address of a download. <paramref name="own"/>: it is on the license server.</summary>
        internal static string DownloadAddress(string serverUrl, object url, out bool own)
        {
            var text = url as string;
            own = IsOwnDownload(text);
            if (own) return serverUrl + text;
            CheckExternalAddress(serverUrl, text);
            return text;
        }

        /// <summary>https:// anywhere. http:// only on this computer, and only while the license server is on this computer too.</summary>
        internal static void CheckExternalAddress(string serverUrl, string url)
        {
            string scheme, host, serverScheme, serverHost;
            if (!TryParseAddress(url, out scheme, out host)) throw new UpdateException("BAD_LINK");
            if (scheme == "https") return;
            if (scheme != "http" || !IsLocal(host) || !TryParseAddress(serverUrl, out serverScheme, out serverHost) || serverScheme != "http"
                || !IsLocal(serverHost))
                throw new UpdateException("BAD_LINK");
        }

        // -- signed documents --

        private static bool SignedPair(object body, object signature, int limit, out byte[] raw, out byte[] sig)
        {
            raw = Protocol.Decode(body);
            sig = Protocol.Decode(signature, 64);
            return raw != null && sig != null && raw.Length >= 1 && raw.Length <= limit;
        }

        private static Dictionary<string, object> TryRead(byte[] raw)
        {
            try
            {
                return Json.ReadObject(raw);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        private static bool SameBytes(byte[] a, byte[] b)
        {
            return Protocol.Encode(a) == Protocol.Encode(b);
        }

        /// <summary>
        /// The release key that counts now, starting from <paramref name="key"/>. The statements that were followed are added to
        /// <paramref name="followed"/>. Only the last key counts: a key is often changed because somebody else may have the old one.
        /// </summary>
        internal static byte[] FollowKeyChanges(string appId, byte[] key, IList<object> changes, List<KeyChange> followed)
        {
            if (changes == null || changes.Count > MaxKeyChanges) throw new UpdateException("BAD_KEY_CHANGE");
            var used = new List<byte[]> { key };
            foreach (object item in changes)
            {
                var change = item as Dictionary<string, object>;
                byte[] raw, signature;
                if (!SignedPair(Json.Get(change, "statement"), Json.Get(change, "signature"), MaxSigned, out raw, out signature))
                    throw new UpdateException("BAD_KEY_CHANGE");
                Dictionary<string, object> data = TryRead(raw);
                if (data == null) throw new UpdateException("BAD_KEY_CHANGE");
                if (Json.Text(data, "old_key_id") != Protocol.KeyId(key)) continue; // from before this program was built
                byte[] next = Protocol.Decode(Json.Get(data, "new_public_key"), 32);
                if (!Protocol.Verify(key, signature, Protocol.SignedMessage("release-key", raw))
                    || Json.Text(data, "type") != "wardfix/release-key/v1" || Json.Text(data, "app_id") != appId
                    || next == null || Json.Text(data, "new_key_id") != Protocol.KeyId(next) || used.Exists(k => SameBytes(k, next)))
                    throw new UpdateException("BAD_KEY_CHANGE");
                key = next;
                used.Add(next);
                followed.Add(new KeyChange(Json.Text(change, "statement"), Json.Text(change, "signature")));
            }
            return key;
        }

        /// <summary>
        /// The key that counts now, and in <paramref name="keep"/> the statements to store. The stored ones go first: once a program
        /// followed a change, no answer can lead it back to the old key.
        /// </summary>
        internal static byte[] CurrentReleaseKey(string appId, byte[] builtIn, IList<KeyChange> stored, object received, out List<KeyChange> keep)
        {
            if (builtIn == null || builtIn.Length == 0) throw new UpdateException("NO_RELEASE_KEY");
            keep = new List<KeyChange>();
            byte[] key = builtIn;
            try
            {
                var known = new List<object>();
                foreach (KeyChange change in stored) known.Add(change.ToJson());
                key = FollowKeyChanges(appId, builtIn, known, keep);
            }
            catch (UpdateException)
            {
                keep.Clear(); // the file on the disk was damaged; the server sends the statements again
            }
            key = FollowKeyChanges(appId, key, received as IList<object>, keep);
            if (keep.Count > MaxKeyChanges) keep.RemoveRange(0, keep.Count - MaxKeyChanges);
            return key;
        }

        /// <summary>
        /// The manifest of an offer after every check, or an UpdateException. <paramref name="current"/>: it is the version that runs now.
        /// </summary>
        internal static Manifest CheckRelease(object offer, byte[] releaseKey, string appId, string platform, string channel, string version,
                                              long highestInstalled, string installedVersion, long now, out bool current)
        {
            var release = offer as Dictionary<string, object>;
            byte[] raw, signature;
            if (release == null || !SignedPair(Json.Get(release, "manifest"), Json.Get(release, "signature"), MaxSigned, out raw, out signature))
                throw new UpdateException("BAD_RELEASE");
            string keyId = Protocol.KeyId(releaseKey);
            if (Json.Text(release, "key_id") != keyId) throw new UpdateException("WRONG_KEY");
            if (!Protocol.Verify(releaseKey, signature, Protocol.SignedMessage("release", raw))) throw new UpdateException("BAD_SIGNATURE");
            Manifest m = ReadManifest(TryRead(raw));
            if (m == null) throw new UpdateException("BAD_RELEASE");
            if (m.KeyId != keyId) throw new UpdateException("WRONG_KEY");
            if (m.AppId != appId) throw new UpdateException("WRONG_PRODUCT");
            if (m.Platform != platform && m.Platform != "any") throw new UpdateException("WRONG_PLATFORM");
            if (m.Channel == "beta" && channel != "beta") throw new UpdateException("WRONG_CHANNEL");
            if (m.Version != Json.Text(release, "version")) throw new UpdateException("WRONG_VERSION");
            if (!IsSafeFileName(m.FileName)) throw new UpdateException("BAD_FILE_NAME");
            // Also when this version is installed already: an old answer may be hiding a newer release.
            if (m.ExpiresAt <= now) throw new UpdateException("EXPIRED_MANIFEST");
            current = m.Version == version;
            if (current) return m;
            // The version decides, against this program and against the newest version this computer ever installed (an old program
            // put back must not be led to an old release). The signed number decides only between equally old versions: otherwise one
            // release with a number far too high, which a server in the wrong hands can have signed, would make every later release
            // "older" for good. Without an installed number an equally old version (1.2.0-rc1 or an older build of 1.2.0 for a program
            // 1.2.0) may be older, so it is not an update.
            string floor = !string.IsNullOrEmpty(installedVersion) && IsOlder(version, installedVersion) ? installedVersion : version;
            if (IsOlder(m.Version, floor) || (!IsOlder(floor, m.Version) && (highestInstalled < 1 || m.Sequence < highestInstalled)))
                throw new UpdateException("OLDER_VERSION");
            return m;
        }

        private static Manifest ReadManifest(Dictionary<string, object> data)
        {
            if (data == null || Json.Text(data, "type") != "wardfix/release/v1") return null;
            long? sequence = Json.Whole(data, "sequence", 1, MaxSequence), size = Json.Whole(data, "size", 1, MaxSize),
                  created = Json.Whole(data, "created_at", 1, Protocol.MaxTime), expires = Json.Whole(data, "expires_at", 1, Protocol.MaxTime);
            var m = new Manifest
            {
                AppId = Json.Text(data, "app_id"), KeyId = Json.Text(data, "key_id"), Version = Json.Text(data, "version"),
                Channel = Json.Text(data, "channel"), Platform = Json.Text(data, "platform"), FileName = Json.Text(data, "file_name"),
                Sha256 = Json.Text(data, "sha256"), Security = Json.IsTrue(data, "security")
            };
            if (m.AppId == null || m.KeyId == null || !IsVersion(m.Version) || m.Channel != "stable" && m.Channel != "beta" || m.Platform == null
                || m.FileName == null || !IsLowerHex(m.Sha256, 64) || !(Json.Get(data, "security") is bool)
                || sequence == null || size == null || created == null || expires == null)
                return null;
            m.Sequence = sequence.Value;
            m.Size = size.Value;
            m.ExpiresAt = expires.Value;
            return m;
        }

        /// <summary>"valid" and the pass, otherwise the reason. The dates are not looked at yet.</summary>
        internal static string OpenPass(object answer, Dictionary<string, byte[]> publicKeys, string appId, string hwid, out Pass pass)
        {
            pass = null;
            var parts = answer as Dictionary<string, object>;
            if (parts == null) return answer == null ? "no_pass" : "malformed";
            byte[] raw, signature, publicKey;
            if (!SignedPair(Json.Get(parts, "pass"), Json.Get(parts, "sig"), MaxPass, out raw, out signature)) return "malformed";
            string kid = Json.Text(parts, "kid");
            if (kid == null || !publicKeys.TryGetValue(kid, out publicKey)) return "unknown_key";
            if (!Protocol.Verify(publicKey, signature, Protocol.SignedMessage("offline", raw))) return "bad_signature";
            Dictionary<string, object> data = TryRead(raw);
            long? issued = Json.Whole(data, "issued_at", 1, Protocol.MaxTime), until = Json.Whole(data, "valid_until", 1, Protocol.MaxTime);
            var tiers = Json.Get(data, "tiers") as List<object>;
            string user = Json.Text(data, "user"), passApp = Json.Text(data, "app_id"), device = Json.Text(data, "hwid");
            if (data == null || Json.Text(data, "type") != "wardfix/offline/v1" || passApp == null || device == null || user == null
                || issued == null || until == null || tiers == null)
                return "malformed";
            var found = new Pass { User = user, IssuedAt = issued.Value, ValidUntil = until.Value };
            foreach (object item in tiers)
            {
                PassTier tier = ReadTier(item as Dictionary<string, object>);
                if (tier == null) return "malformed";
                found.Tiers.Add(tier);
            }
            if (passApp != appId) return "wrong_product";
            if (device != hwid) return "wrong_device";
            data.Remove("issued_at");
            data.Remove("valid_until");
            found.WithoutDates = Json.Write(data);
            pass = found;
            return "valid";
        }

        internal static PassTier ReadTier(Dictionary<string, object> data)
        {
            object expires;
            long? level = Json.Whole(data, "level", int.MinValue, int.MaxValue), end = Json.Whole(data, "expires_at", 0, Protocol.MaxTime);
            string name = Json.Text(data, "name");
            if (name == null || level == null || !data.TryGetValue("expires_at", out expires) || expires != null && end == null) return null;
            return new PassTier { Name = name, Level = (int)level.Value, ExpiresAt = end };
        }

        /// <summary>The reason and the access level of an opened pass at this moment.</summary>
        internal static string JudgePass(Pass pass, long now, long? latestSeen, out int level)
        {
            level = 0;
            if (now < Math.Max(pass.IssuedAt, latestSeen ?? 0) - ClockTolerance) return "clock_turned_back";
            if (now >= pass.ValidUntil) return "expired";
            int? highest = null;
            foreach (PassTier tier in pass.Tiers)
                if (tier.ActiveAt(now) && (highest == null || tier.Level > highest)) highest = tier.Level;
            level = highest ?? 0;
            return "valid";
        }
    }
}
