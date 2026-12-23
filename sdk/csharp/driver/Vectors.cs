using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    /// <summary>The pure functions behind sdk/conformance/vectors.json: `in` of a case goes in, what `expect` describes comes out.</summary>
    internal static class Vectors
    {
        internal static Fields Run(string group, Fields c)
        {
            try
            {
                switch (group)
                {
                    case "base64url": return Base64Url(c);
                    case "device_id": return One("hwid", Protocol.Hex(Protocol.DeviceId(Text(c, "app_id"), Hex(c, "raw_fingerprint_hex"))));
                    case "version_order": return One("older", Documents.IsOlder(Text(c, "a"), Text(c, "b")));
                    case "file_name": return One("allowed", Documents.IsSafeFileName(Text(c, "name")));
                    case "download_address": return Address(c);
                    case "file": return File(c);
                    case "handshake": return Handshake(c);
                    case "call_request":
                        return One("frame", Protocol.Hex(Protocol.EncodeRequest(Hex(c, "k_c2s"), Hex(c, "session_id"), Number(c, "counter"),
                                                                                Protocol.Bytes(Text(c, "plaintext_utf8")))));
                    case "call_answer":
                        return One("plaintext_utf8", Encoding.UTF8.GetString(Protocol.DecodeResponse(
                            Hex(c, "frame"), Hex(c, "k_s2c"), Protocol.Decode(Text(c, "public_key")), Hex(c, "session_id"), Number(c, "counter"))));
                    case "key_changes":
                        return One("key_id", Protocol.KeyId(Documents.FollowKeyChanges(Text(c, "app_id"), Protocol.Decode(Text(c, "built_in")),
                                                                                       Json.Get(c, "changes") as IList<object>, new List<KeyChange>())));
                    case "release": return Release(c);
                    case "offline_pass": return OfflinePass(c);
                    default: return One("error", "UNSUPPORTED");
                }
            }
            catch (UpdateException e)
            {
                return One("error", e.Code);
            }
            catch (WardfixException e)
            {
                return One("error", e.Name);
            }
        }

        private static Fields One(string name, object value)
        {
            return new Fields { { name, value } };
        }

        private static string Text(Fields c, string name)
        {
            return (string)c[name];
        }

        private static long Number(Fields c, string name)
        {
            return (long)c[name];
        }

        internal static byte[] FromHex(string text)
        {
            var bytes = new byte[text.Length / 2];
            for (int i = 0; i < bytes.Length; i++) bytes[i] = byte.Parse(text.Substring(2 * i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return bytes;
        }

        private static byte[] Hex(Fields c, string name)
        {
            return FromHex(Text(c, name));
        }

        private static Dictionary<string, byte[]> Keys(Fields c)
        {
            var keys = new Dictionary<string, byte[]>();
            foreach (KeyValuePair<string, object> key in (Fields)c["public_keys"]) keys.Add(key.Key, Protocol.Decode(key.Value));
            return keys;
        }

        private static Fields Base64Url(Fields c)
        {
            byte[] bytes = Protocol.Decode(c["text"]);
            return bytes == null ? One("error", "INVALID") : One("hex", Protocol.Hex(bytes));
        }

        private static Fields Address(Fields c)
        {
            bool own;
            string address = Documents.DownloadAddress(Text(c, "server_url"), c["url"], out own);
            return new Fields { { "address", address }, { "own", own } };
        }

        private static Fields File(Fields c)
        {
            string path = Path.Combine(Path.GetTempPath(), "wardfix-vector-" + Guid.NewGuid().ToString("N"));
            System.IO.File.WriteAllBytes(path, Protocol.Decode(c["content_b64u"]));
            try
            {
                return One("result", Disk.FileProblem(path, Number(c, "size"), Text(c, "sha256")) ?? "ok");
            }
            finally
            {
                System.IO.File.Delete(path);
            }
        }

        private static Fields Handshake(Fields c)
        {
            Fields body;
            Session session = Protocol.FinishHandshake(Protocol.Bytes(Text(c, "answer_utf8")), Keys(c), Text(c, "owner_id"), Text(c, "app_id"),
                                                       Text(c, "version"), Hex(c, "hwid"), new X25519PrivateKeyParameters(Hex(c, "client_private"), 0),
                                                       Hex(c, "client_nonce"), out body);
            if (session == null) return new Fields { { "ok", false }, { "code", Json.Text(body, "code") ?? "ERROR" } };
            return new Fields
            {
                { "ok", true }, { "k_c2s", Protocol.Hex(session.ClientKey) }, { "k_s2c", Protocol.Hex(session.ServerKey) },
                { "session_id", Protocol.Hex(session.Id) }, { "server_time", body["server_time"] }
            };
        }

        private static Fields Release(Fields c)
        {
            var answer = (Fields)c["answer"];
            List<KeyChange> keep;
            byte[] key = Documents.CurrentReleaseKey(Text(c, "app_id"), Protocol.Decode(c["built_in"]), new KeyChange[0], answer["key_changes"], out keep);
            if (answer["release"] == null) return One("result", "none");
            bool current;
            Documents.CheckRelease(answer["release"], key, Text(c, "app_id"), Text(c, "platform"), Text(c, "channel"), Text(c, "version"),
                                   Number(c, "highest_installed"), Text(c, "installed_version"), Number(c, "now"), out current);
            return One("result", current ? "current" : "update");
        }

        private static Fields OfflinePass(Fields c)
        {
            Pass pass;
            int level = 0;
            string reason = Documents.OpenPass(c["answer"], Keys(c), Text(c, "app_id"), Text(c, "hwid"), out pass);
            if (pass != null) reason = Documents.JudgePass(pass, Number(c, "now"), (long?)c["latest_seen"], out level);
            return new Fields { { "reason", reason }, { "level", level } };
        }
    }
}
