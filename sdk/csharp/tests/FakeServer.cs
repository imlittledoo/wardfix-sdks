using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Org.BouncyCastle.X509;

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    /// <summary>One request, and the ways to answer it.</summary>
    internal sealed class Request
    {
        internal string Method, Path;
        internal readonly Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal byte[] Body;
        internal Stream Wire;

        internal string Header(string name)
        {
            string value;
            return Headers.TryGetValue(name, out value) ? value : null;
        }

        internal static Request Read(Stream wire)
        {
            var head = new List<byte>();
            while (head.Count < 4 || head[head.Count - 4] != 13 || head[head.Count - 3] != 10 || head[head.Count - 2] != 13 || head[head.Count - 1] != 10)
            {
                int b = wire.ReadByte();
                if (b < 0) return null;
                head.Add((byte)b);
            }
            string[] lines = Encoding.ASCII.GetString(head.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
            string[] first = lines[0].Split(' ');
            var request = new Request { Method = first[0], Path = first[1], Wire = wire };
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                request.Headers[lines[i].Substring(0, colon)] = lines[i].Substring(colon + 1).Trim();
            }
            request.Body = new byte[int.Parse(request.Header("Content-Length") ?? "0")];
            int have = 0, n;
            while (have < request.Body.Length && (n = wire.Read(request.Body, have, request.Body.Length - have)) > 0) have += n;
            return request;
        }

        /// <summary>A length of -1 leaves Content-Length out.</summary>
        internal void Reply(int status, byte[] body, long? length = null, params string[] headers)
        {
            var head = new StringBuilder("HTTP/1.1 " + status + " X\r\nConnection: close\r\n");
            if (length != -1) head.Append("Content-Length: " + (length ?? body.Length) + "\r\n");
            foreach (string header in headers) head.Append(header + "\r\n");
            byte[] bytes = Encoding.ASCII.GetBytes(head + "\r\n");
            Wire.Write(bytes, 0, bytes.Length);
            Wire.Write(body, 0, body.Length);
            Wire.Flush();
        }
    }

    /// <summary>A small HTTP server on this computer, with or without TLS 1.2.</summary>
    internal class Server : IDisposable
    {
        private readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
        private readonly TestCertificates _tls;
        internal Action<Request> Handle;
        internal readonly int Port;

        internal Server(TestCertificates tls = null)
        {
            _tls = tls;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            new Thread(Accept) { IsBackground = true }.Start();
        }

        private void Accept()
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = _listener.AcceptTcpClient();
                }
                catch (Exception)
                {
                    return;
                }
                new Thread(() => Serve(client)) { IsBackground = true }.Start();
            }
        }

        protected virtual void Serve(TcpClient client)
        {
            try
            {
                using (client)
                {
                    client.NoDelay = true;
                    Stream wire = client.GetStream();
                    TlsServerProtocol tls = null;
                    if (_tls != null)
                    {
                        tls = new TlsServerProtocol(wire);
                        tls.Accept(_tls.NewServer());
                        wire = tls.Stream;
                    }
                    Request request = Request.Read(wire);
                    if (request != null) Handle(request);
                    if (tls != null) tls.Close();
                    client.Client.Shutdown(SocketShutdown.Send);
                    client.Client.ReceiveTimeout = 2000;
                    client.GetStream().Read(new byte[1], 0, 1); // lets the other side read everything first
                }
            }
            catch (Exception)
            {
                // programs hang up; that is part of the tests
            }
        }

        public virtual void Dispose()
        {
            _listener.Stop();
        }
    }

    /// <summary>An authority nobody else knows, and a certificate for license.test and localhost. Only in memory.</summary>
    internal sealed class TestCertificates
    {
        private readonly AsymmetricCipherKeyPair _key = NewKey();
        private readonly byte[] _leaf;
        internal readonly string AuthorityPem;

        private static AsymmetricCipherKeyPair NewKey()
        {
            var generator = new ECKeyPairGenerator("ECDSA");
            generator.Init(new ECKeyGenerationParameters(SecObjectIdentifiers256, new SecureRandom()));
            return generator.GenerateKeyPair();
        }

        private static readonly Org.BouncyCastle.Asn1.DerObjectIdentifier SecObjectIdentifiers256 =
            Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers.SecP256r1;

        internal TestCertificates()
        {
            AsymmetricCipherKeyPair authority = NewKey();
            X509Certificate root = Issue("CN=Muster company CA", authority, "CN=Muster company CA", authority, true);
            _leaf = Issue("CN=license.test", _key, "CN=Muster company CA", authority, false).GetEncoded();
            AuthorityPem = "a comment\n-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(root.GetEncoded(), Base64FormattingOptions.InsertLineBreaks)
                           + "\n-----END CERTIFICATE-----\n";
        }

        private static X509Certificate Issue(string name, AsymmetricCipherKeyPair key, string issuer, AsymmetricCipherKeyPair issuerKey, bool authority)
        {
            var generator = new X509V3CertificateGenerator();
            generator.SetSerialNumber(new BigInteger(1, Protocol.Random(16)));
            generator.SetSubjectDN(new X509Name(name));
            generator.SetIssuerDN(new X509Name(issuer));
            generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
            generator.SetNotAfter(DateTime.UtcNow.AddDays(2));
            generator.SetPublicKey(key.Public);
            generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(authority));
            if (authority) generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));
            else
                generator.AddExtension(X509Extensions.SubjectAlternativeName, false,
                                       new GeneralNames(new[] { new GeneralName(GeneralName.DnsName, "license.test"), new GeneralName(GeneralName.DnsName, "localhost") }));
            return generator.Generate(new Asn1SignatureFactory("SHA256WITHECDSA", issuerKey.Private));
        }

        internal TlsServer NewServer()
        {
            return new Side(this);
        }

        private sealed class Side : DefaultTlsServer
        {
            private readonly TestCertificates _owner;

            internal Side(TestCertificates owner) : base(new BcTlsCrypto(new SecureRandom()))
            {
                _owner = owner;
            }

            protected override ProtocolVersion[] GetSupportedVersions()
            {
                return ProtocolVersion.TLSv12.Only();
            }

            protected override int[] GetSupportedCipherSuites() // the others need an RSA certificate
            {
                return new[] { CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 };
            }

            protected override TlsCredentialedSigner GetECDsaSignerCredentials()
            {
                var crypto = (BcTlsCrypto)Crypto;
                var chain = new Certificate(new TlsCertificate[] { new BcTlsCertificate(crypto, _owner._leaf) });
                return new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(m_context), crypto, _owner._key.Private, chain,
                                                          SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));
            }
        }
    }

    /// <summary>Answers CONNECT and leads every name to one port on this computer.</summary>
    internal sealed class Proxy : Server
    {
        private readonly int _target;
        internal readonly List<string> Asked = new List<string>();

        internal Proxy(int target)
        {
            _target = target;
        }

        protected override void Serve(TcpClient near)
        {
            try
            {
                using (near)
                using (var far = new TcpClient())
                {
                    Request request = Request.Read(near.GetStream());
                    lock (Asked) Asked.Add(request.Method + " " + request.Path);
                    far.Connect(IPAddress.Loopback, _target);
                    byte[] yes = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n");
                    near.GetStream().Write(yes, 0, yes.Length);
                    var back = new Thread(() => Copy(far, near)) { IsBackground = true };
                    back.Start();
                    Copy(near, far);
                    back.Join(5000);
                }
            }
            catch (Exception)
            {
            }
        }

        private static void Copy(TcpClient from, TcpClient to)
        {
            try
            {
                from.GetStream().CopyTo(to.GetStream());
                to.Client.Shutdown(SocketShutdown.Send);
            }
            catch (Exception)
            {
            }
        }
    }

    /// <summary>A license server reduced to what a test needs. <see cref="Answers"/> holds one function per method.</summary>
    internal sealed class FakeServer : Server
    {
        internal const string AppId = "bbbbbbbbbbbbbbbbbbbbbbbbbb", Owner = "cccccccccccccccccccccccccc", Key = "MUSTER-AAAA-BBBB-CCCC",
                              Password = "a-password-nobody-may-see", Link = "/api/v1/download/secret-link";
        internal static readonly string Token = new string('d', 26) + ".token-that-nobody-may-see", ReleaseId = new string('e', 26);
        internal static readonly byte[] Content = Protocol.Random(200000);

        internal sealed class Seat
        {
            internal byte[] FromClient, ToClient;
            internal string Hwid;
            internal bool Update, SignedIn;
            internal long Last;
        }

        internal readonly Ed25519PrivateKeyParameters SigningKey = new Ed25519PrivateKeyParameters(Protocol.Random(32), 0);
        internal readonly Ed25519PrivateKeyParameters ReleaseKey = new Ed25519PrivateKeyParameters(Protocol.Random(32), 0);
        internal readonly Dictionary<string, Seat> Seats = new Dictionary<string, Seat>();
        internal readonly List<KeyValuePair<string, Fields>> Calls = new List<KeyValuePair<string, Fields>>();
        internal readonly List<string> Ranges = new List<string>();
        internal readonly List<Request> Posts = new List<Request>();
        internal readonly Dictionary<string, Func<Fields, Seat, Fields>> Answers = new Dictionary<string, Func<Fields, Seat, Fields>>();
        internal readonly Fields ManifestFields = new Fields();
        internal volatile Func<Request, bool> Before = request => false; // true: it took care of a POST
        internal volatile Func<string, bool> LoseAnswer = method => false; // the call is carried out, but its answer gets lost
        internal volatile Action<Request> Download;
        internal int OfflineDays = 14, CounterMistakes;
        internal long Offset;

        internal FakeServer(TestCertificates tls = null) : base(tls)
        {
            Handle = Route;
            Func<Fields, Seat, Fields> nothing = (p, s) => new Fields();
            Answers["license"] = Answers["login"] = Answers["register"] = (p, s) =>
            {
                s.SignedIn = true;
                return SignedIn(s);
            };
            Answers["check"] = (p, s) => SignedIn(s);
            foreach (string name in new[] { "logout", "update.result", "notice.shown", "log", "selfban" }) Answers[name] = nothing;
            Answers["var.get"] = (p, s) => new Fields { { "value", "v:" + p["name"] } };
            Answers["notice.list"] = (p, s) => new Fields { { "notices", new List<object>() } };
            Answers["release.latest"] = (p, s) => new Fields { { "release", Offer() }, { "key_changes", new List<object>() }, { "server_time", Now } };
        }

        internal void ForgetSeats()
        {
            lock (Seats) Seats.Clear();
        }

        internal string Url
        {
            get { return "http://127.0.0.1:" + Port; }
        }

        internal long Now
        {
            get { return DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Offset; }
        }

        internal WardfixConfig Config()
        {
            var config = new WardfixConfig
            {
                ServerUrl = Url, OwnerId = Owner, AppId = AppId, ReleasePublicKey = Protocol.Encode(ReleaseKey.GeneratePublicKey().GetEncoded())
            };
            config.PublicKeys.Add("k1", Protocol.Encode(SigningKey.GeneratePublicKey().GetEncoded()));
            return config;
        }

        internal List<Fields> Named(string method)
        {
            lock (Calls) return Calls.FindAll(call => call.Key == method).ConvertAll(call => call.Value);
        }

        internal static Func<Fields, Seat, Fields> Refusal(string code, Fields data = null)
        {
            return (p, s) => new Fields { { "ok", false }, { "code", code }, { "message", "no" }, { "data", data ?? new Fields() } };
        }

        private void Route(Request request)
        {
            if (request.Method == "GET")
            {
                lock (Ranges) Ranges.Add(request.Header("Range"));
                Action<Request> download = Download;
                if (download != null) download(request);
                else request.Reply(200, Content);
                return;
            }
            lock (Posts) Posts.Add(request);
            if (Before(request)) return;
            if (request.Path == "/api/v1/init") request.Reply(200, Init(Json.ReadObject(request.Body)));
            else Rpc(request);
        }

        internal static byte[] Sign(Ed25519PrivateKeyParameters key, byte[] message)
        {
            var signer = new Ed25519Signer();
            signer.Init(true, key);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
        }

        private byte[] Init(Fields request)
        {
            var mine = new X25519PrivateKeyParameters(Protocol.Random(32), 0);
            byte[] id = Protocol.Random(32), nonce = Protocol.Random(32), publicKey = mine.GeneratePublicKey().GetEncoded();
            byte[] theirs = Protocol.Decode(request["client_pub"]), clientNonce = Protocol.Decode(request["client_nonce"]), hwid = Protocol.Decode(request["hwid"]);
            var shared = new byte[32];
            mine.GenerateSecret(new X25519PublicKeyParameters(theirs, 0), shared, 0);
            byte[] th = Protocol.Sha256(Protocol.LP("wardfix/v1/init"), Protocol.LP(Owner), Protocol.LP(AppId), Protocol.LP((string)request["version"]),
                                        Protocol.LP(hwid), Protocol.LP(theirs), Protocol.LP(clientNonce), Protocol.LP(publicKey), Protocol.LP(nonce), Protocol.LP(id));
            var hkdf = new HkdfBytesGenerator(new Sha256Digest());
            hkdf.Init(new HkdfParameters(shared, Protocol.Join(clientNonce, nonce), Protocol.Join(Protocol.Bytes("wardfix/v1/keys"), th)));
            var okm = new byte[64];
            hkdf.GenerateBytes(okm, 0, 64);
            lock (Seats)
                Seats[Protocol.Hex(id)] = new Seat
                {
                    FromClient = Protocol.Slice(okm, 0, 32), ToClient = Protocol.Slice(okm, 32, 32), Hwid = Protocol.Hex(hwid), Update = Json.IsTrue(request, "update")
                };
            byte[] body = Json.WriteBytes(new Fields
            {
                { "ok", true }, { "session_id", Protocol.Encode(id) }, { "server_pub", Protocol.Encode(publicKey) }, { "server_nonce", Protocol.Encode(nonce) },
                { "server_time", Now }, { "app", new Fields { { "name", "Muster" }, { "status", "active" } } }
            });
            byte[] signature = Sign(SigningKey, Protocol.Join(Protocol.LP("wardfix/v1/init-resp"), Protocol.LP(clientNonce), Protocol.LP(body)));
            return Json.WriteBytes(new Fields { { "v", 1 }, { "kid", "k1" }, { "body", Protocol.Encode(body) }, { "sig", Protocol.Encode(signature) } });
        }

        private static byte[] Cipher(bool encrypt, byte[] key, byte[] counter, byte[] aad, byte[] input)
        {
            var cipher = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), 128, Protocol.Join(new byte[4], counter), aad));
            var output = new byte[cipher.GetOutputSize(input.Length)];
            int n = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            cipher.DoFinal(output, n);
            return output;
        }

        private void Rpc(Request request)
        {
            byte[] frame = request.Body, id = Protocol.Slice(frame, 1, 32), counter = Protocol.Slice(frame, 33, 8);
            Seat seat;
            lock (Seats) Seats.TryGetValue(Protocol.Hex(id), out seat);
            if (seat == null)
            {
                request.Reply(401, new byte[0]);
                return;
            }
            Fields call = Json.ReadObject(Cipher(false, seat.FromClient, counter, Protocol.Join(new byte[] { 1 }, id, counter), Protocol.Slice(frame, 41, frame.Length - 41)));
            var method = (string)call["m"];
            Fields answer;
            lock (Calls)
            {
                long number = 0;
                foreach (byte b in counter) number = number * 256 + b;
                if (number != seat.Last + 1) CounterMistakes++;
                seat.Last = number;
                Calls.Add(new KeyValuePair<string, Fields>(method, (Fields)call["p"]));
                bool open = method == "license" || method == "login" || method == "register" || method.StartsWith("release.") || method.StartsWith("notice.")
                            || method.StartsWith("update.");
                if (!open && !seat.SignedIn) answer = Refusal("NOT_AUTHENTICATED")(null, seat);
                else if (seat.SignedIn && (method == "license" || method == "login")) answer = Refusal("ALREADY_AUTHENTICATED")(null, seat);
                else answer = Answers[method]((Fields)call["p"], seat);
            }
            if (LoseAnswer(method)) return;
            byte[] plain = Json.WriteBytes(answer.ContainsKey("ok") ? answer : new Fields { { "ok", true }, { "data", answer } });
            byte[] sealedText = Cipher(true, seat.ToClient, counter, Protocol.Join(new byte[] { 2 }, id, counter), plain);
            byte[] signature = Sign(SigningKey, Protocol.Join(Protocol.LP("wardfix/v1/rpc-resp"), id, counter, sealedText));
            request.Reply(200, Protocol.Join(new byte[] { 1 }, counter, sealedText, signature));
        }

        internal Fields SignedIn(Seat seat)
        {
            object pass = null;
            if (OfflineDays > 0)
            {
                byte[] body = Json.WriteBytes(new Fields
                {
                    { "type", "wardfix/offline/v1" }, { "app_id", AppId }, { "installation", new string('d', 26) }, { "user", "Muster" }, { "hwid", seat.Hwid },
                    { "level", 2 }, { "tiers", new List<object> { new Fields { { "name", "Pro" }, { "level", 2 }, { "expires_at", null } } } },
                    { "version", "1.0.0" }, { "issued_at", Now }, { "valid_until", Now + OfflineDays * 86400 }
                });
                pass = new Fields
                {
                    { "pass", Protocol.Encode(body) }, { "sig", Protocol.Encode(Sign(SigningKey, Protocol.SignedMessage("offline", body))) }, { "kid", "k1" }
                };
            }
            return new Fields
            {
                {
                    "user", new Fields
                    {
                        { "username", "Muster" }, { "level", 2 },
                        { "tiers", new List<object> { new Fields { { "name", "Pro" }, { "level", 2 }, { "expires_at", null }, { "active", true } } } }
                    }
                },
                { "server_time", Now }, { "installation", new Fields { { "id", new string('d', 26) }, { "token", Token } } }, { "offline_pass", pass },
                { "notices", 1 }, { "latest", null }
            };
        }

        internal Fields Offer(string url = Link)
        {
            string kid = Protocol.KeyId(ReleaseKey.GeneratePublicKey().GetEncoded());
            var manifest = new Fields
            {
                { "type", "wardfix/release/v1" }, { "app_id", AppId }, { "key_id", kid }, { "version", "1.0.1" }, { "sequence", 7 }, { "channel", "stable" },
                { "platform", "any" }, { "file_name", "setup.exe" }, { "size", Content.Length }, { "sha256", Protocol.Hex(Protocol.Sha256(Content)) },
                { "security", true }, { "created_at", 1 }, { "expires_at", Now + 100 * 86400 }
            };
            foreach (KeyValuePair<string, object> field in ManifestFields) manifest[field.Key] = field.Value;
            byte[] raw = Json.WriteBytes(manifest);
            return new Fields
            {
                { "id", ReleaseId }, { "version", manifest["version"] }, { "sequence", 7 }, { "notes", "a\u202eb" }, { "manifest", Protocol.Encode(raw) },
                { "signature", Protocol.Encode(Sign(ReleaseKey, Protocol.SignedMessage("release", raw))) }, { "key_id", kid },
                { "download", new Fields { { "url", url }, { "expires_at", null } } }, { "download_refused", "" }
            };
        }
    }
}
