using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;

namespace Wardfix.Testing
{
    /// <summary>Limits, certificates and proxies.</summary>
    internal static class NetworkTests
    {
        private const string Key = FakeServer.Key;

        private static WardfixClient Client(FakeServer server, string url, Action<WardfixOptions> change = null)
        {
            var options = new WardfixOptions
            {
                Version = "1.0.0", KeepState = false, HeartbeatInterval = TimeSpan.Zero, Timeout = TimeSpan.FromSeconds(8), Fingerprint = new byte[1],
                SendProgramHash = false, OnInvalid = reason => { }
            };
            if (change != null) change(options);
            WardfixConfig config = server.Config();
            config.ServerUrl = url;
            return new WardfixClient(config, options);
        }

        /// <summary>Stands for everything on the way that hangs without being asynchronous: a name lookup, the search for a proxy.</summary>
        private sealed class HangingProxy : IWebProxy
        {
            public ICredentials Credentials { get; set; }

            public Uri GetProxy(Uri destination)
            {
                Thread.Sleep(15000);
                return new Uri("http://127.0.0.1:1");
            }

            public bool IsBypassed(Uri host)
            {
                return false;
            }
        }

        [Test]
        private static void SomethingThatHangsBeforeTheConnection()
        {
            using (var server = new FakeServer())
            using (WardfixClient c = Client(server, "https://license.test", o => { o.Proxy = new HangingProxy(); o.Timeout = TimeSpan.FromMilliseconds(400); }))
            {
                Stopwatch watch = Stopwatch.StartNew();
                Check.Throws<NetworkException>("the call", () => c.License(Key));
                Check.That("it took " + watch.Elapsed, watch.Elapsed.TotalSeconds < 5);
            }
        }

        [Test]
        private static void AServerThatSendsOneByteNowAndThen()
        {
            using (var server = new FakeServer())
            using (WardfixClient c = Client(server, server.Url, o => o.Timeout = TimeSpan.FromMilliseconds(500)))
            {
                server.Before = request =>
                {
                    request.Reply(200, new byte[1], 1000000);
                    for (int i = 0; i < 100; i++)
                    {
                        Thread.Sleep(100);
                        request.Wire.WriteByte(1);
                    }
                    return true;
                };
                Stopwatch watch = Stopwatch.StartNew();
                Check.Throws<NetworkException>("the call", () => c.License(Key));
                Check.That("it took " + watch.Elapsed, watch.Elapsed.TotalSeconds > 1.3 && watch.Elapsed.TotalSeconds < 4);
            }
        }

        [Test]
        private static void AnAnswerThatIsTooLargeOrCutShort()
        {
            using (var server = new FakeServer())
            using (WardfixClient c = Client(server, server.Url, o => o.Limits.Answer = 1000))
            {
                var answers = new List<Action<Request>>
                {
                    r => r.Reply(200, new byte[5000]), r => r.Reply(200, new byte[5000], -1), r => r.Reply(200, new byte[10], 900), r => r.Reply(503, new byte[10]),
                    r => r.Reply(307, new byte[0], null, "Location: " + server.Url + "/elsewhere"), r => r.Reply(204, new byte[0], -1),
                    r => r.Wire.Write(new byte[] { 65, 66, 13, 10, 13, 10 }, 0, 6)
                };
                for (int i = 0; i < answers.Count; i++)
                {
                    Action<Request> answer = answers[i];
                    int before = server.Posts.Count;
                    server.Before = request =>
                    {
                        answer(request);
                        return true;
                    };
                    Check.Throws<NetworkException>("answer " + i, () => c.License(Key));
                    Check.Equal("requests for answer " + i, server.Posts.Count - before, 1);
                }
                server.Before = request =>
                {
                    request.Reply(200, Encoding.ASCII.GetBytes("<html>"));
                    return true;
                };
                Check.Throws<IntegrityException>("a page", () => c.License(Key));
            }
        }

        [Test]
        private static void WhatARequestLooksLike()
        {
            using (var server = new FakeServer())
            using (WardfixClient c = Client(server, server.Url))
            {
                c.License(Key);
                foreach (Request request in server.Posts)
                {
                    Check.Equal("Accept-Encoding", request.Header("Accept-Encoding"), "identity");
                    Check.That("no cookie, no waiting for permission", request.Header("Cookie") == null && request.Header("Expect") == null);
                }
                Check.Equal("kind of the handshake", server.Posts[0].Header("Content-Type"), "application/json");
                Check.Equal("kind of a call", server.Posts[1].Header("Content-Type"), "application/octet-stream");
            }
        }

        private static string Save(TestCertificates certificates, string name)
        {
            string path = Path.Combine(Runner.Folder, name);
            File.WriteAllText(path, certificates.AuthorityPem);
            return path;
        }

        /// <summary>The server speaks TLS 1.2 only. The settings of the program must be the same afterwards, and must not matter.</summary>
        [Test]
        private static void CertificatesOfACompanyNetwork()
        {
            var tls = new TestCertificates();
            string file = Save(tls, "company.pem"), other = Save(new TestCertificates(), "other.pem"); // the same names, another key
            SecurityProtocolType before = ServicePointManager.SecurityProtocol;
            using (var server = new FakeServer(tls))
            {
                string url = "https://localhost:" + server.Port;
                using (WardfixClient c = Client(server, url)) Check.Throws<NetworkException>("nobody knows the authority", () => c.License(Key));
                using (WardfixClient c = Client(server, url, o => o.CaFile = other)) Check.Throws<NetworkException>("another authority", () => c.License(Key));
                using (WardfixClient c = Client(server, url, o => o.CaFile = file)) Check.Equal("level", c.License(Key).Level, 2);
                using (WardfixClient c = Client(server, "https://[::1]:1", o => o.CaFile = file)) Check.Throws<NetworkException>("nobody there", () => c.License(Key));
                ServicePointManager.ServerCertificateValidationCallback = (sender, certificate, chain, errors) => true;
                try
                {
                    using (WardfixClient c = Client(server, url)) Check.Throws<NetworkException>("a program that accepts everything elsewhere", () => c.License(Key));
                }
                finally
                {
                    ServicePointManager.ServerCertificateValidationCallback = null;
                }
            }
            Check.Equal("global setting", ServicePointManager.SecurityProtocol, before);
        }

        [Test]
        private static void AProxyIsUsedExceptForThisComputer()
        {
            var tls = new TestCertificates();
            string file = Save(tls, "company.pem");
            using (var server = new FakeServer(tls))
            using (var proxy = new Proxy(server.Port))
            {
                var address = new WebProxy("http://127.0.0.1:" + proxy.Port);
                using (WardfixClient c = Client(server, "https://license.test", o => { o.Proxy = address; o.CaFile = file; })) Check.Equal("level", c.License(Key).Level, 2);
                Check.That("the proxy was asked", proxy.Asked.Count > 0 && proxy.Asked.TrueForAll(line => line == "CONNECT license.test:443"));
                using (WardfixClient c = Client(server, "https://other.test", o => { o.Proxy = address; o.CaFile = file; }))
                    Check.Throws<NetworkException>("the certificate has another name", () => c.License(Key));
                using (WardfixClient c = Client(server, "https://license.test", o => o.Proxy = address))
                    Check.Throws<NetworkException>("a proxy that opens connections", () => c.License(Key));
                proxy.Asked.Clear();
                using (WardfixClient c = Client(server, "https://localhost:" + server.Port, o => { o.Proxy = address; o.CaFile = file; })) c.License(Key);
                using (WardfixClient c = Client(server, "https://localhost:1", o => { o.Proxy = address; o.UseProxy = false; })) Check.Throws<NetworkException>("no proxy", () => c.License(Key));
                Check.Equal("requests at the proxy", proxy.Asked.Count, 0);
            }
        }
    }
}
