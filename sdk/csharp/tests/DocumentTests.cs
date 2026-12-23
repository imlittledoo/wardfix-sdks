using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    /// <summary>JSON, the vectors, settings and the device: nothing here needs a server.</summary>
    internal static class DocumentTests
    {
        /// <summary>The files are in the repository of Wardfix, not in the ZIP of the dashboard; check.py says where they are.</summary>
        /// <summary>The file named in the environment, or else the one of the repository this is run in (or below).</summary>
        private static Fields SharedFile(string variable)
        {
            string path = Environment.GetEnvironmentVariable(variable);
            if (string.IsNullOrEmpty(path))
            {
                string inRepository = variable == "WARDFIX_TEST_CONFORMANCE" ? Path.Combine("sdk", "conformance", "vectors.json")
                                                                              : Path.Combine("docs", "test-vectors.json");
                for (string folder = Directory.GetCurrentDirectory(); folder != null; folder = Path.GetDirectoryName(folder))
                    if (File.Exists(Path.Combine(folder, inRepository)))
                    {
                        path = Path.Combine(folder, inRepository);
                        break;
                    }
            }
            if (!string.IsNullOrEmpty(path)) return Json.ReadObject(File.ReadAllBytes(path));
            Console.WriteLine("not run: the file for " + variable + " is not here");
            return null;
        }

        [Test]
        private static void AllSharedVectors()
        {
            Fields all = SharedFile("WARDFIX_TEST_CONFORMANCE");
            if (all == null) return;
            var bad = new List<string>();
            int count = 0;
            foreach (KeyValuePair<string, object> group in (Fields)all["groups"])
                foreach (object item in (List<object>)group.Value)
                {
                    var c = (Fields)item;
                    var wanted = (Fields)c["expect"];
                    Fields got = Vectors.Run(group.Key, (Fields)c["in"]);
                    bool same = got.Count == wanted.Count;
                    foreach (KeyValuePair<string, object> field in wanted) same &= got.ContainsKey(field.Key) && Json.Write(got[field.Key]) == Json.Write(field.Value);
                    if (!same) bad.Add((string)c["id"]);
                    count++;
                }
            Check.Equal("vectors that differ", string.Join(" ", bad), "");
            Check.That("there are vectors", count > 200);
        }

        [Test]
        private static void ProtocolVectorsOfTheServer()
        {
            Fields all = SharedFile("WARDFIX_TEST_PROTOCOL");
            if (all == null) return;
            var hwid = (Fields)all["hwid"];
            Check.Equal("device ID", Protocol.Hex(Protocol.DeviceId((string)hwid["app_id"], Vectors.FromHex((string)hwid["raw_fingerprint"]))), hwid["hwid"]);
        }

        [Test]
        private static void JsonIsStrict()
        {
            foreach (string bad in new[]
            {
                "", " ", "{", "}", "[]", "1", "null", "\"a\"", "{\"a\":1,}", "{\"a\":1,\"a\":1}", "{\"a\":{\"b\":1,\"\\u0062\":2}}", "{'a':1}", "{a:1}", "{\"a\":01}",
                "{\"a\":+1}", "{\"a\":.5}", "{\"a\":1.}", "{\"a\":1e}", "{\"a\":-}", "{\"a\":NaN}", "{\"a\":Infinity}", "{\"a\":True}", "{\"a\":1}x", "{\"a\":1}{}",
                "{\"a\":\"\n\"}", "{\"a\":\"\\x41\"}", "{\"a\":\"\\u12\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":1//\n}", "{\"a\" 1}", "{\"a\":[1 2]}", "{\"a\":\"", "\ufeff{}",
                "{\"a\":\u00a01}", "{\"a\":tru}", "{,}", "{\"a\":[1,]}", "{\"a\":0x1}"
            })
                Check.Throws<FormatException>("text " + bad, () => Json.ReadObject(Encoding.UTF8.GetBytes(bad)));
            foreach (byte[] bad in new[]
            {
                new byte[] { 0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d }, new byte[] { 0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xc0, 0xaf, 0x22, 0x7d },
                new byte[] { 0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x7d }, Encoding.Unicode.GetBytes("{}")
            })
                Check.Throws<FormatException>("not UTF-8", () => Json.ReadObject(bad));

            Fields good = Json.ReadObject(Encoding.UTF8.GetBytes(" {\"n\":-0,\"i\":9007199254740991,\"f\":5.0,\"e\":5e0,\"big\":99999999999999999999,\"huge\":1e999,"
                                                                 + "\"t\":\"\\u00e9\\ud83d\\ude00\\n\u20ac\",\"b\":true,\"z\":null,\"l\":[1,[]],\"o\":{}} "));
            Check.Equal("whole number", good["i"], 9007199254740991L);
            foreach (string name in new[] { "f", "e", "big", "huge", "b", "t" })
                Check.Equal(name + " as a whole number", Json.Whole(good, name, long.MinValue, long.MaxValue), null);
            Check.Equal("text", good["t"], "\u00e9\ud83d\ude00\n\u20ac");
            Check.Equal("text written and read again", Json.ReadObject(Json.WriteBytes(new Fields { { "t", good["t"] } }))["t"], good["t"]);
        }

        [Test]
        private static void DeepJsonIsAnErrorAndNotTheEndOfTheProcess()
        {
            Check.Throws<FormatException>("lists", () => Json.Read(Encoding.ASCII.GetBytes(new string('[', 1000000))));
            Check.Throws<FormatException>("objects", () => Json.Read(Encoding.ASCII.GetBytes(new StringBuilder().Insert(0, "{\"a\":", 300000).ToString())));
            Json.Read(Encoding.ASCII.GetBytes(new string('[', 64) + new string(']', 64)));
        }

        /// <summary>.NET has a JSON reader in the box; .NET Framework has none. Where it is there, both must agree about 60,000 damaged texts.</summary>
        [Test]
        private static void JsonReaderAgreesWithTheOneOfDotNet()
        {
            Type document = Type.GetType("System.Text.Json.JsonDocument, System.Text.Json", false);
            if (document == null)
            {
                Console.WriteLine("not run on this runtime: comparison with System.Text.Json");
                return;
            }
            MethodInfo parse = Array.Find(document.GetMethods(), m => m.Name == "Parse" && m.GetParameters()[0].ParameterType == typeof(string));
            object options = Activator.CreateInstance(parse.GetParameters()[1].ParameterType);
            var random = new Random(4711);
            string[] seeds =
            {
                "{\"a\":[1,-2.5e+3,true,false,null],\"b\":{\"c\":\"x\\u0041\\n\"},\"d\":\"\"}", "{\"v\":1,\"kid\":\"k\",\"body\":\"AAAA\",\"sig\":\"BB-_\"}", "[0,10,-1,0.1,1E5]"
            };
            const string alphabet = "{}[]\",:\\ 0123456789+-.eEutfnrlasb/\n\t'x";
            int agreed = 0;
            for (int round = 0; round < 60000; round++)
            {
                var text = new StringBuilder(seeds[round % seeds.Length]);
                for (int change = random.Next(1, 4); change > 0; change--)
                {
                    int at = random.Next(text.Length);
                    char c = alphabet[random.Next(alphabet.Length)];
                    if (change % 3 == 0) text.Remove(at, 1);
                    else if (change % 3 == 1) text[at] = c;
                    else text.Insert(at, c);
                }
                string theirs = "good", ours = "good";
                try
                {
                    ((IDisposable)parse.Invoke(null, new[] { text.ToString(), options })).Dispose();
                }
                catch (TargetInvocationException)
                {
                    theirs = "bad";
                }
                try
                {
                    Json.Read(Encoding.ASCII.GetBytes(text.ToString()));
                }
                catch (FormatException e)
                {
                    if (e.Message == "a field appears twice") continue; // theirs lets the last one win
                    ours = "bad";
                }
                Check.Equal("the text " + text, ours, theirs);
                if (ours == "good") agreed++;
            }
            Check.That("some of the texts were good", agreed > 1000);
        }

        private static WardfixConfig Good()
        {
            var config = new WardfixConfig { ServerUrl = "https://license.example.com/", OwnerId = "o", AppId = "a" };
            config.PublicKeys.Add("k", Protocol.Encode(new byte[32]));
            return config;
        }

        private static WardfixClient Make(Action<WardfixConfig, WardfixOptions> change)
        {
            WardfixConfig config = Good();
            var options = new WardfixOptions { Version = "1.0.0", KeepState = false, Fingerprint = new byte[1] };
            change(config, options);
            return new WardfixClient(config, options);
        }

        [Test]
        private static void WrongSettingsAreRefusedAtTheStart()
        {
            Make((c, o) => { }).Dispose();
            var wrong = new List<Action<WardfixConfig, WardfixOptions>>
            {
                (c, o) => c.OwnerId = "", (c, o) => c.AppId = null, (c, o) => c.Protocol = 2, (c, o) => c.PublicKeys.Clear(), (c, o) => c.PublicKeys["k"] = "AAAA",
                (c, o) => c.PublicKeys["k"] += "=", (c, o) => c.ReleasePublicKey = "AAAA", (c, o) => c.ReleasePublicKey = "not base64!", (c, o) => c.Channel = "nightly",
                (c, o) => o.Channel = "Beta", (c, o) => o.Platform = "windows x64", (c, o) => o.Timeout = TimeSpan.Zero,
                (c, o) => o.Timeout = System.Threading.Timeout.InfiniteTimeSpan, (c, o) => o.HeartbeatInterval = TimeSpan.FromSeconds(-1),
                (c, o) => o.CaFile = Path.Combine(Runner.Folder, "missing.pem")
            };
            foreach (string url in new[]
            {
                null, "", "license.example.com", "http://license.example.com", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "http://127.1", "http://0x7f000001",
                "http://localhost.", "http://[::2]", "https://user@license.example.com", "https://a b", "https://license.example.com?x", "https://license.example.com:0",
                "https://license.example.com:99999", "https://", "http://localhost\\@evil.example", "http://localhost\n"
            })
                if (url != "http://localhost\n") wrong.Add((c, o) => c.ServerUrl = url); // spaces around the address are cut off
            foreach (string version in new[] { null, "", "1.0 beta", "1.0\n", new string('x', 33), "1.0/2", "\u00e9", "\u0661.0" }) wrong.Add((c, o) => o.Version = version);
            foreach (Action<WardfixConfig, WardfixOptions> change in wrong) Check.Throws<WardfixException>("setting " + wrong.IndexOf(change), () => Make(change).Dispose());
            foreach (string url in new[] { "http://localhost:8000", "http://127.0.0.1", "http://[::1]:5", "HTTPS://License.Example.com:443/base/" })
                Make((c, o) => c.ServerUrl = url).Dispose();
        }

        [Test]
        private static void TheSettingsFile()
        {
            string text = "{\"server_url\":\"https://x.example\",\"owner_id\":\"o\",\"app_id\":\"a\",\"protocol\":1,\"new_field\":[1],"
                          + "\"public_keys\":[{\"kid\":\"k\",\"key\":\"" + Protocol.Encode(new byte[32]) + "\"}]}";
            string path = Path.Combine(Runner.Folder, "sdk-config.json");
            File.WriteAllText(path, text, new UTF8Encoding(true)); // with the mark some editors write
            WardfixConfig config = WardfixConfig.FromFile(path);
            Check.Equal("server", config.ServerUrl, "https://x.example");
            Check.Equal("channel", config.Channel, "stable");
            Check.Equal("keys", config.PublicKeys.Count, 1);
            new WardfixClient(config, new WardfixOptions { Version = "1", KeepState = false, Fingerprint = new byte[1] }).Dispose();
            foreach (string bad in new[] { "[]", "{", text.Replace("\"protocol\":1", "\"protocol\":\"1\""), text.Replace("\"kid\":\"k\"", "\"kid\":1") })
                Check.Throws<WardfixException>(bad, () => new WardfixClient(WardfixConfig.FromJson(bad), new WardfixOptions { Version = "1", KeepState = false }).Dispose());
            Check.Throws<WardfixException>("no file", () => WardfixConfig.FromFile(path + "x"));
            Check.Throws<WardfixException>("no file beside the program", () => WardfixConfig.FromFile("wardfix-no-such-file.json"));
        }

        [Test]
        private static void TheUsualFolder()
        {
            string before = Environment.GetEnvironmentVariable("WARDFIX_STATE_DIR");
            try
            {
                Environment.SetEnvironmentVariable("WARDFIX_STATE_DIR", "elsewhere");
                Check.Equal("chosen", StateFile.DefaultFolder(), "elsewhere");
                Environment.SetEnvironmentVariable("WARDFIX_STATE_DIR", null);
                if (Disk.IsWindows)
                    Check.Equal("Windows", StateFile.DefaultFolder(), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Wardfix"));
            }
            finally
            {
                Environment.SetEnvironmentVariable("WARDFIX_STATE_DIR", before);
            }
            Check.Equal("a product name that is a path", new StateFile(Runner.Folder, "../../x", "00").Folder, null);
        }

        /// <summary>The rule of sdk/SPEC.md, section 4: without MachineGuid there are no parts of the processor either.</summary>
        [Test]
        private static void WithoutMachineGuidTheProcessorIsLeftOutToo()
        {
            Func<string, Func<string, string, string>> without = missing => (path, name) => name == missing ? null : name == "MachineGuid" ? "G" : " " + name + "  ";
            Func<string, string> parts = missing =>
            {
                var found = new List<string>();
                Device.RegistryParts(found, without(missing));
                return string.Join("|", found);
            };
            Check.Equal("everything", parts(""), "guid:G|cpu:Identifier:Identifier|cpu:ProcessorNameString:ProcessorNameString");
            Check.Equal("without the name", parts("ProcessorNameString"), "guid:G|cpu:Identifier:Identifier");
            Check.Equal("without the identifier", parts("Identifier"), "guid:G|cpu:ProcessorNameString:ProcessorNameString");
            Check.Equal("without MachineGuid", parts("MachineGuid"), "");
        }

        [Test]
        private static void TheDeviceIsAlwaysTheSame()
        {
            byte[] first = Device.RawFingerprint();
            Check.That("something was found", first.Length > 10);
            Check.Equal("the second time", Protocol.Hex(Device.RawFingerprint()), Protocol.Hex(first));
            if (Disk.IsWindows) Check.That("the parts of Windows", Encoding.UTF8.GetString(first).StartsWith("guid:") && Encoding.UTF8.GetString(first).Contains("|vol:"));
            Check.That("hash of the program", Documents.IsLowerHex(Device.ProgramHash(), 64));
        }
    }
}
