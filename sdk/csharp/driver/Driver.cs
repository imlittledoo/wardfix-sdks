using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// As in a program made for .NET Framework 4.7.2; without this line it would behave as for 4.0. Newer .NET does not look at it.
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.7.2")]

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    /// <summary>
    /// The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
    /// One JSON object per line in, one per line out. It is compiled together with the source of the SDK, because it moves the clock and
    /// speaks about the inside; the library itself offers neither.
    /// </summary>
    internal static class Driver
    {
        /// <summary>download, verify_file or report without an update from check_update.</summary>
        private sealed class NoUpdateException : WardfixException
        {
            internal NoUpdateException() : base("no update")
            {
            }

            public override string Name
            {
                get { return "NoUpdate"; }
            }
        }

        private static readonly List<string> Invalid = new List<string>();
        private static WardfixClient _client;
        private static Update _update;
        private static readonly Dictionary<string, Notice> Known = new Dictionary<string, Notice>();
        private static long _offset;

        private static int Main()
        {
            var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
            var input = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
            string line;
            while ((line = input.ReadLine()) != null)
                if (line.Trim().Length > 0) output.WriteLine(Json.Write(Answer(line)));
            Close();
            return 0;
        }

        private static Fields Answer(string line)
        {
            object id = null;
            var error = new Fields();
            try
            {
                Fields request = Json.ReadObject(Protocol.Bytes(line));
                id = Json.Get(request, "id");
                return new Fields { { "id", id }, { "ok", true }, { "result", Do(Json.Text(request, "cmd"), request) } };
            }
            catch (WardfixException e)
            {
                error.Add("name", e.Name);
                var auth = e as AuthException;
                var update = e as UpdateException;
                var network = e as NetworkException;
                var limited = e as RateLimitedException;
                if (auth != null) error.Add("code", auth.Code);
                if (update != null) error.Add("code", update.Code);
                if (network != null && network.Offline.Length > 0) error.Add("offline", network.Offline);
                if (limited != null && limited.RetryAfter > TimeSpan.Zero) error.Add("retry_after", (long)limited.RetryAfter.TotalSeconds);
            }
            catch (Exception e)
            {
                error.Add("name", "Unexpected " + e.GetType().Name);
            }
            return new Fields { { "id", id }, { "ok", false }, { "error", error } };
        }

        private static readonly Fields Nothing = new Fields();

        private static object Do(string command, Fields a)
        {
            switch (command)
            {
                case "hello":
                    return new Fields
                    {
                        { "sdk", "csharp" }, { "sdk_version", WardfixClient.SdkVersion }, { "language", RuntimeInformation.FrameworkDescription },
                        { "platform", Device.Platform() }, { "missing", new List<object>() }
                    };
                case "vector": return Vectors.Run(Json.Text(a, "group"), Json.Child(a, "case"));
                case "start": return Start(a);
                case "clock":
                    _offset = (long)a["offset"];
                    return Nothing;
                case "license": return User(_client.License(Json.Text(a, "key")));
                case "login": return User(_client.Login(Json.Text(a, "username"), Json.Text(a, "password")));
                case "register": return User(_client.Register(Json.Text(a, "username"), Json.Text(a, "password"), Json.Text(a, "key")));
                case "check": return User(_client.Check());
                case "status": return Status();
                case "check_update":
                    _update = null;
                    _update = _client.CheckUpdate(Json.Text(a, "key"));
                    return new Fields { { "update", Describe(_update) } };
                case "download": return new Fields { { "path", _client.DownloadUpdate(Wanted(), Json.Text(a, "folder")) } };
                case "verify_file":
                    _client.VerifyFile(Json.Text(a, "path"), Wanted());
                    return Nothing;
                case "report":
                    var state = (UpdateState)Enum.Parse(typeof(UpdateState), Json.Text(a, "state"), true);
                    return new Fields { { "delivered", _client.ReportUpdate(Wanted(), state, Json.Text(a, "detail") ?? "") } };
                case "list_notices": return Notices(Json.Text(a, "language") ?? "en");
                case "notice_shown":
                    _client.NoticeShown(Known[Json.Text(a, "notice")]);
                    return Nothing;
                case "forget":
                    _client.Forget();
                    return Nothing;
                case "logout":
                    _client.Logout();
                    return Nothing;
                case "close":
                    Close();
                    return Nothing;
                default: throw new InvalidOperationException();
            }
        }

        private static Fields Start(Fields a)
        {
            Close();
            _offset = Json.Whole(a, "clock_offset", long.MinValue, long.MaxValue) ?? 0;
            _update = null;
            lock (Invalid) Invalid.Clear();
            var options = new WardfixOptions
            {
                Version = Json.Text(a, "version"), StateFolder = Json.Text(a, "state_dir"), Fingerprint = Vectors.FromHex(Json.Text(a, "fingerprint_hex")),
                Platform = Json.Text(a, "platform"), Channel = Json.Text(a, "channel"), SendProgramHash = false,
                Timeout = TimeSpan.FromSeconds(Convert.ToDouble(Json.Get(a, "timeout") ?? 5L)),
                HeartbeatInterval = TimeSpan.FromSeconds(Convert.ToDouble(Json.Get(a, "heartbeat") ?? 0L)),
                Log = Console.Error.WriteLine,
                OnInvalid = reason =>
                {
                    lock (Invalid) Invalid.Add(reason);
                }
            };
            options.Now = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds() + System.Threading.Volatile.Read(ref _offset);
            _client = new WardfixClient(WardfixConfig.FromFields(Json.Child(a, "config")), options);
            return new Fields { { "hwid", _client.DeviceId } };
        }

        private static void Close()
        {
            if (_client != null) _client.Dispose();
            _client = null;
        }

        private static Update Wanted()
        {
            if (_update == null) throw new NoUpdateException();
            return _update;
        }

        private static Fields User(UserInfo user)
        {
            return new Fields { { "username", user.Username }, { "level", user.Level }, { "offline", user.Offline } };
        }

        private static Fields Status()
        {
            OfflineStatus pass = _client.OfflineStatus();
            LatestVersion latest = _client.Latest;
            List<string> reasons;
            lock (Invalid) reasons = new List<string>(Invalid);
            return new Fields
            {
                { "authenticated", _client.Authenticated }, { "offline", _client.Offline }, { "notices_waiting", _client.NoticesWaiting },
                {
                    "latest", latest == null ? null
                        : new Fields { { "version", latest.Version }, { "sequence", latest.Sequence }, { "security", latest.Security } }
                },
                { "invalid", reasons }, { "state_ok", _client.StateError.Length == 0 },
                {
                    "pass", new Fields
                    {
                        { "usable", pass.Usable }, { "reason", pass.Reason }, { "seconds_left", (long)pass.TimeLeft.TotalSeconds }, { "level", pass.Level }
                    }
                }
            };
        }

        private static Fields Describe(Update u)
        {
            return u == null ? null : new Fields
            {
                { "id", u.Id }, { "version", u.Version }, { "sequence", u.Sequence }, { "security", u.Security }, { "file_name", u.FileName },
                { "size", u.Size }, { "sha256", u.Sha256 }, { "download_refused", u.DownloadRefused }
            };
        }

        private static Fields Notices(string language)
        {
            var found = new List<object>();
            Known.Clear();
            foreach (Notice n in _client.Notices(language))
            {
                Known[n.Id] = n;
                found.Add(new Fields
                {
                    { "id", n.Id }, { "created_at", n.CreatedUnix }, { "severity", n.Severity }, { "exploited", n.Exploited }, { "subject", n.Subject },
                    { "body", n.Body }, { "versions", n.Versions }, { "fixed_in", n.FixedIn }, { "release_id", n.ReleaseId }
                });
            }
            return new Fields { { "notices", found } };
        }
    }
}
