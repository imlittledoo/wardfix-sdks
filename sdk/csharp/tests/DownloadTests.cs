using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    internal static class DownloadTests
    {
        private const string Key = FakeServer.Key;

        private static string Target
        {
            get { return Path.Combine(Runner.Folder, "d"); }
        }

        private static string Files(string folder)
        {
            if (!Directory.Exists(folder)) return "";
            var names = new List<string>();
            foreach (string path in Directory.GetFiles(folder, "*", SearchOption.AllDirectories))
                if (Path.GetFileName(path) != "wardfix-download.lock") names.Add(Path.GetFileName(path));
            names.Sort(StringComparer.Ordinal);
            return string.Join(" ", names);
        }

        private sealed class Progress : IProgress<DownloadProgress>
        {
            internal Action<DownloadProgress> Do;

            public void Report(DownloadProgress value)
            {
                Do(value);
            }
        }

        [Test]
        private static void FromTheCheckToTheReport()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                Update update = c.CheckUpdate();
                Check.That("the update", update.Version == "1.0.1" && update.Security && update.CanDownload && update.Notes == "ab");
                DownloadProgress last = default(DownloadProgress);
                string path = c.DownloadUpdate(update, null, new Progress { Do = p => last = p });
                Check.Equal("content", Convert.ToBase64String(File.ReadAllBytes(path)), Convert.ToBase64String(FakeServer.Content));
                Check.That("the place", Path.GetFileName(path) == "setup.exe" && path.StartsWith(Path.GetDirectoryName(s.StatePath)));
                Check.That("the last progress", last.Done == FakeServer.Content.Length && last.Total == last.Done);
                c.VerifyFile(path, update);
                Check.Equal("a second time", c.DownloadUpdate(update), path);
                Check.Equal("requests", s.Server.Ranges.Count, 1);
                c.Dispose();
                WardfixClient next = s.Client(o => o.Version = "1.0.1");
                next.License(Key);
                List<Fields> reports = s.Server.Named("update.result");
                Check.Equal("last report", reports[reports.Count - 1]["state"], "installed");
                Check.Equal("no update", next.CheckUpdate(), null);
                Check.Equal("highest installed", s.Stored()["installed_sequence"], 7L);
                Check.Equal("newest version installed", s.Stored()["installed_version"], "1.0.1");
                Check.That("nothing waits", !s.Stored().ContainsKey("report") && !s.Stored().ContainsKey("update"));
            }
        }

        [Test]
        private static void AReportIsDeliveredAtTheNextContact()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                Update update = c.CheckUpdate();
                s.Cut();
                Check.Equal("delivered", c.ReportUpdate(update, UpdateState.Failed, new string('x', 500)), false);
                s.Repair();
                s.Client().License(Key);
                List<Fields> reports = s.Server.Named("update.result");
                Check.Equal("reports", reports.Count, 1);
                Check.Equal("detail", reports[0]["detail"], new string('x', 200));
                Check.Throws<ArgumentOutOfRangeException>("an unknown state", () => c.ReportUpdate(update, (UpdateState)9));
            }
        }

        [Test]
        private static void UpdatesWorkWithoutASignIn()
        {
            using (var s = new Stage())
            {
                WardfixClient early = s.Client();
                early.CheckUpdate();
                Check.That("no token yet", !s.Server.Named("release.latest")[0].ContainsKey("installation"));
                foreach (FakeServer.Seat seat in s.Server.Seats.Values) Check.That("the handshake says what it is for", seat.Update);
                s.Server.ForgetSeats(); // the server ended the session early
                Check.That("a new one is made", early.CheckUpdate() != null && !early.Authenticated);
                s.Client().License(Key);
                s.Client().CheckUpdate("ANOTHER");
                Fields last = s.Server.Named("release.latest")[2];
                Check.That("token and key", (string)last["installation"] == FakeServer.Token && (string)last["key"] == "ANOTHER" && last.Count == 4);
                s.Server.Answers["notice.list"] = FakeServer.Refusal("INSTALLATION_UNKNOWN");
                Check.Throws<AuthException>("an unknown token", () => s.Client().Notices());
                Check.That("it is thrown away", !s.Stored().ContainsKey("installation"));
            }
        }

        [Test]
        private static void AnUnsafeNameNeverReachesTheDisk()
        {
            using (var s = new Stage())
            {
                s.Server.ManifestFields["file_name"] = "../setup.exe";
                Check.Refused("BAD_FILE_NAME", () => s.Client().CheckUpdate());
                Check.Equal("downloads", s.Server.Ranges.Count, 0);
            }
        }

        [Test]
        private static void AForeignFileIsRefusedAndDeleted()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                Update update = c.CheckUpdate();
                var evil = (byte[])FakeServer.Content.Clone();
                evil[77777] ^= 1;
                s.Server.Download = request => request.Reply(200, evil);
                Check.Refused("WRONG_HASH", () => c.DownloadUpdate(update, Target));
                Check.Equal("files", Files(Target), "");
                Check.Equal("report", s.Server.Named("update.result")[0]["detail"], "WRONG_HASH");
                s.Server.Download = null;
                string path = c.DownloadUpdate(update, Target);
                File.WriteAllBytes(path, evil);
                Check.Refused("WRONG_HASH", () => c.VerifyFile(path, update));
                Check.Refused("WRONG_SIZE", () => c.VerifyFile(path + ".missing", update));
            }
        }

        [Test]
        private static void ADiskThatIsFull()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.Limits.FreeSpace = folder => 1000);
                Check.Refused("DISK_FULL", () => c.DownloadUpdate(c.CheckUpdate(), Target));
                int code = Disk.IsWindows ? unchecked((int)0x80070070) : 28;
                WardfixClient late = s.Client(o => o.Limits.Flush = file => { throw new IOException("no space", code); });
                Check.Refused("DISK_FULL", () => late.DownloadUpdate(late.CheckUpdate(), Target));
                Check.Equal("files", Files(Target), "");
                WardfixClient broken = s.Client(o => o.Limits.Flush = file => { throw new IOException("broken"); });
                Check.Refused("CANNOT_WRITE", () => broken.DownloadUpdate(broken.CheckUpdate(), Target));
                File.WriteAllText(Path.Combine(Runner.Folder, "file"), "in the way");
                Check.Refused("CANNOT_WRITE", () => broken.DownloadUpdate(broken.CheckUpdate(), Path.Combine(Runner.Folder, "file", "below")));
            }
        }

        [Test]
        private static void TwoDownloadsAtOnce()
        {
            using (var s = new Stage())
            {
                WardfixClient first = s.Client(), second = s.Client();
                Update update = first.CheckUpdate(), same = second.CheckUpdate();
                var goOn = new ManualResetEvent(false);
                s.Server.Download = request =>
                {
                    goOn.WaitOne(20000);
                    request.Reply(200, FakeServer.Content);
                };
                Task<string> running = first.DownloadUpdateAsync(update, Target);
                Check.Soon("the first one runs", () => s.Server.Ranges.Count > 0);
                Check.Refused("DOWNLOAD_BUSY", () => second.DownloadUpdate(same, Target));
                Check.That("other calls do not wait for a download", first.CheckUpdate() != null);
                goOn.Set();
                Check.Equal("size", new FileInfo(running.GetAwaiter().GetResult()).Length, (long)FakeServer.Content.Length);
            }
        }

        /// <summary>A server that can continue, like most download servers.</summary>
        private static void Serve(Request request)
        {
            string range = request.Header("Range");
            if (range == null)
            {
                request.Reply(200, FakeServer.Content);
                return;
            }
            int start = int.Parse(range.Substring(6).TrimEnd('-')), size = FakeServer.Content.Length;
            request.Reply(206, Protocol.Slice(FakeServer.Content, start, size - start), null, "Content-Range: bytes " + start + "-" + (size - 1) + "/" + size);
        }

        [Test]
        private static void ADownloadCanBeStoppedAndGoesOnLater()
        {
            using (var s = new Stage())
            {
                s.Server.Download = Serve;
                WardfixClient c = s.Client();
                Update update = c.CheckUpdate();
                Check.Throws<TimeZoneNotFoundException>("an error of the program",
                                                        () => c.DownloadUpdate(update, Target, new Progress { Do = p => { throw new TimeZoneNotFoundException(); } }));
                Check.That("until it is checked it has a name nobody would run", Files(Target).EndsWith(".part") && !Files(Target).Contains(" "));
                using (var stop = new CancellationTokenSource())
                {
                    Task<string> call = c.DownloadUpdateAsync(update, Target, new Progress { Do = p => stop.Cancel() }, stop.Token);
                    ((IAsyncResult)call).AsyncWaitHandle.WaitOne(10000);
                    Check.Equal("state of the task", call.Status, TaskStatus.Canceled);
                }
                Check.That("the piece stays", Files(Target).EndsWith(".part"));
                Check.Equal("size", new FileInfo(c.DownloadUpdate(update, Target)).Length, (long)FakeServer.Content.Length);
                string last = s.Server.Ranges[s.Server.Ranges.Count - 1];
                Check.That("asked for the rest only: " + last, last != null && last.StartsWith("bytes=") && last.EndsWith("-") && last != "bytes=0-");
            }
        }

        [Test]
        private static void OddAnswersToADownload()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                Update update = c.CheckUpdate();
                var ten = new byte[10];
                Action attempt = () => c.DownloadUpdate(update, Target);
                foreach (int status in new[] { 206, 416, 500, 401, 304 })
                {
                    int now = status;
                    s.Server.Download = request => request.Reply(now, now == 304 ? new byte[0] : ten);
                    Check.Throws<NetworkException>("status " + status, attempt);
                }
                s.Server.Download = request => request.Reply(429, ten, null, "Retry-After: 77");
                Check.Equal("wait", Check.Throws<RateLimitedException>("429", attempt).RetryAfter, TimeSpan.FromSeconds(77));
                s.Server.Download = request => request.Reply(404, ten);
                Check.Refused("LINK_EXPIRED", attempt);
                s.Server.Download = request => request.Reply(200, ten);
                Check.Refused("WRONG_SIZE", attempt);
                s.Server.Download = request => request.Reply(200, ten, FakeServer.Content.Length);
                Check.Throws<NetworkException>("cut short", attempt);
                string piece = Files(Target);
                Check.That("a piece stays", piece.EndsWith(".part"));
                foreach (string range in new[] { "bytes 0-9/200000", "bytes 10-199999/*", "bytes 10-199998/200000", "bytes 11-199999/200000", "10-199999/200000", "" })
                {
                    string now = range;
                    File.WriteAllBytes(Path.Combine(Target, piece), ten);
                    s.Server.Download = request => request.Reply(206, new byte[FakeServer.Content.Length - 10], null, now == "" ? "X: y" : "Content-Range: " + now);
                    Check.Throws<NetworkException>("range " + range, attempt);
                    Check.Equal("files after " + range, Files(Target), "");
                }
            }
        }

        [Test]
        private static void RedirectsOfADownload()
        {
            using (var s = new Stage())
            using (var files = new Server())
            {
                string next = null, secret = "";
                int asked = 0;
                files.Handle = request =>
                {
                    asked++;
                    secret += request.Header("Authorization") + request.Header("Cookie") + request.Header("Referer");
                    if (request.Path == "/file") request.Reply(200, FakeServer.Content);
                    else request.Reply(302, new byte[0], null, next == null ? "X: y" : "Location: " + next);
                };
                string start = "http://127.0.0.1:" + files.Port + "/start";
                s.Server.Answers["release.latest"] = (p, seat) => new Fields { { "release", s.Server.Offer(start) } };
                WardfixClient c = s.Client();
                Update update = c.CheckUpdate();
                foreach (string bad in new[]
                {
                    null, "http://files.example.com/x", "file:///c:/windows/x.exe", "ftp://127.0.0.1/x", "//evil.example/x", "\\\\server\\share\\x", "https://a@b/x", start
                })
                {
                    next = bad;
                    asked = 0;
                    Check.Refused("BAD_LINK", () => c.DownloadUpdate(update, Target));
                }
                Check.Equal("requests in a circle", asked, 6);
                next = "/file";
                Check.Equal("size", new FileInfo(c.DownloadUpdate(update, Target)).Length, (long)FakeServer.Content.Length);
                Check.Equal("what went along", secret, "");
            }
        }

        [Test]
        private static void ADownloadThatIsTooSlowOrStopsIsGivenUp()
        {
            using (var s = new Stage())
            {
                s.Server.Download = request =>
                {
                    request.Reply(200, new byte[1000], FakeServer.Content.Length);
                    for (int i = 0; i < 200; i++)
                    {
                        request.Wire.WriteByte(1);
                        Thread.Sleep(30);
                    }
                };
                WardfixClient slow = s.Client(o =>
                {
                    o.Limits.SlowGrace = TimeSpan.FromMilliseconds(300);
                    o.Limits.BytesPerSecond = 1e9;
                });
                Check.Refused("DOWNLOAD_TOO_SLOW", () => slow.DownloadUpdate(slow.CheckUpdate(), Target));
                s.Server.Download = request =>
                {
                    request.Reply(200, new byte[1000], FakeServer.Content.Length);
                    Thread.Sleep(20000);
                };
                WardfixClient still = s.Client(o => o.Limits.Stall = TimeSpan.FromMilliseconds(400));
                Check.Throws<NetworkException>("no more data", () => still.DownloadUpdate(still.CheckUpdate(), Target));
            }
        }

        [Test]
        private static void OldDownloadsAreRemovedButNothingElse()
        {
            string old = Path.Combine(Target, "3-0000000000000000");
            Directory.CreateDirectory(old);
            File.WriteAllText(Path.Combine(old, "old.exe"), "old");
            File.WriteAllText(Path.Combine(Target, "4-0000000000000000.part"), "old");
            foreach (string mine in new[] { "holiday.jpg", "3-000000000000000.part", "x-0000000000000000.part", "2024-notes" })
                File.WriteAllText(Path.Combine(Target, mine), "not ours");
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.DownloadUpdate(c.CheckUpdate(), Target);
                Check.Equal("files", Files(Target), "2024-notes 3-000000000000000.part holiday.jpg setup.exe x-0000000000000000.part");
            }
        }
    }
}
