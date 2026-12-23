using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix.Testing
{
    using Fields = Dictionary<string, object>;

    /// <summary>One fake server and the clients of one test.</summary>
    internal sealed class Stage : IDisposable
    {
        internal const int Day = 86400;
        internal readonly FakeServer Server = new FakeServer();
        internal readonly List<string> Reasons = new List<string>(), Lines = new List<string>();
        internal long Clock; // seconds the clock of this computer is wrong
        private readonly List<WardfixClient> _clients = new List<WardfixClient>();

        internal WardfixClient Client(Action<WardfixOptions> change = null, Action<WardfixConfig> settings = null)
        {
            var options = new WardfixOptions
            {
                Version = "1.0.0", Fingerprint = new byte[] { 1, 2, 3 }, StateFolder = Path.Combine(Runner.Folder, "state"), HeartbeatInterval = TimeSpan.Zero,
                Timeout = TimeSpan.FromSeconds(2), SendProgramHash = false, Platform = "windows-x64",
                OnInvalid = reason => { lock (Reasons) Reasons.Add(reason); }, Log = line => { lock (Lines) Lines.Add(line); }
            };
            options.Now = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds() + Volatile.Read(ref Clock);
            if (change != null) change(options);
            WardfixConfig config = Server.Config();
            if (settings != null) settings(config);
            var client = new WardfixClient(config, options);
            _clients.Add(client);
            return client;
        }

        internal string StatePath
        {
            get { return Path.Combine(Runner.Folder, "state", FakeServer.AppId, "state.json"); }
        }

        internal Fields Stored()
        {
            return Json.ReadObject(File.ReadAllBytes(StatePath));
        }

        /// <summary>From now on nobody answers.</summary>
        internal void Cut()
        {
            Server.Before = request => true;
        }

        internal void Repair()
        {
            Server.Before = request => false;
        }

        internal string Reason()
        {
            lock (Reasons) return string.Join(" ", Reasons);
        }

        public void Dispose()
        {
            foreach (WardfixClient client in _clients) client.Dispose();
            Server.Dispose();
        }
    }

    internal static class ClientTests
    {
        private const string Key = FakeServer.Key;

        // -- the thread of a window, waiting and cancelling --

        /// <summary>Like the thread of a window that waits: whatever is sent to it is never carried out.</summary>
        private sealed class DeadWindow : SynchronizationContext
        {
            internal int Sent;

            public override void Post(SendOrPostCallback d, object state)
            {
                Interlocked.Increment(ref Sent);
            }

            public override void Send(SendOrPostCallback d, object state)
            {
                Interlocked.Increment(ref Sent);
            }
        }

        [Test]
        private static void AWaitingCallOnTheThreadOfAWindowDoesNotLockUp()
        {
            using (var s = new Stage())
            {
                var window = new DeadWindow();
                SynchronizationContext.SetSynchronizationContext(window);
                WardfixClient c = s.Client();
                Check.Equal("level", c.License(Key).Level, 2);
                c.Check();
                Update update = c.CheckUpdate();
                c.VerifyFile(c.DownloadUpdate(update), update);
                c.Notices();
                c.GetVar("x");
                c.ReportUpdate(update, UpdateState.Failed);
                c.Forget();
                c.Logout();
                s.Cut();
                Check.Throws<NetworkException>("no connection", () => c.License(Key));
                c.Dispose();
                Check.Equal("calls sent to the window", window.Sent, 0);
            }
        }

        [Test]
        private static void ACallCanBeCancelledAndTheClientStaysUsable()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.Timeout = TimeSpan.FromSeconds(20));
                c.License(Key);
                s.Server.Before = request => { Thread.Sleep(5000); return true; };
                using (var stop = new CancellationTokenSource(200))
                {
                    Stopwatch watch = Stopwatch.StartNew();
                    Task<string> call = c.GetVarAsync("x", stop.Token);
                    ((IAsyncResult)call).AsyncWaitHandle.WaitOne(10000);
                    Check.Equal("state of the task", call.Status, TaskStatus.Canceled);
                    Check.That("it ended soon", watch.ElapsedMilliseconds < 3000);
                    Check.Equal("a token that is cancelled already", c.CheckAsync(stop.Token).Status, TaskStatus.Canceled);
                }
                s.Repair();
                Check.Equal("the next call", c.GetVar("y"), "v:y");
                Check.That("still signed in", c.Authenticated && !c.Offline);
            }
        }

        [Test]
        private static void ACancelledSignInLeavesNoHalfSession()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.Timeout = TimeSpan.FromSeconds(20));
                s.Server.LoseAnswer = method =>
                {
                    if (method == "license") Thread.Sleep(3000);
                    return method == "license";
                };
                using (var stop = new CancellationTokenSource(600))
                {
                    Task<UserInfo> call = c.LicenseAsync(Key, stop.Token);
                    ((IAsyncResult)call).AsyncWaitHandle.WaitOne(10000);
                    Check.Equal("state of the task", call.Status, TaskStatus.Canceled);
                }
                Check.Equal("the server signed somebody in", s.Server.Named("license").Count, 1);
                Check.That("nobody is signed in here", !c.Authenticated);
                s.Server.LoseAnswer = method => false;
                Check.Equal("the next attempt", c.License(Key).Offline, false);
            }
        }

        [Test]
        private static void ManyCallsAtOnceNeverUseANumberTwice()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.Timeout = TimeSpan.FromSeconds(10));
                c.License(Key);
                var calls = new List<Task<string>>();
                for (int i = 0; i < 40; i++) calls.Add(c.GetVarAsync("n" + i));
                Task.WaitAll(calls.ToArray());
                for (int i = 0; i < 40; i++) Check.Equal("answer", calls[i].Result, "v:n" + i);
                Check.Equal("numbers out of order", s.Server.CounterMistakes, 0);
                Check.Equal("handshakes", s.Server.Seats.Count, 1);
            }
        }

        [Test]
        private static void DisposeDuringACallEndsSoonAndTheCallGetsAnError()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.Timeout = TimeSpan.FromSeconds(30));
                c.License(Key);
                s.Server.Before = request => { Thread.Sleep(20000); return true; };
                Task<string> running = c.GetVarAsync("x"), waiting = c.GetVarAsync("y");
                Thread.Sleep(200);
                Stopwatch watch = Stopwatch.StartNew();
                c.Dispose();
                Check.That("it took " + watch.Elapsed, watch.Elapsed.TotalSeconds < 9);
                Check.Throws<NetworkException>("the running call", () => running.GetAwaiter().GetResult());
                Check.Throws<NetworkException>("the waiting call", () => waiting.GetAwaiter().GetResult());
                Check.Throws<ObjectDisposedException>("afterwards", () => c.Check());
                c.Dispose();
            }
        }

        [Test]
        private static void DisposeSignsOut()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                c.Dispose();
                Check.Equal("sign-outs", s.Server.Named("logout").Count, 1);
                Check.That("nobody is signed in", !c.Authenticated);
            }
        }

        // -- the end of the process --

        private static string ConfigText(FakeServer server)
        {
            WardfixConfig c = server.Config();
            return Json.Write(new Fields
            {
                { "server_url", c.ServerUrl }, { "owner_id", c.OwnerId }, { "app_id", c.AppId },
                { "public_keys", new List<object> { new Fields { { "kid", "k1" }, { "key", c.PublicKeys["k1"] } } } }
            });
        }

        [Test]
        private static void AProgramThatForgetsToDisposeEndsAndSignsOut()
        {
            using (var s = new Stage())
            {
                TimeSpan took;
                using (Process p = Child.Start("forgets", ConfigText(s.Server))) Check.Equal("exit code", Child.Wait(p, out took), 7);
                Check.That("it took " + took, took.TotalSeconds < 15);
                Check.Equal("sign-outs", s.Server.Named("logout").Count, 1);
            }
        }

        [Test]
        private static void AProgramCanEndInTheMiddleOfACall()
        {
            using (var s = new Stage())
            {
                s.Server.Before = request => { Thread.Sleep(60000); return true; };
                TimeSpan took;
                using (Process p = Child.Start("hang", ConfigText(s.Server))) Check.Equal("exit code", Child.Wait(p, out took), 7);
                Check.That("it took " + took, took.TotalSeconds < 15);
            }
        }

        [Test]
        private static void WithoutAHandlerTheProgramEndsWithStatus1()
        {
            using (var s = new Stage())
            {
                s.Server.Answers["check"] = FakeServer.Refusal("USER_BANNED");
                TimeSpan took;
                using (Process p = Child.Start("banned", ConfigText(s.Server))) Check.Equal("exit code", Child.Wait(p, out took), 1);
                Check.That("it took " + took, took.TotalSeconds < 15);
            }
        }

        // -- sessions --

        [Test]
        private static void ASessionThatIsOverIsRenewedOnce()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                s.Server.ForgetSeats();
                Check.Equal("answer", c.GetVar("x"), "v:x");
                Check.Equal("sign-ins", s.Server.Named("license").Count, 2);
                s.Server.Before = request =>
                {
                    if (request.Path != "/api/v1/rpc") return false;
                    request.Reply(409, new byte[0]);
                    return true;
                };
                int posts = s.Server.Posts.Count;
                Check.Throws<SessionExpiredException>("a server that never accepts", () => c.GetVar("x"));
                Check.That("no endless attempts", s.Server.Posts.Count - posts <= 4);
                Check.That("nobody is signed in", !c.Authenticated);
            }
        }

        [Test]
        private static void ALostAnswerToASignInThrowsTheSessionAway()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                s.Server.LoseAnswer = method => method == "license";
                Check.Throws<NetworkException>("the first attempt", () => c.License(Key));
                Check.Throws<SessionExpiredException>("a call that needs a customer", () => c.GetVar("x"));
                s.Server.LoseAnswer = method => false;
                Check.Equal("the second attempt", c.License(Key).Offline, false); // the old session would say ALREADY_AUTHENTICATED
                Check.Equal("sessions", s.Server.Seats.Count, 2);
            }
        }

        [Test]
        private static void ABrokenSignInWithAPassDoesNotLeadToNotAuthenticated()
        {
            using (var s = new Stage())
            {
                s.Client().License(Key);
                WardfixClient c = s.Client();
                s.Server.Before = request => request.Path == "/api/v1/rpc"; // the handshake works, the sign-in does not arrive
                Check.Equal("offline", c.License(Key).Offline, true);
                s.Repair();
                Check.Equal("a call that needs a customer", c.GetVar("x"), "v:x");
                Check.That("online again", c.Authenticated && !c.Offline && c.OfflineStatus().Usable);
            }
        }

        [Test]
        private static void ASignInThatEndedWithBusyIsMadeAgainInANewSession()
        {
            using (var s = new Stage())
            {
                Func<Fields, FakeServer.Seat, Fields> good = s.Server.Answers["license"];
                s.Client().License(Key);
                WardfixClient c = s.Client();
                s.Server.Answers["license"] = FakeServer.Refusal("BUSY");
                Check.Equal("offline", c.License(Key).Offline, true);
                s.Server.ForgetSeats(); // more than a minute later
                s.Server.Answers["license"] = good;
                Check.Equal("check", c.Check().Offline, false);
            }
        }

        [Test]
        private static void ARefusedSignInKeepsTheSessionForTheNextAttempt()
        {
            using (var s = new Stage())
            {
                Func<Fields, FakeServer.Seat, Fields> good = s.Server.Answers["license"];
                WardfixClient c = s.Client();
                s.Server.Answers["license"] = FakeServer.Refusal("INVALID_CREDENTIALS");
                Check.Equal("code", Check.Throws<AuthException>("wrong key", () => c.License("WRONG")).Code, "INVALID_CREDENTIALS");
                Check.Throws<SessionExpiredException>("no sign-in was completed", () => c.GetVar("x"));
                s.Server.Answers["license"] = good;
                c.License(Key);
                Check.Equal("sessions", s.Server.Seats.Count, 1);
            }
        }

        [Test]
        private static void WhoIsOfflineStaysSignedInWhenACallFails()
        {
            using (var s = new Stage())
            {
                s.Client().License(Key);
                s.Cut();
                WardfixClient c = s.Client();
                c.License(Key);
                Check.Throws<NetworkException>("a variable", () => c.GetVar("x"));
                Check.Throws<NetworkException>("an update", () => c.CheckUpdate());
                Check.That("still offline and signed in", c.Authenticated && c.Offline && c.User.Offline && c.User.Level == 2);
                s.Repair();
                foreach (string code in new[] { "BUSY", "INTERNAL_ERROR", "RATE_LIMITED" })
                {
                    s.Server.Answers["license"] = FakeServer.Refusal(code);
                    Exception problem = null;
                    try
                    {
                        c.GetVar("x");
                    }
                    catch (AuthException e)
                    {
                        problem = e;
                    }
                    Check.That("an error for " + code, problem != null);
                    Check.That("still offline after " + code, c.Authenticated && c.Offline);
                }
                s.Server.Answers["license"] = FakeServer.Refusal("KEY_BANNED");
                Check.Throws<AuthException>("a real refusal", () => c.GetVar("x"));
                Check.That("that ends it", !c.Authenticated && !c.Offline && c.OfflineStatus().Reason == "no_pass");
            }
        }

        [Test]
        private static void NotAuthenticatedKeepsThePass()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                s.Server.Answers["check"] = FakeServer.Refusal("NOT_AUTHENTICATED");
                Check.Throws<AuthException>("check", () => c.Check());
                Check.Equal("pass", c.OfflineStatus().Reason, "valid");
                Check.That("the pass is on the disk", s.Stored().ContainsKey("offline_pass"));
            }
        }

        // -- offline --

        [Test]
        private static void OnlyTheSameCustomerGoesOnOffline()
        {
            using (var s = new Stage())
            {
                s.Client().Login("Muster", "right");
                s.Cut();
                Check.That("capitals do not matter, and the password cannot be checked", s.Client().Login("muster", "wrong").Offline);
                Check.Equal("reason", Check.Throws<NetworkException>("another name", () => s.Client().Login("somebody", "right")).Offline, "other_user");
                Check.Throws<NetworkException>("a new account", () => s.Client().Register("Muster", "password", Key));
            }
        }

        [Test]
        private static void BusyIsNoVerdictButARefusalIs()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                s.Server.Answers["check"] = FakeServer.Refusal("BUSY");
                Check.Equal("offline", c.Check().Offline, true);
                s.Server.Answers["check"] = FakeServer.Refusal("USER_BANNED");
                Check.Throws<AuthException>("banned", () => c.Check());
                Check.Equal("pass", c.OfflineStatus().Reason, "no_pass");
                Check.That("the pass is gone from the disk", !s.Stored().ContainsKey("offline_pass"));
                Check.That("nobody is signed in", !c.Authenticated);
            }
        }

        [Test]
        private static void ACompanyThatSwitchesOfflineUseOffTakesThePassBack()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                s.Server.OfflineDays = 0;
                c.Check();
                Check.Equal("pass", c.OfflineStatus().Reason, "no_pass");
                Check.That("the pass is gone from the disk", !s.Stored().ContainsKey("offline_pass"));
            }
        }

        [Test]
        private static void AClockThatRanAheadIsPutRightByTheServer()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                s.Cut();
                s.Clock = 5 * Stage.Day;
                Check.Equal("offline", c.Check().Offline, true);
                s.Clock = 0;
                Check.Equal("reason", c.OfflineStatus().Reason, "clock_turned_back");
                s.Repair();
                c.CheckUpdate(); // any signed time will do
                Check.Equal("reason after a contact", c.OfflineStatus().Reason, "valid");
                Check.That("also on the disk", (long)s.Stored()["latest_seen"] < s.Server.Now + 60);
            }
        }

        [Test]
        private static void ForgetRemovesWhatBelongsToAPerson()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client();
                c.License(Key);
                c.Forget();
                Fields left = s.Stored();
                Check.That("pass and token are gone", !left.ContainsKey("offline_pass") && !left.ContainsKey("installation"));
                c.Dispose();
                Check.That("also after the end", !s.Stored().ContainsKey("offline_pass"));
            }
        }

        // -- heartbeat --

        [Test]
        private static void TheHeartbeatWithdrawsAccessAndSurvivesAHandlerThatFails()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o =>
                {
                    o.HeartbeatInterval = TimeSpan.FromMilliseconds(50);
                    o.OnInvalid = reason =>
                    {
                        lock (s.Reasons) s.Reasons.Add(reason);
                        throw new InvalidOperationException("a mistake of the program: " + Key);
                    };
                });
                c.License(Key);
                Check.Soon("three beats", () => s.Server.Named("check").Count > 2);
                Check.Equal("reasons", s.Reason(), "");
                s.Server.Answers["check"] = FakeServer.Refusal("KEY_BANNED");
                Check.Soon("access ends", () => s.Reason().Length > 0);
                Thread.Sleep(300);
                Check.Equal("reasons", s.Reason(), "KEY_BANNED");
                Check.That("nobody is signed in", !c.Authenticated);
                Check.Equal("line in the log", string.Join("|", s.Lines), "OnInvalid failed: InvalidOperationException");
            }
        }

        [Test]
        private static void TheHeartbeatGivesUpAfterThreeFailures()
        {
            using (var s = new Stage())
            {
                s.Server.OfflineDays = 0;
                WardfixClient c = s.Client(o => o.HeartbeatInterval = TimeSpan.FromMilliseconds(50));
                c.License(Key);
                s.Cut();
                int before = s.Server.Posts.Count;
                Check.Soon("access ends", () => s.Reason().Length > 0);
                Check.Equal("reasons", s.Reason(), "NETWORK");
                Check.That("at least three attempts", s.Server.Posts.Count - before >= 3);
            }
        }

        [Test]
        private static void TooManyRequestsIsNoReasonToEndAccess()
        {
            using (var s = new Stage())
            {
                WardfixClient c = s.Client(o => o.HeartbeatInterval = TimeSpan.FromMilliseconds(30));
                c.License(Key);
                s.Server.Answers["check"] = FakeServer.Refusal("RATE_LIMITED", new Fields { { "retry_after", 30 } });
                Check.Soon("six beats", () => s.Server.Named("check").Count > 5);
                Check.That("still signed in", s.Reason() == "" && c.Authenticated);
            }
        }

        [Test]
        private static void FailuresBeforeTheComputerSleptDoNotCount()
        {
            using (var s = new Stage())
            {
                s.Server.OfflineDays = 0; // without a pass only the heartbeat looks at the clock
                int looks = 0;
                long start = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                WardfixClient c = s.Client(o =>
                {
                    o.HeartbeatInterval = TimeSpan.FromMilliseconds(50);
                    // Looks at the clock: one at the start, two for each beat. After two beats the computer sleeps for a day.
                    o.Now = () => start + (Interlocked.Increment(ref looks) > 5 ? Stage.Day : 0);
                });
                int failed = 0;
                s.Server.Answers["check"] = (p, seat) => ++failed <= 4 ? FakeServer.Refusal("BUSY")(p, seat) : s.Server.SignedIn(seat);
                c.License(Key);
                Check.Soon("six beats", () => s.Server.Named("check").Count >= 6);
                Check.That("nobody was thrown out", s.Reason() == "" && c.Authenticated);
            }
        }

        [Test]
        private static void ASignInInsideTheHandlerStartsANewHeartbeat()
        {
            using (var s = new Stage())
            {
                WardfixClient c = null;
                Func<Fields, FakeServer.Seat, Fields> good = s.Server.Answers["check"];
                c = s.Client(o =>
                {
                    o.HeartbeatInterval = TimeSpan.FromMilliseconds(50);
                    o.OnInvalid = reason =>
                    {
                        s.Server.Answers["check"] = good;
                        c.License(Key);
                        lock (s.Reasons) s.Reasons.Add(reason);
                    };
                });
                s.Server.Answers["check"] = FakeServer.Refusal("KEY_BANNED");
                c.License(Key);
                Check.Soon("the handler", () => s.Reason() == "KEY_BANNED");
                int beats = s.Server.Named("check").Count;
                Check.Soon("new beats", () => s.Server.Named("check").Count > beats + 2);
                Check.That("signed in", c.Authenticated);
            }
        }

        // -- the state file --

        [Test]
        private static void WhatIsOnTheDisk()
        {
            using (var s = new Stage())
            {
                s.Client().License(Key);
                string text = File.ReadAllText(s.StatePath);
                Check.That("the token is there and the key is not", text.Contains(FakeServer.Token) && !text.Contains(Key));
                string[] files = Array.ConvertAll(Directory.GetFiles(Path.GetDirectoryName(s.StatePath)), Path.GetFileName);
                Array.Sort(files);
                Check.Equal("files", string.Join(" ", files), "state.json state.lock");
            }
        }

        [Test]
        private static void AFailedWriteLeavesTheOldFileAndTheProgramGoesOn()
        {
            var state = new StateFile(Runner.Folder, FakeServer.AppId, "00");
            state.Change(d => d.InstalledSequence = 5);
            string before = File.ReadAllText(state.FilePath);
            using (new FileStream(state.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read)) // cannot be replaced now
            {
                state.Change(d => d.InstalledSequence = 9);
                if (Disk.IsWindows) Check.That("there is an error", state.Error.Length > 0);
                Check.Equal("in memory", state.Data.InstalledSequence, 9L);
            }
            if (Disk.IsWindows) Check.Equal("on the disk", File.ReadAllText(state.FilePath), before);
            Check.Equal("pieces", Directory.GetFiles(state.Folder, "*.tmp").Length, 0);
            state.Change(d => d.InstalledSequence = 10);
            Check.Equal("error", state.Error, "");
            Check.Equal("the next program reads", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.InstalledSequence, 10L);
        }

        [Test]
        private static void TwoProgramsWriteAtTheSameTime()
        {
            var programs = new List<Process>();
            foreach (string start in new[] { "1", "500", "200" }) programs.Add(Child.Start("write", Runner.Folder, start));
            TimeSpan took;
            foreach (Process p in programs) Check.Equal("exit code", Child.Wait(p, out took), 0);
            Check.Equal("highest", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.InstalledSequence, 539L);
        }

        [Test]
        private static void TheInstalledNumberNeverGoesDown()
        {
            StateFile first = new StateFile(Runner.Folder, FakeServer.AppId, "00"), second = new StateFile(Runner.Folder, FakeServer.AppId, "00");
            first.Change(d => d.InstalledSequence = 9);
            second.Change(d => d.LatestSeen = 5);
            File.Delete(second.FilePath);
            second.Change(d => d.LatestSeen = 6);
            Check.Equal("second", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.InstalledSequence, 9L);
        }

        [Test]
        private static void TheInstalledVersionNeverBecomesOlder()
        {
            StateFile first = new StateFile(Runner.Folder, FakeServer.AppId, "00"), second = new StateFile(Runner.Folder, FakeServer.AppId, "00");
            first.Change(d => d.MarkInstalled(3, "1.10.0"));
            first.Change(d => d.MarkInstalled(9, "1.9.0")); // a higher number, an older version: the number rises, the version stays
            Check.Equal("version", first.Data.InstalledVersion, "1.10.0");
            Check.Equal("number", first.Data.InstalledSequence, 9L);
            first.Change(d => d.MarkInstalled(1, "not a version!"));
            Check.Equal("not a version", first.Data.InstalledVersion, "1.10.0");
            second.Change(d => d.LatestSeen = 5); // knew 1.10.0 from the disk
            File.Delete(second.FilePath);
            second.Change(d => d.LatestSeen = 6);
            Check.Equal("from memory", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.InstalledVersion, "1.10.0");
            string text = File.ReadAllText(second.FilePath).Replace("\"1.10.0\"", "\"1/0\"");
            File.WriteAllText(second.FilePath, text);
            Check.Equal("a wrong one is ignored", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.InstalledVersion, "");
        }

        [Test]
        private static void TheNewerOfTwoVersions()
        {
            Check.Equal("newer", Documents.NewerVersion("1.2.0", "1.10"), "1.10");
            Check.Equal("none", Documents.NewerVersion("", "1.0"), "1.0");
            Check.Equal("equally old keeps the first", Documents.NewerVersion("1.2.0-rc1", "1.2.0"), "1.2.0-rc1");
        }

        [Test]
        private static void ALockThatSomebodyKeepsDoesNotStopTheProgram()
        {
            var state = new StateFile(Runner.Folder, FakeServer.AppId, "00");
            state.Change(d => d.LatestSeen = 1);
            string path = Path.Combine(state.Folder, "state.lock");
            using (FileStream held = Disk.Lock(path, TimeSpan.Zero))
            {
                Check.That("the lock is free at first", held != null);
                Check.Equal("a second time", Disk.Lock(path, TimeSpan.Zero), null);
                Stopwatch watch = Stopwatch.StartNew();
                state.Change(d => d.LatestSeen = 2);
                Check.That("it waited " + watch.Elapsed, watch.Elapsed.TotalSeconds >= 1.9 && watch.Elapsed.TotalSeconds < 6);
            }
            Check.Equal("written all the same", new StateFile(Runner.Folder, FakeServer.AppId, "00").Data.LatestSeen, 2L);
        }

        // -- notices and what must never be said --

        [Test]
        private static void NoticesArePlainText()
        {
            using (var s = new Stage())
            {
                var good = new Fields
                {
                    { "id", new string('f', 26) }, { "created_at", 5 }, { "severity", "high" }, { "exploited", true }, { "subject", "Update\u001b[31m now" },
                    { "body", "Line 1\nLine 2\u202e" }, { "versions", new List<object> { "1.0.0" } }, { "fixed_in", "1.0.1" }, { "release_id", FakeServer.ReleaseId },
                    { "new_field", 1 }
                };
                var odd = new Fields { { "id", new string('g', 26) }, { "versions", 7 }, { "created_at", 1L << 60 } };
                s.Server.Answers["notice.list"] = (p, seat) => new Fields
                {
                    { "notices", new List<object> { good, "nonsense", null, new Fields { { "id", "../x" } }, odd } }
                };
                WardfixClient c = s.Client();
                c.License(Key);
                Check.Equal("waiting", c.NoticesWaiting, 1);
                IReadOnlyList<Notice> found = c.Notices("fr");
                Check.Equal("number", found.Count, 2);
                Check.Equal("subject", found[0].Subject, "Update[31m now");
                Check.Equal("body", found[0].Body, "Line 1\nLine 2");
                Check.That("the other fields", found[0].Exploited && found[0].Versions[0] == "1.0.0" && found[1].Subject == "" && found[1].Versions.Count == 0);
                c.NoticeShown(found[0]);
                Check.Equal("waiting afterwards", c.NoticesWaiting, 0);
                Check.Equal("language", s.Server.Named("notice.list")[0]["language"], "fr");
                Check.Equal("shown", s.Server.Named("notice.shown")[0]["id"], new string('f', 26));
            }
        }

        private static void Tell(StringBuilder all, object value, int depth)
        {
            if (value == null || depth > 4) return;
            all.Append(value).Append('\n');
            if (value is string || value.GetType().IsPrimitive) return;
            var e = value as Exception;
            if (e != null)
            {
                Tell(all, e.InnerException, depth + 1);
                foreach (object item in e.Data.Values) Tell(all, item, depth + 1);
            }
            var pairs = value as IEnumerable<KeyValuePair<string, object>>;
            if (pairs != null)
            {
                foreach (KeyValuePair<string, object> pair in pairs) Tell(all, pair.Value, depth + 1);
                return;
            }
            if (value.GetType().Namespace != "Wardfix") return;
            foreach (System.Reflection.PropertyInfo property in value.GetType().GetProperties())
                if (property.GetIndexParameters().Length == 0) Tell(all, property.GetValue(value, null), depth + 1);
        }

        [Test]
        private static void NothingSecretInErrorsLogsOrTheTextOfObjects()
        {
            using (var s = new Stage())
            {
                var said = new StringBuilder();
                int errors = 0;
                Action<Func<object>> attempt = work =>
                {
                    try
                    {
                        Tell(said, work(), 0);
                    }
                    catch (Exception e)
                    {
                        errors++;
                        Tell(said, e, 0);
                    }
                };
                WardfixClient c = s.Client();
                attempt(() => c.License(Key));
                attempt(() => c.Login("Muster", FakeServer.Password)); // signed in already
                Update update = c.CheckUpdate();
                attempt(() => update);
                s.Server.Download = request => request.Reply(500, new byte[0]);
                attempt(() => c.DownloadUpdate(update));
                s.Server.Answers["license"] = FakeServer.Refusal("SUBSCRIPTION_EXPIRED", new Fields
                {
                    { "installation", new Fields { { "id", new string('d', 26) }, { "token", FakeServer.Token } } }, { "notices", 1 },
                    { "security_release", s.Server.Offer() }
                });
                WardfixClient other = s.Client();
                attempt(() => other.License(Key));
                attempt(() => other);
                s.Cut();
                attempt(() => s.Client(o => o.KeepState = false).License(Key));
                attempt(() => s.Client(o => o.KeepState = false).Login("Muster", FakeServer.Password));
                s.Server.Dispose();
                attempt(() => c.DownloadUpdate(update));
                attempt(() => c.GetVar("x"));
                Check.Equal("errors", errors, 7);
                said.Append(string.Join("\n", s.Lines));
                foreach (string secret in new[] { Key, FakeServer.Password, FakeServer.Token, "secret-link" })
                    Check.That("a secret was said: " + secret.Substring(0, 6), !said.ToString().Contains(secret));
            }
        }
    }
}
