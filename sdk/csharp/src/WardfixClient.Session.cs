using System;
using System.Collections.Generic;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix
{
    // Handshake, calls, signing in, the offline pass and the heartbeat: sdk/SPEC.md, sections 6 to 9.
    // Everything here except the heartbeat runs while the caller holds _gate.
    public sealed partial class WardfixClient
    {
        private sealed class Credentials
        {
            internal string Key, Username, Password;
        }

        private static readonly Dictionary<string, object> Nothing = new Dictionary<string, object>();

        // The server is there but gave no verdict. For the offline pass this is the same as not reaching it.
        private static readonly HashSet<string> NoVerdict = new HashSet<string> { "BUSY", "INTERNAL_ERROR" };

        // Refusals that say nothing about whether this customer may use the program: the pass stays.
        private static readonly HashSet<string> PassStays = new HashSet<string>
        {
            "BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "MAINTENANCE", "UPDATE_REQUIRED", "SESSION_LIMIT", "LIMIT_REACHED", "INVALID_PARAMS",
            "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED", "NOT_AUTHENTICATED"
        };

        // These may be about a typing mistake. They count only when the same details were accepted before.
        private static readonly HashSet<string> MayBeATypo = new HashSet<string>
        {
            "INVALID_CREDENTIALS", "BLOCKED", "KEY_USED", "KEY_EXPIRED", "KEY_REQUIRED", "USERNAME_TAKEN", "REGISTRATION_CLOSED"
        };

        private readonly object _numbers = new object();
        private long? _signedTime, _latestSeen;

        private volatile Session _main;     // the session somebody signs in with
        private volatile Session _side;     // a session without a sign-in, for updates and notices
        private volatile Credentials _credentials;
        private bool _credentialsAccepted;  // false: typed while offline, so they may be wrong
        private volatile UserInfo _user;
        private volatile bool _offline;
        private volatile AppInfo _app;
        private volatile Pass _pass;
        private Dictionary<string, object> _passParts;
        private volatile int _noticesWaiting;
        private volatile LatestVersion _latest;
        private volatile SupportInfo _support;

        /// <summary>The last signed time of this run.</summary>
        private long? SignedTime
        {
            get { lock (_numbers) return _signedTime; }
        }

        /// <summary>The latest time that certainly has been reached.</summary>
        private long? LatestSeen
        {
            get { lock (_numbers) return _latestSeen; }
            set { lock (_numbers) _latestSeen = value; }
        }

        private void SawServerTime(long? time)
        {
            if (time == null) return;
            lock (_numbers)
            {
                _signedTime = time;
                _latestSeen = time; // signed and fresh, so it also puts right a clock that once ran ahead
            }
        }

        /// <summary>There is a session, and the server knows who uses it.</summary>
        private bool HasSession
        {
            get
            {
                Session session = _main;
                return session != null && session.SignedIn;
            }
        }

        private void EndAccess()
        {
            _main = null;
            _offline = false;
            _user = null;
        }

        /// <summary>At the end of every call: without a session and without a pass in use nobody is signed in.</summary>
        private void Settle()
        {
            if (!HasSession && !_offline) _user = null;
            long? seen = LatestSeen, stored = _state.Data.LatestSeen;
            // The disk hears of a time that went back at once, and of one that went on now and then.
            if (_pass != null && seen != null && (stored == null || seen < stored - Documents.ClockTolerance || seen >= stored + 3600))
                _state.Change(d => d.LatestSeen = seen);
        }

        // -- handshake and calls --

        /// <summary>A new session. With <paramref name="update"/> the server lets a program in that is too old to sign in, so it can get the fix.</summary>
        private async Task<Session> Handshake(bool update, CancellationToken stop)
        {
            var privateKey = Protocol.NewPrivateKey();
            byte[] nonce = Protocol.Random(32);
            var kids = new List<object>();
            foreach (string kid in _keys.Keys)
                if (kids.Count < 16) kids.Add(kid);
            var request = new Dictionary<string, object>
            {
                { "v", 1 }, { "owner_id", _ownerId }, { "app_id", _appId }, { "version", _version }, { "hwid", Protocol.Encode(_hwidBytes) },
                { "client_pub", Protocol.Encode(privateKey.GeneratePublicKey().GetEncoded()) }, { "client_nonce", Protocol.Encode(nonce) },
                { "kids", kids }
            };
            if (update) request.Add("update", true);
            Reply reply = await _http.Post("/api/v1/init", Json.WriteBytes(request), "application/json", _options.Limits.Answer, ThreeTimes,
                                           stop).ConfigureAwait(false);
            if (reply.Status != 200) throw new NetworkException("the handshake failed with HTTP " + reply.Status);
            Dictionary<string, object> body;
            Session session = Protocol.FinishHandshake(reply.Content, _keys, _ownerId, _appId, _version, _hwidBytes, privateKey, nonce, out body);
            if (session == null) throw Refusal(body, Json.Child(body, "data") ?? body);
            _app = new AppInfo(Json.Child(body, "app"));
            SawServerTime(Json.Whole(body, "server_time", 1, Protocol.MaxTime));
            return session;
        }

        private TimeSpan ThreeTimes
        {
            get { return TimeSpan.FromTicks(_options.Timeout.Ticks * 3); }
        }

        /// <summary>One call. SessionExpiredException and IntegrityException mean that this session must not be used again.</summary>
        private async Task<Dictionary<string, object>> Exchange(Session session, string method, Dictionary<string, object> parameters, TimeSpan total,
                                                                CancellationToken stop)
        {
            byte[] plain = Json.WriteBytes(new Dictionary<string, object> { { "m", method }, { "p", parameters } });
            long counter = ++session.Counter; // before anything can fail: a number is never used twice
            byte[] frame = Protocol.EncodeRequest(session.ClientKey, session.Id, counter, plain);
            Reply reply = await _http.Post("/api/v1/rpc", frame, "application/octet-stream",
                                           method == "payload.get" ? _options.Limits.PayloadAnswer : _options.Limits.Answer, total,
                                           stop).ConfigureAwait(false);
            if (reply.Status == 401 || reply.Status == 409) throw new SessionExpiredException("the session is over (HTTP " + reply.Status + ")");
            if (reply.Status == 400) throw new IntegrityException("the server could not read the request; it was changed on the way");
            if (reply.Status != 200) throw new NetworkException("the call failed with HTTP " + reply.Status);
            byte[] answer = Protocol.DecodeResponse(reply.Content, session.ServerKey, session.PublicKey, session.Id, counter);
            try
            {
                Dictionary<string, object> result = Json.ReadObject(answer);
                if (result.ContainsKey("ok")) return result;
            }
            catch (FormatException)
            {
            }
            throw new IntegrityException("malformed answer");
        }

        /// <summary>One call for the customer who is signed in, without another attempt.</summary>
        private Task<Dictionary<string, object>> OnMain(string method, Dictionary<string, object> parameters, CancellationToken stop)
        {
            if (!HasSession) throw new SessionExpiredException("nobody is signed in");
            return OnSession(_main, method, parameters, stop);
        }

        private async Task<Dictionary<string, object>> OnSession(Session session, string method, Dictionary<string, object> parameters,
                                                                 CancellationToken stop)
        {
            TimeSpan total = ThreeTimes;
            if (method == "payload.get" && total < _options.Limits.PayloadTime) total = _options.Limits.PayloadTime;
            try
            {
                return await Exchange(session, method, parameters, total, stop).ConfigureAwait(false);
            }
            catch (SessionExpiredException)
            {
                _main = null;
                throw;
            }
            catch (IntegrityException)
            {
                _main = null;
                _offline = false;
                throw;
            }
        }

        private Dictionary<string, object> DataOf(Dictionary<string, object> result)
        {
            Dictionary<string, object> data = Json.Child(result, "data") ?? new Dictionary<string, object>();
            if (!Json.IsTrue(result, "ok")) throw Refusal(result, data);
            return data;
        }

        /// <summary>The error for a genuine refusal. The installation token and download links are taken out first: programs log errors.</summary>
        private AuthException Refusal(Dictionary<string, object> answer, Dictionary<string, object> data)
        {
            string code = Json.Text(answer, "code") ?? "ERROR", message = Documents.Plain(Json.Get(answer, "message"));
            if (code == "SUBSCRIPTION_EXPIRED") AbsorbInstallation(data); // the token still opens security fixes
            if (code == "RATE_LIMITED" || code == "BLOCKED")
                return new RateLimitedException(code, message, TimeSpan.FromSeconds(Json.Whole(data, "retry_after", 0, int.MaxValue) ?? 0));
            if (code == "UPDATE_REQUIRED") return new UpdateRequiredException(message, Documents.Plain(Json.Get(data, "download_url")));
            if (code == "MAINTENANCE") return new MaintenanceException(message);
            var details = new Dictionary<string, object>(data);
            details.Remove("installation");
            details.Remove("security_release");
            details.Remove("offline_pass");
            return new AuthException(code, message, details);
        }

        /// <summary>One call for the customer who is signed in. A session that is over is renewed once.</summary>
        private async Task<Dictionary<string, object>> Rpc(string method, Dictionary<string, object> parameters, CancellationToken stop)
        {
            try
            {
                return DataOf(await OnMain(method, parameters, stop).ConfigureAwait(false));
            }
            catch (SessionExpiredException)
            {
                if (_credentials == null) throw;
            }
            await Renew(stop).ConfigureAwait(false);
            return DataOf(await OnMain(method, parameters, stop).ConfigureAwait(false));
        }

        /// <summary>Signs in again with the same details.</summary>
        private async Task Renew(CancellationToken stop)
        {
            Credentials same = _credentials;
            _main = null; // also one in which a sign-in ended with BUSY: the server drops it after a minute
            try
            {
                await SignIn(same.Key != null ? "license" : "login", same, null, !_credentialsAccepted, stop).ConfigureAwait(false);
            }
            catch (NetworkException)
            {
                throw; // a program that runs on its pass goes on
            }
            catch (AuthException e)
            {
                if (!NoVerdict.Contains(e.Code) && e.Code != "RATE_LIMITED") _offline = false;
                throw;
            }
            catch (WardfixException)
            {
                _offline = false;
                throw;
            }
        }

        // -- signing in --

        /// <summary>One sign-in at the server. <paramref name="typed"/>: a person just entered these details, so they may be wrong.</summary>
        private async Task SignIn(string method, Credentials who, string key, bool typed, CancellationToken stop)
        {
            var parameters = new Dictionary<string, object>();
            if (who.Key != null) parameters.Add("key", who.Key);
            else
            {
                parameters.Add("username", who.Username);
                parameters.Add("password", who.Password);
                if (!string.IsNullOrEmpty(key)) parameters.Add("key", key);
            }
            parameters.Add("platform", _platform);
            string hash = _options.SendProgramHash ? _programHash.Value : null;
            if (hash != null) parameters.Add("client_hash", hash);

            Dictionary<string, object> data = null;
            try
            {
                for (int attempt = 0; data == null; attempt++)
                {
                    if (_main == null) _main = await Handshake(false, stop).ConfigureAwait(false);
                    Session session = _main;
                    bool answered = false;
                    try
                    {
                        Dictionary<string, object> result = await OnSession(session, method, parameters, stop).ConfigureAwait(false);
                        answered = true;
                        data = DataOf(result);
                        session.SignedIn = true;
                    }
                    catch (SessionExpiredException)
                    {
                        // The server drops a session without a sign-in after 60 s, for example while somebody looks for the key.
                        if (!typed || attempt > 0) throw;
                    }
                    finally
                    {
                        // The answer was lost, so nobody knows whether this session is signed in. The next attempt gets a new one.
                        if (!answered && !session.SignedIn) _main = null;
                    }
                }
            }
            catch (AuthException e)
            {
                Refused(e, typed);
                throw;
            }
            Absorb(data);
            _credentials = who;
            _credentialsAccepted = true;
        }

        private static readonly Lazy<string> _programHash = new Lazy<string>(Device.ProgramHash);

        private async Task<UserInfo> SignInAsPerson(string method, Credentials who, string key, CancellationToken stop)
        {
            if (_offline) _main = null; // the old session may be signed in already, or lost
            WardfixException problem = null;
            try
            {
                await SignIn(method, who, key, true, stop).ConfigureAwait(false);
            }
            catch (NetworkException e)
            {
                problem = e;
            }
            catch (AuthException e)
            {
                problem = e;
            }
            catch (IntegrityException)
            {
                EndAccess();
                throw;
            }
            if (problem != null)
            {
                // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
                if (method == "register" || !ContinueOffline(problem, who.Username))
                {
                    if (!HasSession) _offline = false;
                    ExceptionDispatchInfo.Capture(problem).Throw();
                }
                _credentials = who; // tried again at every heartbeat
                _credentialsAccepted = false;
            }
            Interlocked.Increment(ref _signIns);
            StartHeartbeat();
            if (!_offline) await SendReport(stop).ConfigureAwait(false);
            return _user;
        }

        private async Task<UserInfo> CheckNow(CancellationToken stop)
        {
            WardfixException problem;
            try
            {
                Absorb(await Rpc("check", Fields("platform", _platform), stop).ConfigureAwait(false));
                return _user;
            }
            catch (NetworkException e)
            {
                problem = e;
            }
            catch (AuthException e)
            {
                problem = e;
                Refused(e, false);
            }
            if (_credentials == null || !ContinueOffline(problem, _credentials.Username))
            {
                // A real refusal has ended access already. If nobody answered nothing new was learned: the heartbeat counts and decides.
                ExceptionDispatchInfo.Capture(problem).Throw();
            }
            return _user;
        }

        private async Task<bool> LogoutNow(CancellationToken stop)
        {
            StopHeartbeat();
            try
            {
                if (HasSession) DataOf(await OnMain("logout", Nothing, stop).ConfigureAwait(false));
            }
            catch (NetworkException)
            {
                // here the person is signed out all the same; at the server the session ends by itself
            }
            catch (SessionExpiredException)
            {
            }
            finally
            {
                EndAccess();
                _credentials = null;
            }
            return true;
        }

        // -- what an answer changes --

        private static UserInfo ReadUser(Dictionary<string, object> from)
        {
            string name = Json.Text(from, "username");
            long? level = Json.Whole(from, "level", int.MinValue, int.MaxValue);
            var list = Json.Get(from, "tiers");
            if (name == null || level == null || list != null && !(list is List<object>)) throw new IntegrityException("malformed answer");
            var tiers = new List<TierInfo>();
            foreach (object item in list as List<object> ?? new List<object>())
            {
                var data = item as Dictionary<string, object>;
                PassTier tier = data == null ? null : Documents.ReadTier(data);
                if (tier == null) throw new IntegrityException("malformed answer");
                tiers.Add(new TierInfo(tier.Name, tier.Level, tier.ExpiresAt, Json.IsTrue(data, "active")));
            }
            return new UserInfo(name, (int)level.Value, tiers, Json.Whole(from, "created_at", 0, Protocol.MaxTime),
                                Json.Whole(from, "last_login", 0, Protocol.MaxTime), false);
        }

        /// <summary>Takes over the answer to a sign-in or to a check.</summary>
        private void Absorb(Dictionary<string, object> data)
        {
            UserInfo user;
            try
            {
                user = ReadUser(Json.Child(data, "user"));
            }
            catch (IntegrityException)
            {
                EndAccess();
                throw;
            }
            SawServerTime(Json.Whole(data, "server_time", 1, Protocol.MaxTime));
            if (data.ContainsKey("latest")) _latest = ReadLatest(Json.Child(data, "latest"));
            AbsorbInstallation(data);
            Pass pass;
            string reason = Documents.OpenPass(Json.Get(data, "offline_pass"), _keys, _appId, _hwid, out pass);
            _pass = pass;
            _passParts = null;
            if (pass != null)
            {
                Dictionary<string, object> parts = Json.Child(data, "offline_pass");
                _passParts = StateFile.PassParts(Json.Text(parts, "pass"), Json.Text(parts, "sig"), Json.Text(parts, "kid"));
                SawServerTime(Math.Max(pass.IssuedAt, SignedTime ?? 0));
            }
            else if (reason != "no_pass") Note("the server sent an offline pass that cannot be used: " + reason);
            SavePass(false);
            _user = user;
            _offline = false;
        }

        private static LatestVersion ReadLatest(Dictionary<string, object> from)
        {
            string version = Json.Text(from, "version");
            long? sequence = Json.Whole(from, "sequence", 1, Documents.MaxSequence);
            return Documents.IsVersion(version) && sequence != null ? new LatestVersion(version, sequence.Value, Json.IsTrue(from, "security")) : null;
        }

        private void AbsorbInstallation(Dictionary<string, object> data)
        {
            _noticesWaiting = (int)(Json.Whole(data, "notices", 0, int.MaxValue) ?? 0);
            Dictionary<string, object> installation = Json.Child(data, "installation");
            string id = Json.Text(installation, "id"), token = Json.Text(installation, "token");
            if (id == null || token == null || id.Length > 120 || token.Length > 120) return;
            if (id == _state.Data.InstallationId && token == _state.Data.InstallationToken) return;
            _state.Change(d =>
            {
                d.InstallationId = id;
                d.InstallationToken = token;
            });
        }

        /// <summary>The real server said no. A pass must not outlive that, unless the answer was about something else.</summary>
        private void Refused(AuthException e, bool typed)
        {
            if (e.Handled) return;
            e.Handled = true;
            if (e.Code == "NOT_AUTHENTICATED") EndAccess(); // about the session, not about the customer: the pass stays
            if (PassStays.Contains(e.Code) || typed && MayBeATypo.Contains(e.Code)) return;
            DropPass();
            if (!typed) EndAccess(); // it was about the customer who is signed in
        }

        // -- offline --

        private void LoadPass()
        {
            LatestSeen = _state.Data.LatestSeen;
            Pass pass;
            Documents.OpenPass(_state.Data.OfflinePass, _keys, _appId, _hwid, out pass);
            _pass = pass;
            _passParts = pass == null ? null : _state.Data.OfflinePass;
        }

        /// <summary>Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed.</summary>
        private void SavePass(bool always)
        {
            Dictionary<string, object> parts = _passParts, old = _state.Data.OfflinePass;
            long? seen = LatestSeen;
            if (parts == null)
            {
                if (old != null) DropPass();
                return;
            }
            bool same = old != null && Json.Text(old, "pass") == Json.Text(parts, "pass") && Json.Text(old, "sig") == Json.Text(parts, "sig")
                        && Json.Text(old, "kid") == Json.Text(parts, "kid");
            if (same && _state.Data.LatestSeen == seen) return;
            if (!always && old != null)
            {
                Pass stored;
                Documents.OpenPass(old, _keys, _appId, _hwid, out stored);
                Pass now = _pass;
                if (stored != null && stored.WithoutDates == now.WithoutDates && now.IssuedAt >= stored.IssuedAt && now.IssuedAt < stored.IssuedAt + 3600
                    && stored.ValidUntil <= now.ValidUntil && (_state.Data.LatestSeen ?? 0) <= (seen ?? 0))
                    return;
            }
            _state.Change(d =>
            {
                d.OfflinePass = parts;
                d.LatestSeen = seen;
            });
        }

        private void DropPass()
        {
            _pass = null;
            _passParts = null;
            if (_state.Data.OfflinePass != null) _state.Change(d => d.OfflinePass = null);
        }

        /// <summary>After <paramref name="problem"/>, goes on with the offline pass if it helps. false: the problem stands.</summary>
        private bool ContinueOffline(WardfixException problem, string username)
        {
            var network = problem as NetworkException;
            var refusal = problem as AuthException;
            if (network == null && (refusal == null || !NoVerdict.Contains(refusal.Code))) return false;
            Pass pass = _pass;
            OfflineStatus status = OfflineStatus();
            string reason = status.Reason;
            // The name can be compared here. A password or a key cannot be checked without the server.
            if (status.Usable && pass != null && username != null && !string.Equals(username, pass.User, StringComparison.OrdinalIgnoreCase))
                reason = "other_user";
            if (pass == null || reason != "valid")
            {
                if (network != null) network.Offline = reason;
                return false;
            }
            long now = _options.Now();
            var tiers = new List<TierInfo>();
            foreach (PassTier tier in pass.Tiers) tiers.Add(new TierInfo(tier.Name, tier.Level, tier.ExpiresAt, tier.ActiveAt(now)));
            _offline = true;
            _user = new UserInfo(pass.User, status.Level, tiers, null, null, true);
            if (now > (LatestSeen ?? 0))
            {
                LatestSeen = now;
                if (now - (_state.Data.LatestSeen ?? 0) >= Documents.ClockTolerance) _state.Change(d => d.LatestSeen = now);
            }
            return true;
        }

        // -- heartbeat --

        private CancellationTokenSource _heartbeat; // of the loop that runs, or null
        private int _signIns;

        private void StartHeartbeat()
        {
            if (_options.HeartbeatInterval == TimeSpan.Zero || _heartbeat != null || _closed) return;
            var stop = new CancellationTokenSource();
            _heartbeat = stop;
            Task ignored = Task.Run(() => Heartbeat(stop.Token)); // a thread of the pool does not keep the process alive
        }

        private void StopHeartbeat()
        {
            CancellationTokenSource running = Interlocked.Exchange(ref _heartbeat, null);
            if (running != null) running.Cancel();
        }

        private async Task Heartbeat(CancellationToken stop)
        {
            double interval = _options.HeartbeatInterval.TotalSeconds;
            var random = new Random(BitConverter.ToInt32(Protocol.Random(4), 0));
            int failures = 0;
            long last = _options.Now();
            while (true)
            {
                // A slightly random interval keeps thousands of programs from asking in the same second after an outage.
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(interval * (0.9 + 0.2 * random.NextDouble())), stop).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                if (_options.Now() - last > 2 * interval + 60) failures = 0; // the computer slept: the network may need a moment
                int signIns = Volatile.Read(ref _signIns);
                string reason = await Beat().ConfigureAwait(false);
                last = _options.Now();
                if (stop.IsCancellationRequested) return; // signed out while the call was running
                if (reason == "again")
                {
                    if (++failures < 3) continue;
                    string pass = OfflineStatus().Reason;
                    reason = pass == "expired" ? "OFFLINE_EXPIRED" : pass == "clock_turned_back" ? "CLOCK_TURNED_BACK" : "NETWORK";
                }
                else if (reason.Length == 0)
                {
                    failures = 0;
                    continue;
                }
                if (await Withdraw(reason, signIns, stop).ConfigureAwait(false)) return;
                failures = 0;
            }
        }

        /// <summary>"" = fine, "again" = nobody answered and the pass does not help, everything else = access ended for this reason.</summary>
        private async Task<string> Beat()
        {
            try
            {
                await Guarded(CheckNow, CancellationToken.None, true).ConfigureAwait(false);
                return "";
            }
            catch (NetworkException)
            {
                return "again";
            }
            catch (AuthException e)
            {
                if (e.Code == "RATE_LIMITED") return ""; // too many customers behind one address; no verdict about this one
                return NoVerdict.Contains(e.Code) ? "again" : e.Code;
            }
            catch (WardfixException e)
            {
                return e.Name;
            }
            catch (Exception e)
            {
                Note("the heartbeat failed: " + e.GetType().Name);
                return "again";
            }
        }

        /// <summary>false: somebody signed in again in the meantime.</summary>
        private async Task<bool> Withdraw(string reason, int signIns, CancellationToken stop)
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_closed || stop.IsCancellationRequested) return true;
                if (signIns != _signIns) return false;
                EndAccess();
                _heartbeat = null; // this loop ends here; a sign-in inside the handler starts a new one
            }
            finally
            {
                _gate.Release();
            }
            try
            {
                if (_options.OnInvalid == null) Environment.Exit(1);
                _options.OnInvalid(reason);
            }
            catch (Exception e)
            {
                Note("OnInvalid failed: " + e.GetType().Name); // a mistake of the program; access stays withdrawn
            }
            return true;
        }
    }
}
