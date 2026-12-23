using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix
{
    /// <summary>
    /// The connection of one program to its license server. Make one when the program starts, keep it, and dispose of it at the end.
    /// <para>All methods may be called from every thread. Calls on one client wait for each other; only a download runs beside them.
    /// Each method that talks to the server exists twice: XAsync, and X, which waits. Nothing in here needs the thread of a window, so a
    /// waiting call there cannot lock up, but the window stands still for as long: use the asynchronous ones there.</para>
    /// <para>Every method can throw <see cref="NetworkException"/>, <see cref="IntegrityException"/> and <see cref="AuthException"/>;
    /// all errors of this SDK are a <see cref="WardfixException"/>.</para>
    /// </summary>
    public sealed partial class WardfixClient : IDisposable
    {
        /// <summary>The version of this SDK.</summary>
        public const string SdkVersion = "1.0.0";

        private readonly string _server, _ownerId, _appId, _version, _platform, _channel, _hwid;
        private readonly byte[] _hwidBytes, _releaseKey;
        private readonly Dictionary<string, byte[]> _keys;
        private readonly WardfixOptions _options;
        private readonly Http _http;
        private readonly StateFile _state;

        // Held by every call while it changes what is below, and while it uses a session: the counter of a session is a nonce.
        private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        private readonly CancellationTokenSource _closing = new CancellationTokenSource();
        private volatile bool _closed;

        /// <summary>Makes a client. Nothing is sent yet.</summary>
        /// <param name="config">The settings from the dashboard.</param>
        /// <param name="options">What your program decides. Later changes to this object have no effect.</param>
        /// <exception cref="WardfixException">The settings are wrong.</exception>
        public WardfixClient(WardfixConfig config, WardfixOptions options)
        {
            if (config == null) throw new ArgumentNullException("config");
            if (options == null) throw new ArgumentNullException("options");
            _options = options.Copy();

            string domain = (config.Domain ?? "").Trim();
            if (domain.Length == 0) domain = (Environment.GetEnvironmentVariable("WARDFIX_DOMAIN") ?? "").Trim();
            _server = CheckServer(domain.Length > 0 ? WithScheme(domain) : (config.ServerUrl ?? "").Trim());
            if (string.IsNullOrEmpty(config.OwnerId) || string.IsNullOrEmpty(config.AppId))
                throw new WardfixException("the settings need server_url, owner_id, app_id and public_keys");
            _ownerId = config.OwnerId;
            _appId = config.AppId;
            if (config.Protocol != 1) throw new WardfixException("this SDK speaks protocol 1 only");
            _keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, string> key in config.PublicKeys)
            {
                byte[] bytes = Protocol.Decode(key.Value, 32);
                if (bytes == null) throw new WardfixException("public_keys must contain Ed25519 keys");
                _keys[key.Key] = bytes;
            }
            if (_keys.Count == 0) throw new WardfixException("the settings contain no public key");
            _releaseKey = string.IsNullOrEmpty(config.ReleasePublicKey) ? new byte[0] : Protocol.Decode(config.ReleasePublicKey, 32);
            if (_releaseKey == null) throw new WardfixException("release_public_key must be an Ed25519 key");

            _version = _options.Version;
            if (!Documents.IsVersion(_version))
                throw new WardfixException("Version is required: 1 to 32 letters, digits, dots, plus and minus");
            _platform = string.IsNullOrEmpty(_options.Platform) ? Device.Platform() : _options.Platform;
            if (!Documents.Only(_platform, 32, "._-")) throw new WardfixException("Platform must be a name such as windows-x64");
            _channel = !string.IsNullOrEmpty(_options.Channel) ? _options.Channel : string.IsNullOrEmpty(config.Channel) ? "stable" : config.Channel;
            if (_channel != "stable" && _channel != "beta") throw new WardfixException("the channel must be stable or beta");
            if (_options.Timeout <= TimeSpan.Zero || _options.Timeout > TimeSpan.FromHours(1))
                throw new WardfixException("Timeout must be more than nothing and at most one hour");
            if (_options.HeartbeatInterval < TimeSpan.Zero || _options.HeartbeatInterval > TimeSpan.FromDays(1))
                throw new WardfixException("HeartbeatInterval must be zero (none) or at most one day");

            _hwidBytes = Protocol.DeviceId(_appId, _options.Fingerprint ?? Device.RawFingerprint());
            _hwid = Protocol.Hex(_hwidBytes);
            _http = new Http(_server, _options);
            string folder = !_options.KeepState ? null : string.IsNullOrEmpty(_options.StateFolder) ? StateFile.DefaultFolder() : _options.StateFolder;
            _state = new StateFile(folder, _appId, _hwid);
            LoadPass();
            NoticeInstalledUpdate();
            AtTheEnd.Add(this);
        }

        private static string WithScheme(string domain)
        {
            if (domain.IndexOf("://", StringComparison.Ordinal) >= 0) return domain;
            string scheme, host;
            bool local = Documents.TryParseAddress("http://" + domain, out scheme, out host) && Documents.IsLocal(host);
            return (local ? "http://" : "https://") + domain;
        }

        private static string CheckServer(string url)
        {
            string scheme, host;
            url = url.TrimEnd('/');
            if (!Documents.TryParseAddress(url, out scheme, out host) || url.IndexOfAny(new[] { '?', '#' }) >= 0)
                throw new WardfixException("server_url must be an address such as https://license.example.com");
            if (scheme != "https" && !(scheme == "http" && Documents.IsLocal(host))) throw new WardfixException("server_url must use https://");
            return url;
        }

        // -- what a program can look at at any time --

        /// <summary>The customer who is signed in, or null.</summary>
        public UserInfo User
        {
            get { return _user; }
        }

        /// <summary>Somebody is signed in, or the offline pass stands in for that.</summary>
        public bool Authenticated
        {
            get { return _user != null; }
        }

        /// <summary>The program runs on its offline pass at the moment.</summary>
        public bool Offline
        {
            get { return _offline; }
        }

        /// <summary>What the server said about the product at the last contact; null before the first one.</summary>
        public AppInfo App
        {
            get { return _app; }
        }

        /// <summary>The ID of this device in hex digits, as the dashboard shows it.</summary>
        public string DeviceId
        {
            get { return _hwid; }
        }

        /// <summary>The system updates are looked for, for example "windows-x64".</summary>
        public string Platform
        {
            get { return _platform; }
        }

        /// <summary>
        /// The time of the last signed answer, or null before the first one. Compare end dates with this and not with the clock of the
        /// computer, which anybody can change.
        /// </summary>
        public DateTimeOffset? ServerTime
        {
            get { return Times.From(SignedTime); }
        }

        /// <summary>How many notices wait, as of the last answer.</summary>
        public int NoticesWaiting
        {
            get { return _noticesWaiting; }
        }

        /// <summary>The newest version according to the last check, or null. A hint only.</summary>
        public LatestVersion Latest
        {
            get { return _latest; }
        }

        /// <summary>How long the product is supported, as of the last update check; null before.</summary>
        public SupportInfo Support
        {
            get { return _support; }
        }

        /// <summary>
        /// Why the state file could not be read or written the last time, or "". The program works all the same, but it forgets the
        /// offline pass when it ends.
        /// </summary>
        public string StateError
        {
            get { return _state.Error; }
        }

        // -- signing in --

        /// <summary>
        /// Signs in with a license key alone. The account is made at the first use. Without a connection the offline pass of this
        /// computer stands in, and the key cannot be checked.
        /// </summary>
        public Task<UserInfo> LicenseAsync(string key, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (key == null) throw new ArgumentNullException("key");
            return Run(stop => SignInAsPerson("license", new Credentials { Key = key }, null, stop), cancellationToken);
        }

        /// <summary>Like <see cref="LicenseAsync"/>, and waits.</summary>
        public UserInfo License(string key)
        {
            return Wait(LicenseAsync(key));
        }

        /// <summary>
        /// Signs in with name and password. Without a connection the offline pass of the same customer stands in, and the password cannot
        /// be checked.
        /// </summary>
        public Task<UserInfo> LoginAsync(string username, string password, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (username == null) throw new ArgumentNullException("username");
            if (password == null) throw new ArgumentNullException("password");
            return Run(stop => SignInAsPerson("login", new Credentials { Username = username, Password = password }, null, stop), cancellationToken);
        }

        /// <summary>Like <see cref="LoginAsync"/>, and waits.</summary>
        public UserInfo Login(string username, string password)
        {
            return Wait(LoginAsync(username, password));
        }

        /// <summary>Makes an account and signs in. Always needs the server.</summary>
        /// <param name="username">3 to 32 characters of A-Z, a-z, 0-9, _ . -</param>
        /// <param name="password">6 to 128 characters.</param>
        /// <param name="key">A license key, if your product asks for one.</param>
        /// <param name="cancellationToken">Stops the call.</param>
        public Task<UserInfo> RegisterAsync(string username, string password, string key = null,
                                            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (username == null) throw new ArgumentNullException("username");
            if (password == null) throw new ArgumentNullException("password");
            return Run(stop => SignInAsPerson("register", new Credentials { Username = username, Password = password }, key, stop), cancellationToken);
        }

        /// <summary>Like <see cref="RegisterAsync"/>, and waits.</summary>
        public UserInfo Register(string username, string password, string key = null)
        {
            return Wait(RegisterAsync(username, password, key));
        }

        /// <summary>Adds the tier and the time of another license key to the customer who is signed in.</summary>
        public Task<UserInfo> RedeemAsync(string key, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (key == null) throw new ArgumentNullException("key");
            return Run(async stop =>
            {
                Dictionary<string, object> data = await Rpc("redeem", Fields("key", key), stop).ConfigureAwait(false);
                return _user = ReadUser(Json.Child(data, "user"));
            }, cancellationToken);
        }

        /// <summary>Like <see cref="RedeemAsync"/>, and waits.</summary>
        public UserInfo Redeem(string key)
        {
            return Wait(RedeemAsync(key));
        }

        /// <summary>
        /// Checks access now. The heartbeat does this every minute by itself. When the server cannot be reached and the offline pass is
        /// good, the customer comes back with <see cref="UserInfo.Offline"/> set.
        /// </summary>
        public Task<UserInfo> CheckAsync(CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(CheckNow, cancellationToken);
        }

        /// <summary>Like <see cref="CheckAsync"/>, and waits.</summary>
        public UserInfo Check()
        {
            return Wait(CheckAsync());
        }

        /// <summary>
        /// Ends the session and the heartbeat. Somebody can sign in again afterwards. The offline pass stays, so that a program that signs
        /// out whenever it ends can start without a connection; call <see cref="Forget"/> as well when a person leaves a shared computer.
        /// </summary>
        public Task LogoutAsync(CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(LogoutNow, cancellationToken);
        }

        /// <summary>Like <see cref="LogoutAsync"/>, and waits.</summary>
        public void Logout()
        {
            Wait(LogoutAsync());
        }

        /// <summary>
        /// Whether this program could go on without a connection, and for how long. Asks nobody and does not wait.
        /// </summary>
        public OfflineStatus OfflineStatus()
        {
            Pass pass = _pass;
            if (pass == null) return new OfflineStatus("no_pass", null, 0, 0);
            int level;
            long now = _options.Now();
            string reason = Documents.JudgePass(pass, now, LatestSeen, out level);
            return new OfflineStatus(reason, pass.ValidUntil, pass.ValidUntil - now, level);
        }

        /// <summary>
        /// Removes the offline pass, the installation token and a waiting report from this computer. The number of the installed release and
        /// the release key stay: they protect against old versions.
        /// </summary>
        public Task ForgetAsync(CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(stop =>
            {
                _pass = null;
                _passParts = null;
                _state.Change(d =>
                {
                    d.OfflinePass = null;
                    d.InstallationId = d.InstallationToken = null;
                    d.Report = null;
                });
                return Task.FromResult(true);
            }, cancellationToken);
        }

        /// <summary>Like <see cref="ForgetAsync"/>, and waits.</summary>
        public void Forget()
        {
            Wait(ForgetAsync());
        }

        // -- what a signed-in customer may use --

        /// <summary>A variable of the product from the dashboard.</summary>
        public Task<string> GetVarAsync(string name, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(async stop => Json.Text(await Rpc("var.get", Fields("name", name), stop).ConfigureAwait(false), "value") ?? "",
                       cancellationToken);
        }

        /// <summary>Like <see cref="GetVarAsync"/>, and waits.</summary>
        public string GetVar(string name)
        {
            return Wait(GetVarAsync(name));
        }

        /// <summary>A variable of this customer. A missing one is an <see cref="AuthException"/> with the code NOT_FOUND.</summary>
        public Task<string> GetUserVarAsync(string name, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(async stop => Json.Text(await Rpc("uservar.get", Fields("name", name), stop).ConfigureAwait(false), "value") ?? "",
                       cancellationToken);
        }

        /// <summary>Like <see cref="GetUserVarAsync"/>, and waits.</summary>
        public string GetUserVar(string name)
        {
            return Wait(GetUserVarAsync(name));
        }

        /// <summary>Writes a variable of this customer, if the dashboard allows it (otherwise FORBIDDEN). At most 4 KiB.</summary>
        public Task SetUserVarAsync(string name, string value, CancellationToken cancellationToken = default(CancellationToken))
        {
            Dictionary<string, object> parameters = Fields("name", name);
            parameters.Add("value", value);
            return Run(stop => Rpc("uservar.set", parameters, stop), cancellationToken);
        }

        /// <summary>Like <see cref="SetUserVarAsync"/>, and waits.</summary>
        public void SetUserVar(string name, string value)
        {
            Wait(SetUserVarAsync(name, value));
        }

        /// <summary>
        /// Fetches a protected file into memory. In text files {{TRACE_ID}} becomes the ID of the customer, so that a copy that leaks can
        /// be traced. Nothing is written to the disk.
        /// </summary>
        public Task<byte[]> GetPayloadAsync(string name, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(async stop =>
            {
                Dictionary<string, object> data = await Rpc("payload.get", Fields("name", name), stop).ConfigureAwait(false);
                return FromBase64(Json.Text(data, "data"));
            }, cancellationToken);
        }

        /// <summary>Like <see cref="GetPayloadAsync"/>, and waits.</summary>
        public byte[] GetPayload(string name)
        {
            return Wait(GetPayloadAsync(name));
        }

        /// <summary>
        /// Calls one of your own addresses through the license server, which checks the customer first and adds your secret headers. Your
        /// secrets stay on your server.
        /// </summary>
        /// <param name="name">The name of the endpoint in the dashboard.</param>
        /// <param name="parameters">The parameters you declared there: text, numbers, true or false. May be null.</param>
        /// <param name="cancellationToken">Stops the call.</param>
        public Task<ProxyResponse> CallAsync(string name, IDictionary<string, object> parameters = null,
                                             CancellationToken cancellationToken = default(CancellationToken))
        {
            Dictionary<string, object> all = Fields("name", name);
            all.Add("params", parameters == null ? new Dictionary<string, object>() : new Dictionary<string, object>(parameters));
            return Run(async stop =>
            {
                Dictionary<string, object> data = await Rpc("proxy.call", all, stop).ConfigureAwait(false);
                return new ProxyResponse((int)(Json.Whole(data, "status", 0, 999) ?? 0), Json.Text(data, "content_type") ?? "",
                                         FromBase64(Json.Text(data, "body") ?? ""));
            }, cancellationToken);
        }

        /// <summary>Like <see cref="CallAsync"/>, and waits.</summary>
        public ProxyResponse Call(string name, IDictionary<string, object> parameters = null)
        {
            return Wait(CallAsync(name, parameters));
        }

        /// <summary>Writes one line, at most 256 characters, to the event log of the product. Without personal data, please.</summary>
        public Task LogAsync(string message, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(stop => Rpc("log", Fields("message", Cut(message, 256)), stop), cancellationToken);
        }

        /// <summary>Like <see cref="LogAsync"/>, and waits.</summary>
        public void Log(string message)
        {
            Wait(LogAsync(message));
        }

        /// <summary>
        /// Bans this customer and this device for good, if the product allows it. For your own checks against tampering. The program cannot
        /// undo it.
        /// </summary>
        public Task SelfBanAsync(string reason = "", CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(async stop =>
            {
                DataOf(await OnMain("selfban", Fields("reason", Cut(reason, 256)), stop).ConfigureAwait(false));
                StopHeartbeat();
                DropPass();
                EndAccess();
                _credentials = null;
                return true;
            }, cancellationToken);
        }

        /// <summary>Like <see cref="SelfBanAsync"/>, and waits.</summary>
        public void SelfBan(string reason = "")
        {
            Wait(SelfBanAsync(reason));
        }

        // -- updates and notices --

        /// <summary>
        /// The newest release for this computer if it is newer than this program, otherwise null. Works before anybody signs in, below the
        /// minimum version, and after a license ran out.
        /// </summary>
        /// <param name="key">A license key somebody typed, for a computer where nobody ever signed in.</param>
        /// <param name="cancellationToken">Stops the call.</param>
        /// <exception cref="UpdateException">An update cannot be trusted. That is not "no update": show it.</exception>
        public Task<Update> CheckUpdateAsync(string key = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(stop => LookForUpdate(key, stop), cancellationToken);
        }

        /// <summary>Like <see cref="CheckUpdateAsync"/>, and waits.</summary>
        public Update CheckUpdate(string key = null)
        {
            return Wait(CheckUpdateAsync(key));
        }

        /// <summary>
        /// Fetches the file of an update, checks its size and SHA-256, and returns its path. It never starts, installs or unpacks
        /// anything. An interrupted download goes on where it stopped, if the server can do that; cancelling keeps what is there.
        /// </summary>
        /// <param name="update">From <see cref="CheckUpdate"/>.</param>
        /// <param name="folder">Where to put it. The file gets a folder of its own in there. Usually null: beside the state file.</param>
        /// <param name="progress">Called a few times a second. Progress&lt;T&gt; brings the calls to the thread that made it.</param>
        /// <param name="cancellationToken">Stops the download.</param>
        /// <exception cref="UpdateException">The file is not the signed one, or could not be fetched or saved.</exception>
        public Task<string> DownloadUpdateAsync(Update update, string folder = null, IProgress<DownloadProgress> progress = null,
                                                CancellationToken cancellationToken = default(CancellationToken))
        {
            if (update == null) throw new ArgumentNullException("update");
            return Run(stop => Fetch(update, folder, progress, stop), cancellationToken, false);
        }

        /// <summary>Like <see cref="DownloadUpdateAsync"/>, and waits. Do not call it on the thread of a window.</summary>
        public string DownloadUpdate(Update update, string folder = null, IProgress<DownloadProgress> progress = null,
                                     CancellationToken cancellationToken = default(CancellationToken))
        {
            return Wait(DownloadUpdateAsync(update, folder, progress, cancellationToken));
        }

        /// <summary>
        /// Checks a downloaded file again: signature, end date, size and SHA-256. Call it right before you start the installer.
        /// </summary>
        /// <exception cref="UpdateException">The file is not the signed one.</exception>
        public Task VerifyFileAsync(string path, Update update, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (path == null) throw new ArgumentNullException("path");
            if (update == null) throw new ArgumentNullException("update");
            return Run(stop =>
            {
                Manifest manifest = Judge(update.Offer, new List<object>()).Manifest;
                string problem = Disk.FileProblem(path, manifest.Size, manifest.Sha256, stop);
                if (problem != null) throw new UpdateException(problem);
                return Task.FromResult(true);
            }, cancellationToken);
        }

        /// <summary>Like <see cref="VerifyFileAsync"/>, and waits.</summary>
        public void VerifyFile(string path, Update update)
        {
            Wait(VerifyFileAsync(path, update));
        }

        /// <summary>
        /// Tells the company what became of an update. "Downloaded" and "installed" are reported by the SDK itself; call this when your
        /// installer failed, or when the program goes on running after the installation.
        /// </summary>
        /// <param name="update">From <see cref="CheckUpdate"/>.</param>
        /// <param name="state">What happened.</param>
        /// <param name="detail">A short text without personal data, at most 200 characters.</param>
        /// <param name="cancellationToken">Stops the call.</param>
        /// <returns>false: not delivered yet. The SDK tries again at the next contact.</returns>
        public Task<bool> ReportUpdateAsync(Update update, UpdateState state, string detail = "",
                                            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (update == null) throw new ArgumentNullException("update");
            if (state != UpdateState.Downloaded && state != UpdateState.Installed && state != UpdateState.Failed)
                throw new ArgumentOutOfRangeException("state");
            return Run(stop =>
            {
                if (state == UpdateState.Installed)
                    _state.Change(d =>
                    {
                        d.MarkInstalled(update.Sequence, update.Version);
                        d.Update = null;
                    });
                return StoreAndSendReport(update.Id, state.ToString().ToLowerInvariant(), detail, stop);
            }, cancellationToken);
        }

        /// <summary>Like <see cref="ReportUpdateAsync"/>, and waits.</summary>
        public bool ReportUpdate(Update update, UpdateState state, string detail = "")
        {
            return Wait(ReportUpdateAsync(update, state, detail));
        }

        /// <summary>The security notices for this installation, oldest first. Show each one, then call <see cref="NoticeShown"/>.</summary>
        /// <param name="language">"en" or "fr".</param>
        /// <param name="cancellationToken">Stops the call.</param>
        public Task<IReadOnlyList<Notice>> NoticesAsync(string language = "en", CancellationToken cancellationToken = default(CancellationToken))
        {
            return Run(async stop =>
            {
                Dictionary<string, object> data = await OpenCall("notice.list", Fields("language", Cut(language, 16)), stop).ConfigureAwait(false);
                var found = new List<Notice>();
                foreach (object item in Json.Get(data, "notices") as List<object> ?? new List<object>())
                {
                    var notice = item as Dictionary<string, object>;
                    if (Documents.IsId(Json.Text(notice, "id"))) found.Add(new Notice(notice));
                }
                return (IReadOnlyList<Notice>)found.AsReadOnly();
            }, cancellationToken);
        }

        /// <summary>Like <see cref="NoticesAsync"/>, and waits.</summary>
        public IReadOnlyList<Notice> Notices(string language = "en")
        {
            return Wait(NoticesAsync(language));
        }

        /// <summary>Tells the company that a person has seen this notice.</summary>
        public Task NoticeShownAsync(Notice notice, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (notice == null) throw new ArgumentNullException("notice");
            return Run(async stop =>
            {
                await OpenCall("notice.shown", Fields("id", notice.Id), stop).ConfigureAwait(false);
                _noticesWaiting = Math.Max(0, _noticesWaiting - 1);
                return true;
            }, cancellationToken);
        }

        /// <summary>Like <see cref="NoticeShownAsync"/>, and waits.</summary>
        public void NoticeShown(Notice notice)
        {
            Wait(NoticeShownAsync(notice));
        }

        // -- running a call --

        private static Dictionary<string, object> Fields(string name, object value)
        {
            if (value == null) throw new ArgumentNullException(name);
            return new Dictionary<string, object> { { name, value } };
        }

        private static string Cut(string text, int length)
        {
            text = text ?? "";
            return text.Length <= length ? text : text.Substring(0, length);
        }

        private static byte[] FromBase64(string text)
        {
            try
            {
                if (text != null) return Convert.FromBase64String(text);
            }
            catch (FormatException)
            {
            }
            throw new IntegrityException("malformed contents");
        }

        /// <summary>Everything happens on the thread pool, so the thread that waits, perhaps the one of a window, is never needed.</summary>
        private Task<T> Run<T>(Func<CancellationToken, Task<T>> work, CancellationToken stop, bool locked = true)
        {
            return Task.Run(() => Guarded(work, stop, locked), stop);
        }

        private static T Wait<T>(Task<T> task)
        {
            return task.GetAwaiter().GetResult();
        }

        private static void Wait(Task task)
        {
            task.GetAwaiter().GetResult();
        }

        private async Task<T> Guarded<T>(Func<CancellationToken, Task<T>> work, CancellationToken stop, bool locked)
        {
            if (_closed) throw new ObjectDisposedException("WardfixClient");
            using (CancellationTokenSource both = CancellationTokenSource.CreateLinkedTokenSource(stop, _closing.Token))
            {
                try
                {
                    if (!locked) return await work(both.Token).ConfigureAwait(false);
                    return await Locked(() => work(both.Token), both.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    if (stop.IsCancellationRequested) throw new OperationCanceledException(stop);
                    if (!_closing.IsCancellationRequested) throw;
                }
            }
            throw new NetworkException("the client was closed");
        }

        private async Task<T> Locked<T>(Func<Task<T>> work, CancellationToken stop)
        {
            await _gate.WaitAsync(stop).ConfigureAwait(false);
            try
            {
                if (_closed) throw new NetworkException("the client was closed");
                return await work().ConfigureAwait(false);
            }
            finally
            {
                Settle();
                _gate.Release();
            }
        }

        private void Note(string line)
        {
            Action<string> log = _options.Log;
            if (log == null) return;
            try
            {
                log(line);
            }
            catch (Exception)
            {
                // the log of the program is not worth a broken sign-in
            }
        }

        // -- the end --

        /// <summary>
        /// Signs out and lets go of the connection. Waits at most 3 seconds for a call that is still running and at most 4 seconds for the
        /// sign-out. Never throws.
        /// </summary>
        public Task CloseAsync()
        {
            return Task.Run(() => CloseNow());
        }

        /// <summary>Like <see cref="CloseAsync"/>, and waits: usually a moment, at most a few seconds.</summary>
        public void Dispose()
        {
            Wait(CloseAsync());
        }

        private async Task CloseNow()
        {
            if (_closed) return;
            _closed = true;
            AtTheEnd.Remove(this);
            StopHeartbeat();
            bool held = await _gate.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            if (!held)
            {
                _closing.Cancel(); // the call that is still running ends with an error now
                held = await _gate.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
            }
            if (held)
            {
                try
                {
                    SavePass(true);
                    if (HasSession) await Exchange(_main, "logout", Nothing, TimeSpan.FromSeconds(4), CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Note("signing out failed: " + e.GetType().Name); // the session ends by itself after a while
                }
                EndAccess();
                _credentials = null;
                _gate.Release();
            }
            _closing.Cancel(); // a download
            _http.Dispose();
        }

        /// <summary>Signs out clients the program did not dispose of: an open session counts against the limit of the customer.</summary>
        private static class AtTheEnd
        {
            private static readonly List<WeakReference<WardfixClient>> Clients = new List<WeakReference<WardfixClient>>();

            static AtTheEnd()
            {
                AppDomain.CurrentDomain.ProcessExit += (sender, e) => CloseAll();
                if (!AppDomain.CurrentDomain.IsDefaultAppDomain()) AppDomain.CurrentDomain.DomainUnload += (sender, e) => CloseAll();
            }

            internal static void Add(WardfixClient client)
            {
                lock (Clients)
                {
                    Clients.RemoveAll(reference => { WardfixClient other; return !reference.TryGetTarget(out other); });
                    Clients.Add(new WeakReference<WardfixClient>(client));
                }
            }

            internal static void Remove(WardfixClient client)
            {
                lock (Clients) Clients.RemoveAll(reference => { WardfixClient other; return !reference.TryGetTarget(out other) || other == client; });
            }

            private static void CloseAll()
            {
                var closing = new List<Task>();
                lock (Clients)
                    foreach (WeakReference<WardfixClient> reference in Clients)
                    {
                        WardfixClient client;
                        if (reference.TryGetTarget(out client) && client._user != null) closing.Add(client.CloseAsync());
                    }
                try
                {
                    Task.WaitAll(closing.ToArray(), TimeSpan.FromSeconds(9));
                }
                catch (Exception)
                {
                    // the process ends; there is nobody left to tell
                }
            }
        }
    }
}
