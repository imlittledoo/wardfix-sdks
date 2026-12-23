using System;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace Wardfix
{
    /// <summary>
    /// The settings of your product, as the dashboard writes them into sdk-config.json. All of them are public. They are part of your
    /// program: never load them from a server at run time, because the keys in here are what makes a false server detectable.
    /// </summary>
    public sealed class WardfixConfig
    {
        /// <summary>Makes empty settings; fill in the properties, or use <see cref="FromFile"/> or <see cref="FromJson"/>.</summary>
        public WardfixConfig()
        {
            Protocol = 1;
            Channel = "stable";
            PublicKeys = new Dictionary<string, string>();
        }

        /// <summary>The address of the license server, https://... Plain http:// is accepted only for this computer.</summary>
        public string ServerUrl { get; set; }

        /// <summary>The ID of your company.</summary>
        public string OwnerId { get; set; }

        /// <summary>The ID of your product.</summary>
        public string AppId { get; set; }

        /// <summary>Must be 1.</summary>
        public int Protocol { get; set; }

        /// <summary>The keys the license server signs with: name of the key and key (base64url). No other key is trusted.</summary>
        public IDictionary<string, string> PublicKeys { get; private set; }

        /// <summary>The key you sign releases with (base64url). Without it every update check ends with NO_RELEASE_KEY.</summary>
        public string ReleasePublicKey { get; set; }

        /// <summary>"stable" or "beta".</summary>
        public string Channel { get; set; }

        /// <summary>
        /// Replaces <see cref="ServerUrl"/>, for example "license.example.com" or, while you test, "localhost:8000".
        /// The environment variable WARDFIX_DOMAIN does the same when this is empty.
        /// </summary>
        public string Domain { get; set; }

        /// <summary>Reads sdk-config.json. A name without a folder is looked for beside your program, not in the current folder.</summary>
        /// <exception cref="WardfixException">The file cannot be read or has another form.</exception>
        public static WardfixConfig FromFile(string path = "sdk-config.json")
        {
            byte[] bytes;
            try
            {
                using (FileStream file = Disk.OpenToRead(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, path)))
                {
                    if (file.Length > 1024 * 1024) throw new WardfixException("the settings file is too large");
                    bytes = new byte[file.Length];
                    int have = 0, n;
                    while (have < bytes.Length && (n = file.Read(bytes, have, bytes.Length - have)) > 0) have += n;
                }
            }
            catch (Exception e)
            {
                if (!Disk.IsDiskError(e)) throw;
                throw new WardfixException("cannot read the settings file: " + e.GetType().Name);
            }
            bool mark = bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf; // some editors write one
            return Parse(mark ? Wardfix.Protocol.Slice(bytes, 3, bytes.Length - 3) : bytes);
        }

        /// <summary>Reads the contents of sdk-config.json, for example from a resource inside your program.</summary>
        /// <exception cref="WardfixException">The text has another form.</exception>
        public static WardfixConfig FromJson(string json)
        {
            if (json == null) throw new ArgumentNullException("json");
            return Parse(Wardfix.Protocol.Bytes(json));
        }

        private static WardfixConfig Parse(byte[] utf8)
        {
            Dictionary<string, object> all;
            try
            {
                all = Json.ReadObject(utf8);
            }
            catch (FormatException)
            {
                throw new WardfixException("the settings are not valid JSON");
            }
            return FromFields(all);
        }

        internal static WardfixConfig FromFields(Dictionary<string, object> all)
        {
            var config = new WardfixConfig
            {
                ServerUrl = Json.Text(all, "server_url"), OwnerId = Json.Text(all, "owner_id"), AppId = Json.Text(all, "app_id"),
                Domain = Json.Text(all, "domain")
            };
            object value;
            if (all.TryGetValue("protocol", out value)) config.Protocol = (int)(Json.Whole(value, 0, int.MaxValue) ?? 0);
            if (all.TryGetValue("release_public_key", out value) && value != null) config.ReleasePublicKey = value as string ?? "?";
            if (all.TryGetValue("channel", out value) && value != null) config.Channel = value as string ?? "?";
            var keys = Json.Get(all, "public_keys") as List<object>;
            if (keys != null)
                foreach (object item in keys)
                {
                    var key = item as Dictionary<string, object>;
                    string kid = Json.Text(key, "kid"), text = Json.Text(key, "key");
                    if (kid == null || text == null) throw new WardfixException("the settings have a public key of a wrong form");
                    config.PublicKeys[kid] = text;
                }
            return config;
        }
    }

    /// <summary>What your program decides. Only <see cref="Version"/> is required.</summary>
    public sealed class WardfixOptions
    {
        /// <summary>Makes the options with their usual values.</summary>
        public WardfixOptions()
        {
            Timeout = TimeSpan.FromSeconds(10);
            HeartbeatInterval = TimeSpan.FromSeconds(60);
            KeepState = true;
            UseProxy = true;
            SendProgramHash = true;
            Now = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Limits = new Limits();
        }

        /// <summary>
        /// The version of your program, for example "1.4.2": 1 to 32 letters, digits, dots, plus and minus. It is compared with the
        /// releases in the dashboard, so it must be written the same way there.
        /// </summary>
        public string Version { get; set; }

        /// <summary>
        /// Called once when access ends while the program runs: banned, license ended, offline for too long. The text is the reason, for
        /// example USER_BANNED, SUBSCRIPTION_EXPIRED, OFFLINE_EXPIRED, NETWORK or IntegrityError. It is called on a thread of the thread
        /// pool, never on the thread of a window: use BeginInvoke or Dispatcher.BeginInvoke there. Without a handler the program ends with
        /// exit code 1.
        /// </summary>
        public Action<string> OnInvalid { get; set; }

        /// <summary>
        /// The longest wait for a connection or for the next data. One request to the server never takes longer than three times this;
        /// files and protected files have limits of their own. Default 10 seconds.
        /// </summary>
        public TimeSpan Timeout { get; set; }

        /// <summary>How often access is checked in the background after a sign-in. Default 60 seconds. Zero: never.</summary>
        public TimeSpan HeartbeatInterval { get; set; }

        /// <summary>Which file an update must have, for example "windows-x64". Found out by itself when empty.</summary>
        public string Platform { get; set; }

        /// <summary>"stable" or "beta". Taken from the settings when empty.</summary>
        public string Channel { get; set; }

        /// <summary>Another folder for the state file. Empty: the usual one of the system, on Windows %LOCALAPPDATA%\Wardfix.</summary>
        public string StateFolder { get; set; }

        /// <summary>false: nothing is written to the disk except downloads. Then the program cannot start without a connection.</summary>
        public bool KeepState { get; set; }

        /// <summary>
        /// Your own way to recognise a computer, instead of the one all Wardfix SDKs share. Bytes that stay the same on one computer.
        /// </summary>
        public byte[] Fingerprint { get; set; }

        /// <summary>false: no proxy at all, also not the one of the system.</summary>
        public bool UseProxy { get; set; }

        /// <summary>The proxy to use, for example new WebProxy("http://proxy.example:8080"). null: the one of the system.</summary>
        public IWebProxy Proxy { get; set; }

        /// <summary>
        /// For a system proxy that asks who you are. CredentialCache.DefaultCredentials sends the Windows sign-in of the person; that is a
        /// decision about the network of the customer, so it is not the default.
        /// </summary>
        public ICredentials ProxyCredentials { get; set; }

        /// <summary>
        /// A file with more certificates to trust (PEM, one or several), for a company network that opens connections. The ones the
        /// system trusts always count.
        /// </summary>
        public string CaFile { get; set; }

        /// <summary>Send the SHA-256 of the program file with the sign-in, so that the dashboard can show changed programs. Default true.</summary>
        public bool SendProgramHash { get; set; }

        /// <summary>
        /// Gets a line when something goes wrong in the background. The lines never contain keys, passwords, tokens or addresses.
        /// Called on any thread.
        /// </summary>
        public Action<string> Log { get; set; }

        // Only for the tests and the driver, which are compiled together with the SDK.
        internal Func<long> Now { get; set; }
        internal Limits Limits { get; set; }

        internal WardfixOptions Copy()
        {
            return (WardfixOptions)MemberwiseClone();
        }
    }
}
