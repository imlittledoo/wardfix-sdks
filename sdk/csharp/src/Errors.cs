using System;
using System.Collections.Generic;

namespace Wardfix
{
    /// <summary>
    /// The base of every error of this SDK. Thrown itself for wrong settings, when the client is made.
    /// No message, property or text form of these errors contains a license key, password, token or download link.
    /// </summary>
    public class WardfixException : Exception
    {
        /// <summary>Makes the error.</summary>
        public WardfixException(string message) : base(message)
        {
        }

        /// <summary>The name this error has in every Wardfix SDK and in its specification, for example "NetworkError".</summary>
        public virtual string Name
        {
            get { return "SDKError"; }
        }
    }

    /// <summary>
    /// Nobody answered, or not in the right form. For a sign-in and for <see cref="WardfixClient.Check"/> this also means that the
    /// offline pass did not help; <see cref="Offline"/> says why.
    /// </summary>
    public class NetworkException : WardfixException
    {
        /// <summary>Makes the error.</summary>
        public NetworkException(string message) : base(message)
        {
            Offline = "";
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "NetworkError"; }
        }

        /// <summary>
        /// Why the offline pass did not help: "no_pass", "expired", "clock_turned_back" (ask the person to check the date of this
        /// computer), "other_user" or another reason of <see cref="OfflineStatus.Reason"/>. Empty for calls that do not use the pass.
        /// </summary>
        public string Offline { get; internal set; }
    }

    /// <summary>
    /// The answer is not genuine: a false server, a proxy that opens connections, or an answer changed on the way.
    /// Never repeat the call by yourself, and never let the person in all the same.
    /// </summary>
    public class IntegrityException : WardfixException
    {
        /// <summary>Makes the error.</summary>
        public IntegrityException(string message) : base(message)
        {
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "IntegrityError"; }
        }
    }

    /// <summary>The session is over and could not be renewed. Sign in again.</summary>
    public class SessionExpiredException : WardfixException
    {
        /// <summary>Makes the error.</summary>
        public SessionExpiredException(string message) : base(message)
        {
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "SessionExpiredError"; }
        }
    }

    /// <summary>The real server refused. <see cref="Code"/> says why, <see cref="ServerMessage"/> is the text to show.</summary>
    public class AuthException : WardfixException
    {
        internal bool Handled; // the offline pass was looked at already

        /// <summary>Makes the error.</summary>
        public AuthException(string code, string serverMessage, IReadOnlyDictionary<string, object> details)
            : base(string.IsNullOrEmpty(serverMessage) ? code : code + ": " + serverMessage)
        {
            Code = code;
            ServerMessage = serverMessage ?? "";
            Details = details ?? new Dictionary<string, object>();
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "AuthError"; }
        }

        /// <summary>For example KEY_BANNED or SUBSCRIPTION_EXPIRED. The server may send codes this SDK does not know.</summary>
        public string Code { get; private set; }

        /// <summary>The text your company wrote for this case in the dashboard. Plain text: show it to the person.</summary>
        public string ServerMessage { get; private set; }

        /// <summary>More about some codes, for example "limit". Installation token and download links are removed.</summary>
        public IReadOnlyDictionary<string, object> Details { get; internal set; }
    }

    /// <summary>Codes RATE_LIMITED and BLOCKED: too many attempts.</summary>
    public class RateLimitedException : AuthException
    {
        /// <summary>Makes the error.</summary>
        public RateLimitedException(string code, string serverMessage, TimeSpan retryAfter)
            : base(code, serverMessage, new Dictionary<string, object> { { "retry_after", (long)retryAfter.TotalSeconds } })
        {
            RetryAfter = retryAfter;
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "RateLimitedError"; }
        }

        /// <summary>How long to wait before the next attempt. Zero when the server did not say.</summary>
        public TimeSpan RetryAfter { get; private set; }
    }

    /// <summary>
    /// Code UPDATE_REQUIRED: this version is older than the minimum version set in the dashboard.
    /// <see cref="WardfixClient.CheckUpdate"/> still works and offers the newer one.
    /// </summary>
    public class UpdateRequiredException : AuthException
    {
        /// <summary>Makes the error.</summary>
        public UpdateRequiredException(string serverMessage, string downloadUrl)
            : base("UPDATE_REQUIRED", serverMessage, new Dictionary<string, object> { { "download_url", downloadUrl ?? "" } })
        {
            DownloadUrl = downloadUrl ?? "";
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "UpdateRequiredError"; }
        }

        /// <summary>The address from the dashboard, or "". Look at it before you hand it to a browser: it is only text.</summary>
        public string DownloadUrl { get; private set; }
    }

    /// <summary>Code MAINTENANCE: the product is paused for the moment.</summary>
    public class MaintenanceException : AuthException
    {
        /// <summary>Makes the error.</summary>
        public MaintenanceException(string serverMessage) : base("MAINTENANCE", serverMessage, null)
        {
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "MaintenanceError"; }
        }
    }

    /// <summary>
    /// An update was refused or could not be fetched. This is not "there is no update": tell the person, because somebody may be
    /// holding a fix back.
    /// </summary>
    public class UpdateException : WardfixException
    {
        private static readonly Dictionary<string, string> Texts = new Dictionary<string, string>
        {
            { "NO_RELEASE_KEY", "This program was built without a release key, so it cannot check updates." },
            { "BAD_KEY_CHANGE", "A change of the release key is not genuine." },
            { "BAD_RELEASE", "The description of the update is damaged." },
            { "WRONG_KEY", "The update is not signed with the current release key." },
            { "BAD_SIGNATURE", "The signature of the update is not genuine." },
            { "WRONG_PRODUCT", "The update belongs to another product." },
            { "WRONG_PLATFORM", "The update is for another system." },
            { "WRONG_CHANNEL", "The update is from a channel this program does not follow." },
            { "WRONG_VERSION", "The update is not the version it claims to be." },
            { "BAD_FILE_NAME", "The file name of the update is not allowed." },
            { "EXPIRED_MANIFEST", "The signature of the update has run out. Check the date of this computer, or ask the maker of this program." },
            { "OLDER_VERSION", "The update is older than what is installed." },
            { "LOGIN_REQUIRED", "Sign in to download this update." },
            { "LICENSE_EXPIRED", "This update needs a running license." },
            { "BAD_LINK", "The download address is not allowed." },
            { "LINK_EXPIRED", "The download is not available any more. Check for updates again." },
            { "DOWNLOAD_BUSY", "Another copy of this program is downloading at the moment." },
            { "DOWNLOAD_TOO_SLOW", "The download was too slow and was stopped." },
            { "WRONG_SIZE", "The file has the wrong size." },
            { "WRONG_HASH", "The file is not the signed one." },
            { "DISK_FULL", "There is not enough free space for the update." },
            { "CANNOT_WRITE", "The update could not be saved." }
        };

        /// <summary>Makes the error.</summary>
        public UpdateException(string code) : base(code + ": " + Explain(code))
        {
            Code = code;
            Explanation = Explain(code);
        }

        private static string Explain(string code)
        {
            string text;
            return Texts.TryGetValue(code, out text) ? text : code;
        }

        /// <inheritdoc/>
        public override string Name
        {
            get { return "UpdateError"; }
        }

        /// <summary>For example BAD_SIGNATURE or DISK_FULL. The README lists all of them.</summary>
        public string Code { get; private set; }

        /// <summary>The same in a short English sentence.</summary>
        public string Explanation { get; private set; }
    }
}
