using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Text;

namespace Wardfix
{
    internal static class Times
    {
        /// <summary>Unix seconds as a date. A number no calendar reaches becomes the last possible date.</summary>
        internal static DateTimeOffset? From(long? seconds)
        {
            if (seconds == null) return null;
            const long last = 253402300799; // 9999-12-31
            return DateTimeOffset.FromUnixTimeSeconds(Math.Max(0, Math.Min(last, seconds.Value)));
        }
    }

    /// <summary>One tier of a license.</summary>
    public sealed class TierInfo
    {
        internal TierInfo(string name, int level, long? expiresAt, bool active)
        {
            Name = name;
            Level = level;
            ExpiresAt = Times.From(expiresAt);
            Active = active;
        }

        /// <summary>The name from the dashboard.</summary>
        public string Name { get; private set; }

        /// <summary>The access level this tier gives.</summary>
        public int Level { get; private set; }

        /// <summary>null: it does not end.</summary>
        public DateTimeOffset? ExpiresAt { get; private set; }

        /// <summary>Only active tiers count for access.</summary>
        public bool Active { get; private set; }
    }

    /// <summary>The customer who is signed in.</summary>
    public sealed class UserInfo
    {
        internal UserInfo(string username, int level, IList<TierInfo> tiers, long? createdAt, long? lastLogin, bool offline)
        {
            Username = username;
            Level = level;
            Tiers = new ReadOnlyCollection<TierInfo>(tiers);
            CreatedAt = Times.From(createdAt);
            LastLogin = Times.From(lastLogin);
            Offline = offline;
        }

        /// <summary>The name of the customer. With a license key alone the server makes one up.</summary>
        public string Username { get; private set; }

        /// <summary>The highest level among the active tiers.</summary>
        public int Level { get; private set; }

        /// <summary>All tiers, also those that ended.</summary>
        public IReadOnlyList<TierInfo> Tiers { get; private set; }

        /// <summary>When the account was made; null when unknown.</summary>
        public DateTimeOffset? CreatedAt { get; private set; }

        /// <summary>The sign-in before this one; null when unknown.</summary>
        public DateTimeOffset? LastLogin { get; private set; }

        /// <summary>true: this comes from the offline pass, because the server could not be reached.</summary>
        public bool Offline { get; private set; }

        /// <summary>The tier with this name, or null.</summary>
        public TierInfo Tier(string name)
        {
            foreach (TierInfo tier in Tiers)
                if (tier.Name == name) return tier;
            return null;
        }

        /// <summary>The same comparison the server makes.</summary>
        public bool HasLevel(int level)
        {
            return Level >= level;
        }
    }

    /// <summary>What the server said about your product at the last contact.</summary>
    public sealed class AppInfo
    {
        internal AppInfo(Dictionary<string, object> app)
        {
            Name = Documents.Plain(Json.Get(app, "name"));
            Status = Documents.Plain(Json.Get(app, "status"));
            LatestVersion = Documents.Plain(Json.Get(app, "latest_version"));
            MinVersion = Documents.Plain(Json.Get(app, "min_version"));
            DownloadUrl = Documents.Plain(Json.Get(app, "download_url"));
            Message = Documents.Plain(Json.Get(app, "message"));
        }

        /// <summary>The name of the product.</summary>
        public string Name { get; private set; }

        /// <summary>For example "active".</summary>
        public string Status { get; private set; }

        /// <summary>From the dashboard. For real updates use <see cref="WardfixClient.CheckUpdate"/>, which checks your signature.</summary>
        public string LatestVersion { get; private set; }

        /// <summary>Older versions cannot sign in.</summary>
        public string MinVersion { get; private set; }

        /// <summary>From the dashboard.</summary>
        public string DownloadUrl { get; private set; }

        /// <summary>A text for the customer, or "".</summary>
        public string Message { get; private set; }
    }

    /// <summary>The answer of your own server, passed on by the license server.</summary>
    public sealed class ProxyResponse
    {
        internal ProxyResponse(int status, string contentType, byte[] body)
        {
            Status = status;
            ContentType = contentType;
            Body = body;
        }

        /// <summary>The HTTP status of your server.</summary>
        public int Status { get; private set; }

        /// <summary>The kind of the contents.</summary>
        public string ContentType { get; private set; }

        /// <summary>The contents.</summary>
        public byte[] Body { get; private set; }

        /// <summary>The contents read as UTF-8.</summary>
        public string Text
        {
            get { return Encoding.UTF8.GetString(Body); }
        }
    }

    /// <summary>How long this program could go on without a connection, starting now.</summary>
    public sealed class OfflineStatus
    {
        internal OfflineStatus(string reason, long? until, long secondsLeft, int level)
        {
            Usable = reason == "valid";
            Reason = reason;
            Until = Times.From(until);
            TimeLeft = Usable ? TimeSpan.FromSeconds(secondsLeft) : TimeSpan.Zero;
            Level = level;
        }

        /// <summary>true: a sign-in would succeed without a connection.</summary>
        public bool Usable { get; private set; }

        /// <summary>"valid", "no_pass", "expired" or "clock_turned_back" (the date of this computer is wrong).</summary>
        public string Reason { get; private set; }

        /// <summary>When the pass ends; null without a pass.</summary>
        public DateTimeOffset? Until { get; private set; }

        /// <summary>Zero unless usable.</summary>
        public TimeSpan TimeLeft { get; private set; }

        /// <summary>The access level the pass gives at this moment.</summary>
        public int Level { get; private set; }
    }

    /// <summary>A hint from the last check that <see cref="WardfixClient.CheckUpdate"/> is worth a call. Nothing in it is verified.</summary>
    public sealed class LatestVersion
    {
        internal LatestVersion(string version, long sequence, bool security)
        {
            Version = version;
            Sequence = sequence;
            Security = security;
        }

        /// <summary>The version.</summary>
        public string Version { get; private set; }

        /// <summary>The number of the release.</summary>
        public long Sequence { get; private set; }

        /// <summary>It closes a security flaw.</summary>
        public bool Security { get; private set; }
    }

    /// <summary>How long the company supports this product, as of the last update check.</summary>
    public sealed class SupportInfo
    {
        internal SupportInfo(long? endsAt, bool ended)
        {
            EndsAt = Times.From(endsAt);
            Ended = ended;
        }

        /// <summary>null: the company set no date.</summary>
        public DateTimeOffset? EndsAt { get; private set; }

        /// <summary>The date has passed.</summary>
        public bool Ended { get; private set; }
    }

    /// <summary>
    /// A message from the company about a security flaw. Subject and body are plain text: never show them as HTML.
    /// </summary>
    public sealed class Notice
    {
        internal Notice(Dictionary<string, object> from)
        {
            Id = Json.Text(from, "id");
            CreatedUnix = Json.Whole(from, "created_at", 0, Protocol.MaxTime) ?? 0;
            CreatedAt = Times.From(CreatedUnix).Value;
            Severity = Documents.Plain(Json.Get(from, "severity"));
            Exploited = Json.IsTrue(from, "exploited");
            Subject = Documents.Plain(Json.Get(from, "subject"));
            Body = Documents.Plain(Json.Get(from, "body"));
            var versions = Json.Get(from, "versions") as List<object> ?? new List<object>();
            Versions = new ReadOnlyCollection<string>(versions.ConvertAll<string>(Documents.Plain));
            FixedIn = Documents.Plain(Json.Get(from, "fixed_in"));
            ReleaseId = Documents.Plain(Json.Get(from, "release_id"));
        }

        internal long CreatedUnix { get; private set; }

        /// <summary>The ID of the notice.</summary>
        public string Id { get; private set; }

        /// <summary>When it was sent.</summary>
        public DateTimeOffset CreatedAt { get; private set; }

        /// <summary>For example "high".</summary>
        public string Severity { get; private set; }

        /// <summary>The flaw is already being used against somebody.</summary>
        public bool Exploited { get; private set; }

        /// <summary>One line of plain text.</summary>
        public string Subject { get; private set; }

        /// <summary>Plain text with line feeds.</summary>
        public string Body { get; private set; }

        /// <summary>The versions that have the flaw.</summary>
        public IReadOnlyList<string> Versions { get; private set; }

        /// <summary>The version that closes it, or "".</summary>
        public string FixedIn { get; private set; }

        /// <summary>The ID of that release, or "".</summary>
        public string ReleaseId { get; private set; }
    }

    /// <summary>A newer version whose signature was checked. Notes and PublishedAt are not covered by the signature.</summary>
    public sealed class Update
    {
        // The offer holds the download link, which is private. It is never part of a property or of the text form.
        internal volatile Dictionary<string, object> Offer;

        internal Update(Dictionary<string, object> offer, Manifest manifest)
        {
            Offer = offer;
            Id = Documents.Plain(Json.Get(offer, "id"));
            Notes = Documents.Plain(Json.Get(offer, "notes"));
            PublishedAt = Times.From(Json.Whole(offer, "published_at", 0, Protocol.MaxTime));
            DownloadRefused = Json.Child(offer, "download") != null ? ""
                : Json.Text(offer, "download_refused") == "LICENSE_EXPIRED" ? "LICENSE_EXPIRED" : "LOGIN_REQUIRED";
            Version = manifest.Version;
            Sequence = manifest.Sequence;
            Channel = manifest.Channel;
            Security = manifest.Security;
            FileName = manifest.FileName;
            Size = manifest.Size;
            Sha256 = manifest.Sha256;
            ExpiresAt = Times.From(manifest.ExpiresAt).Value;
        }

        /// <summary>The ID of the release.</summary>
        public string Id { get; private set; }

        /// <summary>The new version.</summary>
        public string Version { get; private set; }

        /// <summary>The number of the release. It only grows.</summary>
        public long Sequence { get; private set; }

        /// <summary>"stable" or "beta".</summary>
        public string Channel { get; private set; }

        /// <summary>It closes a security flaw.</summary>
        public bool Security { get; private set; }

        /// <summary>The name of the file, checked: it contains no folder.</summary>
        public string FileName { get; private set; }

        /// <summary>The size of the file in bytes.</summary>
        public long Size { get; private set; }

        /// <summary>The SHA-256 of the file, 64 hex digits.</summary>
        public string Sha256 { get; private set; }

        /// <summary>Until when the signature may be used.</summary>
        public DateTimeOffset ExpiresAt { get; private set; }

        /// <summary>What is new, as plain text. Never show it as HTML.</summary>
        public string Notes { get; private set; }

        /// <summary>When it was published; null when unknown.</summary>
        public DateTimeOffset? PublishedAt { get; private set; }

        /// <summary>"" or why the file cannot be fetched: "LOGIN_REQUIRED" or "LICENSE_EXPIRED". Show the update all the same.</summary>
        public string DownloadRefused { get; private set; }

        /// <summary>The file can be fetched.</summary>
        public bool CanDownload
        {
            get { return DownloadRefused.Length == 0; }
        }

        /// <inheritdoc/>
        public override string ToString()
        {
            return "Update " + Version;
        }
    }

    /// <summary>What became of an update, for the company.</summary>
    public enum UpdateState
    {
        /// <summary>The file is there. <see cref="WardfixClient.DownloadUpdate"/> reports this by itself.</summary>
        Downloaded,

        /// <summary>It runs. The new version reports this by itself at its first contact.</summary>
        Installed,

        /// <summary>It did not work.</summary>
        Failed
    }

    /// <summary>How far a download is.</summary>
    public struct DownloadProgress
    {
        private readonly long _done, _total;

        internal DownloadProgress(long done, long total)
        {
            _done = done;
            _total = total;
        }

        /// <summary>Bytes on the disk.</summary>
        public long Done
        {
            get { return _done; }
        }

        /// <summary>Bytes of the whole file.</summary>
        public long Total
        {
            get { return _total; }
        }
    }
}
