using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace Wardfix
{
    /// <summary>The contents of state.json: sdk/SPEC.md, section 13. Never changed in place, always replaced.</summary>
    internal sealed class StateData
    {
        internal string InstallationId, InstallationToken;
        internal Dictionary<string, object> OfflinePass; // pass, sig, kid
        internal long? LatestSeen;
        internal long InstalledSequence;
        internal string InstalledVersion = ""; // "" for none
        internal List<KeyChange> KeyChanges = new List<KeyChange>();
        internal PendingUpdate Update;
        internal Report Report;

        /// <summary>Neither the number nor the version installed ever goes down.</summary>
        internal void MarkInstalled(long sequence, string version)
        {
            InstalledSequence = Math.Max(InstalledSequence, sequence);
            if (Documents.IsVersion(version)) InstalledVersion = Documents.NewerVersion(InstalledVersion, version);
        }

        internal StateData Copy()
        {
            return (StateData)MemberwiseClone();
        }
    }

    /// <summary>What was downloaded, so that the next version can say it was installed.</summary>
    internal sealed class PendingUpdate
    {
        internal string ReleaseId, Version;
        internal long Sequence;
    }

    /// <summary>What became of an update, until the server has heard of it.</summary>
    internal sealed class Report
    {
        internal string ReleaseId, State, Detail;

        internal Dictionary<string, object> ToJson()
        {
            return new Dictionary<string, object> { { "release_id", ReleaseId }, { "state", State }, { "detail", Detail } };
        }

        internal bool Same(Report other)
        {
            return other != null && ReleaseId == other.ReleaseId && State == other.State && Detail == other.Detail;
        }
    }

    /// <summary>
    /// One small file per product, user and computer. A problem with the disk never stops the program: then the values live in memory
    /// until it ends, and <see cref="Error"/> says why.
    /// </summary>
    internal sealed class StateFile
    {
        private const string Format = "wardfix/state/v1";
        private const int MaxBytes = 1024 * 1024;

        private readonly string _appId, _hwid;
        private readonly object _mutex = new object();
        private volatile StateData _data = new StateData();
        private volatile string _error = "";

        internal readonly string Folder; // null: only in memory

        internal StateFile(string folder, string appId, string hwid)
        {
            _appId = appId;
            _hwid = hwid;
            if (folder != null && Documents.Only(appId, 64, "_-"))
            {
                try
                {
                    Folder = Path.GetFullPath(Path.Combine(folder, appId));
                }
                catch (Exception e)
                {
                    if (!Disk.IsDiskError(e)) throw;
                    _error = e.GetType().Name;
                }
            }
            string ignored;
            _data = Read(out ignored) ?? new StateData();
        }

        internal StateData Data
        {
            get { return _data; }
        }

        internal string Error
        {
            get { return _error; }
        }

        internal string FilePath
        {
            get { return Path.Combine(Folder, "state.json"); }
        }

        /// <summary>The usual place of each system for what belongs to one user on one computer; null when there is none.</summary>
        internal static string DefaultFolder()
        {
            string chosen = (Environment.GetEnvironmentVariable("WARDFIX_STATE_DIR") ?? "").Trim();
            if (chosen.Length > 0) return chosen;
            if (Disk.IsWindows)
            {
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                return IsAbsolute(local) ? Path.Combine(local, "Wardfix") : null;
            }
            string home = Environment.GetEnvironmentVariable("HOME");
            if (!IsAbsolute(home)) home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                return IsAbsolute(home) ? Path.Combine(home, "Library", "Application Support", "Wardfix") : null;
            string state = Environment.GetEnvironmentVariable("XDG_STATE_HOME");
            if (IsAbsolute(state)) return Path.Combine(state, "wardfix");
            return IsAbsolute(home) ? Path.Combine(home, ".local", "state", "wardfix") : null;
        }

        private static bool IsAbsolute(string path)
        {
            return !string.IsNullOrEmpty(path) && Path.IsPathRooted(path);
        }

        /// <summary>null: there is no usable file. <paramref name="problem"/> is "" when that is no fault of the disk.</summary>
        private StateData Read(out string problem)
        {
            problem = "";
            if (Folder == null) return null;
            try
            {
                using (FileStream file = Disk.OpenToRead(FilePath))
                {
                    var bytes = new byte[MaxBytes + 1];
                    int have = 0, n;
                    while (have < bytes.Length && (n = file.Read(bytes, have, bytes.Length - have)) > 0) have += n;
                    return have > MaxBytes ? null : Clean(Json.ReadObject(Protocol.Slice(bytes, 0, have)));
                }
            }
            catch (FormatException)
            {
                return null; // damaged: start again
            }
            catch (Exception e)
            {
                if (!Disk.IsDiskError(e)) throw;
                if (!(e is FileNotFoundException) && !(e is DirectoryNotFoundException))
                {
                    problem = e.GetType().Name;
                    _error = problem;
                }
                return null;
            }
        }

        private static string Short(Dictionary<string, object> from, string name, int limit)
        {
            string text = Json.Text(from, name);
            return text != null && text.Length <= limit ? text : null;
        }

        /// <summary>Takes only what has the right form. The file belongs to the user, so it can contain anything.</summary>
        private StateData Clean(Dictionary<string, object> raw)
        {
            if (Json.Text(raw, "format") != Format || Json.Text(raw, "app_id") != _appId) return null;
            var data = new StateData();
            var changes = Json.Get(raw, "key_changes") as List<object>;
            if (changes != null && changes.Count <= Documents.MaxKeyChanges)
            {
                foreach (object item in changes)
                {
                    var change = item as Dictionary<string, object>;
                    string statement = Short(change, "statement", 6000), signature = Short(change, "signature", 6000);
                    if (statement == null || signature == null)
                    {
                        data.KeyChanges = new List<KeyChange>();
                        break;
                    }
                    data.KeyChanges.Add(new KeyChange(statement, signature));
                }
            }
            if (Json.Text(raw, "hwid") != _hwid) return data; // copied from another computer: only what proves itself is of use here

            Dictionary<string, object> part = Json.Child(raw, "installation");
            string id = Short(part, "id", 120), token = Short(part, "token", 120);
            if (id != null && token != null)
            {
                data.InstallationId = id;
                data.InstallationToken = token;
            }
            part = Json.Child(raw, "offline_pass");
            string pass = Short(part, "pass", 100000), sig = Short(part, "sig", 200), kid = Short(part, "kid", 200);
            if (pass != null && sig != null && kid != null) data.OfflinePass = PassParts(pass, sig, kid);
            part = Json.Child(raw, "report");
            string release = Short(part, "release_id", 200), state = Short(part, "state", 200), detail = Short(part, "detail", 200);
            if (release != null && state != null && detail != null) data.Report = new Report { ReleaseId = release, State = state, Detail = detail };
            part = Json.Child(raw, "update");
            long? sequence = Json.Whole(part, "sequence", 1, Documents.MaxSequence);
            release = Short(part, "release_id", 64);
            string version = Short(part, "version", 64);
            if (release != null && version != null && sequence != null)
                data.Update = new PendingUpdate { ReleaseId = release, Version = version, Sequence = sequence.Value };
            data.LatestSeen = Json.Whole(raw, "latest_seen", 1, Protocol.MaxTime);
            data.InstalledSequence = Json.Whole(raw, "installed_sequence", 1, Documents.MaxSequence) ?? 0;
            string installed = Json.Text(raw, "installed_version");
            data.InstalledVersion = Documents.IsVersion(installed) ? installed : "";
            return data;
        }

        internal static Dictionary<string, object> PassParts(string pass, string sig, string kid)
        {
            return new Dictionary<string, object> { { "pass", pass }, { "sig", sig }, { "kid", kid } };
        }

        private string Write(StateData data)
        {
            var all = new Dictionary<string, object> { { "format", Format }, { "app_id", _appId }, { "hwid", _hwid } };
            if (data.InstallationToken != null)
                all.Add("installation", new Dictionary<string, object> { { "id", data.InstallationId }, { "token", data.InstallationToken } });
            if (data.OfflinePass != null) all.Add("offline_pass", data.OfflinePass);
            if (data.LatestSeen != null) all.Add("latest_seen", data.LatestSeen);
            if (data.InstalledSequence > 0) all.Add("installed_sequence", data.InstalledSequence);
            if (!string.IsNullOrEmpty(data.InstalledVersion)) all.Add("installed_version", data.InstalledVersion);
            if (data.KeyChanges.Count > 0) all.Add("key_changes", data.KeyChanges.ConvertAll(change => (object)change.ToJson()));
            if (data.Update != null)
                all.Add("update", new Dictionary<string, object>
                {
                    { "release_id", data.Update.ReleaseId }, { "version", data.Update.Version }, { "sequence", data.Update.Sequence }
                });
            if (data.Report != null) all.Add("report", data.Report.ToJson());
            return Json.Write(all);
        }

        /// <summary>Complete or not at all: a new file under another name, flushed to the disk, then put in place.</summary>
        private void Save(string text)
        {
            string part = FilePath + "." + Protocol.Hex(Protocol.Random(8)) + ".tmp";
            try
            {
                using (FileStream file = Disk.CreateNew(part))
                {
                    byte[] bytes = Protocol.Bytes(text);
                    file.Write(bytes, 0, bytes.Length);
                    file.Flush(true);
                }
                Disk.Replace(part, FilePath);
            }
            catch
            {
                Disk.Delete(part);
                throw;
            }
        }

        /// <summary>Reads again, edits, writes: a second copy of the program may have written in the meantime.</summary>
        internal void Change(Action<StateData> edit)
        {
            lock (_mutex)
            {
                StateData memory = _data;
                if (Folder == null)
                {
                    StateData only = memory.Copy();
                    edit(only);
                    _data = only;
                    return;
                }
                FileStream held = null;
                try
                {
                    Disk.MakeFolder(Folder);
                    held = Disk.Lock(Path.Combine(Folder, "state.lock"), TimeSpan.FromSeconds(2));
                    string problem;
                    StateData disk = Read(out problem);
                    StateData data = (disk ?? memory).Copy();
                    data.InstalledSequence = Math.Max(data.InstalledSequence, memory.InstalledSequence); // never goes down
                    data.InstalledVersion = Documents.NewerVersion(data.InstalledVersion, memory.InstalledVersion); // neither does this
                    edit(data);
                    _data = data; // what the program knows is right even if the next line fails
                    string text = Write(data);
                    if (disk == null || text != Write(disk)) Save(text);
                    _error = problem;
                }
                catch (Exception e)
                {
                    if (!Disk.IsDiskError(e)) throw;
                    _error = e.GetType().Name;
                    StateData data = memory.Copy();
                    edit(data);
                    _data = data;
                }
                finally
                {
                    if (held != null) held.Dispose();
                }
            }
        }
    }
}
