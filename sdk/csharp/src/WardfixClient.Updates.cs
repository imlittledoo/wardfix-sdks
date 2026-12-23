using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix
{
    // Updates, downloads and reports: sdk/SPEC.md, sections 7 and 10 to 12.
    public sealed partial class WardfixClient
    {
        private static readonly TimeSpan SideSessionAge = TimeSpan.FromSeconds(50); // the server ends it after 60

        // -- calls that also work without a sign-in --

        /// <summary>
        /// Uses the session of the customer if there is one, otherwise a session of its own, so that asking for an update never disturbs a
        /// sign-in and a program below the minimum version gets its update.
        /// </summary>
        private async Task<Dictionary<string, object>> OpenCall(string method, Dictionary<string, object> parameters, CancellationToken stop)
        {
            if (HasSession && !_offline)
            {
                try
                {
                    return DataOf(await OnMain(method, parameters, stop).ConfigureAwait(false));
                }
                catch (SessionExpiredException)
                {
                }
                if (await TryRenew(stop).ConfigureAwait(false))
                {
                    try
                    {
                        return DataOf(await OnMain(method, parameters, stop).ConfigureAwait(false));
                    }
                    catch (SessionExpiredException)
                    {
                    }
                }
            }
            string token = _state.Data.InstallationToken;
            var all = new Dictionary<string, object>(parameters);
            if (token != null) all.Add("installation", token);
            for (int attempt = 0; ; attempt++)
            {
                Session side = _side;
                bool fresh = side == null || side.Age.Elapsed > SideSessionAge;
                if (fresh)
                {
                    _side = null;
                    side = await Handshake(true, stop).ConfigureAwait(false);
                    _side = side;
                }
                try
                {
                    Dictionary<string, object> result = await Exchange(side, method, all, ThreeTimes, stop).ConfigureAwait(false);
                    if (token != null && Json.Text(result, "code") == "INSTALLATION_UNKNOWN")
                        _state.Change(d => d.InstallationId = d.InstallationToken = null);
                    return DataOf(result);
                }
                catch (SessionExpiredException)
                {
                    _side = null;
                    if (fresh || attempt > 0) throw;
                }
                catch (IntegrityException)
                {
                    _side = null;
                    throw;
                }
            }
        }

        /// <summary>false: the server does not let this customer in any more; updates and notices still work without a sign-in.</summary>
        private async Task<bool> TryRenew(CancellationToken stop)
        {
            if (_credentials == null) return false;
            try
            {
                await Renew(stop).ConfigureAwait(false);
                return true;
            }
            catch (AuthException)
            {
                return false; // the next check finds out as well and tells the program
            }
            catch (SessionExpiredException)
            {
                return false;
            }
        }

        // -- is there an update? --

        private struct Judgement
        {
            internal bool Current;
            internal Manifest Manifest; // null: nothing is published
        }

        /// <summary>The whole check of one release, with the clock and the numbers of this moment.</summary>
        private Judgement Judge(object offer, object changes)
        {
            StateData stored = _state.Data;
            List<KeyChange> keep;
            byte[] key = Documents.CurrentReleaseKey(_appId, _releaseKey, stored.KeyChanges, changes, out keep);
            // Stored before the release is looked at: it is often still signed with the old key.
            if (!SameChanges(keep, stored.KeyChanges)) _state.Change(d => d.KeyChanges = keep);
            var found = new Judgement();
            if (offer == null) return found;
            StateData now = _state.Data;
            found.Manifest = Documents.CheckRelease(offer, key, _appId, _platform, _channel, _version, now.InstalledSequence,
                                                    now.InstalledVersion, Math.Max(_options.Now(), SignedTime ?? 0), out found.Current);
            Manifest m = found.Manifest;
            if (found.Current && (m.Sequence > now.InstalledSequence || Documents.NewerVersion(now.InstalledVersion, m.Version) != now.InstalledVersion))
                _state.Change(d => d.MarkInstalled(m.Sequence, m.Version));
            return found;
        }

        private static bool SameChanges(List<KeyChange> a, List<KeyChange> b)
        {
            if (a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++)
                if (a[i].Statement != b[i].Statement || a[i].Signature != b[i].Signature) return false;
            return true;
        }

        private async Task<Update> LookForUpdate(string key, CancellationToken stop)
        {
            Dictionary<string, object> parameters = Fields("platform", _platform);
            parameters.Add("channel", _channel);
            if (!string.IsNullOrEmpty(key)) parameters.Add("key", key);
            Dictionary<string, object> data = await OpenCall("release.latest", parameters, stop).ConfigureAwait(false);
            SawServerTime(Json.Whole(data, "server_time", 1, Protocol.MaxTime));
            Dictionary<string, object> support = Json.Child(data, "support");
            if (support != null) _support = new SupportInfo(Json.Whole(support, "ends_at", 0, Protocol.MaxTime), Json.IsTrue(support, "ended"));
            object offer = Json.Get(data, "release"), changes;
            if (!data.TryGetValue("key_changes", out changes)) changes = new List<object>();
            Judgement found = Judge(offer, changes);
            await SendReport(stop).ConfigureAwait(false);
            return found.Manifest == null || found.Current ? null : new Update((Dictionary<string, object>)offer, found.Manifest);
        }

        // -- download --

        private async Task<string> Fetch(Update update, string folder, IProgress<DownloadProgress> progress, CancellationToken stop)
        {
            Manifest manifest = await Locked(() => Task.FromResult(Judge(update.Offer, new List<object>()).Manifest), stop).ConfigureAwait(false);
            if (!update.CanDownload) throw new UpdateException(update.DownloadRefused);
            string final = null;
            FileStream held = null;
            UpdateException problem = null;
            try
            {
                OnDisk(() =>
                {
                    folder = Path.GetFullPath(!string.IsNullOrEmpty(folder) ? folder
                        : _state.Folder != null ? Path.Combine(_state.Folder, "downloads")
                        : Path.Combine(Path.GetTempPath(), "wardfix-" + Protocol.Hex(Protocol.Random(8))));
                    final = Path.Combine(folder, manifest.DiskName, manifest.FileName);
                    Disk.MakeFolder(folder);
                });
                held = Disk.Lock(Path.Combine(folder, "wardfix-download.lock"), TimeSpan.Zero);
                if (held == null) throw new UpdateException("DOWNLOAD_BUSY");
                if (Disk.FileProblem(final, manifest.Size, manifest.Sha256, stop) != null)
                {
                    Disk.Delete(final);
                    string part = Path.Combine(folder, manifest.DiskName + ".part");
                    await Bring(update, manifest, part, progress, stop).ConfigureAwait(false);
                    OnDisk(() =>
                    {
                        Disk.MakeFolder(Path.GetDirectoryName(final));
                        Disk.Replace(part, final);
                    });
                }
                Tidy(folder, manifest.DiskName);
            }
            catch (UpdateException e)
            {
                problem = e;
            }
            finally
            {
                if (held != null) held.Dispose();
            }
            if (problem != null)
            {
                if (problem.Code == "WRONG_SIZE" || problem.Code == "WRONG_HASH")
                    await Tell(update, null, "failed", problem.Code, stop).ConfigureAwait(false);
                ExceptionDispatchInfo.Capture(problem).Throw();
            }
            var pending = new PendingUpdate { ReleaseId = update.Id, Version = manifest.Version, Sequence = manifest.Sequence };
            await Tell(update, pending, "downloaded", "", stop).ConfigureAwait(false);
            return final;
        }

        /// <summary>Stores and reports how a download ended. Being cancelled in here changes nothing about the result.</summary>
        private async Task Tell(Update update, PendingUpdate pending, string state, string detail, CancellationToken stop)
        {
            try
            {
                await Locked(() =>
                {
                    if (pending != null) _state.Change(d => d.Update = pending);
                    return StoreAndSendReport(update.Id, state, detail, stop);
                }, stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (NetworkException)
            {
                // the client was closed while this waited
            }
        }

        /// <summary>Turns a mistake of the disk into DISK_FULL or CANNOT_WRITE.</summary>
        private static void OnDisk(Action work)
        {
            try
            {
                work();
            }
            catch (Exception e)
            {
                if (!Disk.IsDiskError(e)) throw;
                throw new UpdateException(Disk.IsFull(e) ? "DISK_FULL" : "CANNOT_WRITE");
            }
        }

        /// <summary>Brings the piece to the signed size and content, or throws and leaves at most a piece that can be continued.</summary>
        private async Task Bring(Update update, Manifest manifest, string part, IProgress<DownloadProgress> progress, CancellationToken stop)
        {
            bool renewed = false;
            while (true)
            {
                long have = Disk.Size(part);
                if (have > manifest.Size || Disk.IsLink(part))
                {
                    Disk.Delete(part);
                    have = 0;
                }
                bool ended = false;
                if (have < manifest.Size)
                {
                    try
                    {
                        await Stream(update, manifest, part, have, progress, stop).ConfigureAwait(false);
                    }
                    catch (UpdateException e)
                    {
                        if (e.Code == "WRONG_SIZE" || e.Code == "DISK_FULL") Disk.Delete(part);
                        if (e.Code != "LINK_EXPIRED" || renewed) throw;
                        ended = true;
                    }
                }
                if (ended)
                {
                    renewed = true;
                    Update fresh = await Locked(() => LookForUpdate(null, stop), stop).ConfigureAwait(false);
                    if (fresh == null || fresh.Sha256 != manifest.Sha256 || fresh.Size != manifest.Size || !fresh.CanDownload)
                        throw new UpdateException("LINK_EXPIRED");
                    update.Offer = fresh.Offer;
                    continue;
                }
                string problem = Disk.FileProblem(part, manifest.Size, manifest.Sha256, stop);
                if (problem == null) return;
                Disk.Delete(part);
                if (have == 0) throw new UpdateException(problem);
                // The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
            }
        }

        private async Task<Http.Download> OpenDownload(Update update, long have, CancellationToken stop)
        {
            bool own;
            string url = Documents.DownloadAddress(_server, Json.Get(Json.Child(update.Offer, "download"), "url"), out own);
            for (int moved = 0; ; moved++)
            {
                Http.Download answer = await _http.Get(url, have, _options.Limits.Stall, stop).ConfigureAwait(false);
                int status = answer.Status;
                if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) return answer;
                string target = answer.Header("Location");
                answer.Dispose();
                if (own || moved >= 5) throw new UpdateException("BAD_LINK"); // the license server sends the file itself
                url = NextAddress(url, target);
            }
        }

        /// <summary>Other servers may send us on, also to another host. No secret goes along, and the signature decides about the file.</summary>
        private string NextAddress(string from, string target)
        {
            Uri next;
            if (target.Length == 0 || target.Length > 4096) throw new UpdateException("BAD_LINK");
            foreach (char c in target)
                if (c <= ' ' || c > '~' || c == '\\') throw new UpdateException("BAD_LINK");
            if (target.IndexOf("://", StringComparison.Ordinal) < 0)
            {
                if (!Uri.TryCreate(new Uri(from), target, out next)) throw new UpdateException("BAD_LINK");
                target = next.AbsoluteUri;
            }
            Documents.CheckExternalAddress(_server, target);
            return target;
        }

        private async Task Stream(Update update, Manifest manifest, string part, long have, IProgress<DownloadProgress> progress,
                                  CancellationToken stop)
        {
            long size = manifest.Size;
            Limits limits = _options.Limits;
            using (Http.Download answer = await OpenDownload(update, have, stop).ConfigureAwait(false))
            {
                int status = answer.Status;
                if (status == 206)
                {
                    if (have == 0 || !IsRest(answer.Header("Content-Range"), have, size))
                    {
                        Disk.Delete(part);
                        throw new NetworkException("the server sent another part of the file");
                    }
                }
                else if (status == 200) have = 0;
                else if (status == 416)
                {
                    Disk.Delete(part);
                    throw new NetworkException("the download cannot be continued; try again");
                }
                else if (status == 404 || status == 410) throw new UpdateException("LINK_EXPIRED");
                else if (status == 429)
                {
                    long wait = Math.Min(Http.Number(answer.Header("Retry-After")) ?? 0, int.MaxValue);
                    throw new RateLimitedException("RATE_LIMITED", "Too many downloads. Try again later.", TimeSpan.FromSeconds(wait));
                }
                else throw new NetworkException("the download failed with HTTP " + status);

                if (answer.Length != null && answer.Length != size - have) throw new UpdateException("WRONG_SIZE");
                long? free = limits.FreeSpace(Path.GetDirectoryName(part));
                if (free < size - have) throw new UpdateException("DISK_FULL");

                FileStream file = null;
                OnDisk(() =>
                {
                    if (have == 0)
                    {
                        Disk.Delete(part);
                        file = Disk.CreateNew(part);
                        return;
                    }
                    file = new FileStream(part, FileMode.Open, FileAccess.Write, FileShare.Read);
                    if (file.Length == have) file.Seek(have, SeekOrigin.Begin);
                    else throw new IOException();
                });
                using (file)
                {
                    TimeSpan allowed = limits.SlowGrace + TimeSpan.FromSeconds((size - have) / limits.BytesPerSecond);
                    var watch = System.Diagnostics.Stopwatch.StartNew();
                    var block = new byte[1 << 16];
                    long told = -1000;
                    int n;
                    while ((n = await answer.Read(block, stop).ConfigureAwait(false)) > 0)
                    {
                        have += n;
                        if (have > size) throw new UpdateException("WRONG_SIZE");
                        OnDisk(() => file.Write(block, 0, n));
                        if (progress != null && (have == size || watch.ElapsedMilliseconds - told >= 100))
                        {
                            told = watch.ElapsedMilliseconds;
                            progress.Report(new DownloadProgress(have, size));
                        }
                        if (watch.Elapsed > allowed) throw new UpdateException("DOWNLOAD_TOO_SLOW");
                    }
                    OnDisk(() => limits.Flush(file));
                }
            }
            if (have < size) throw new NetworkException("the download was cut short");
        }

        /// <summary>"bytes 100-199/200" for a start of 100 and a size of 200, and nothing else.</summary>
        private static bool IsRest(string range, long start, long size)
        {
            System.Globalization.CultureInfo plain = System.Globalization.CultureInfo.InvariantCulture;
            return range == "bytes " + start.ToString(plain) + "-" + (size - 1).ToString(plain) + "/" + size.ToString(plain);
        }

        /// <summary>Removes what earlier updates left behind: only names this SDK makes.</summary>
        private static void Tidy(string folder, string keep)
        {
            try
            {
                foreach (string path in Directory.GetFileSystemEntries(folder))
                {
                    string name = Path.GetFileName(path);
                    bool piece = name.EndsWith(".part", StringComparison.Ordinal);
                    string stem = piece ? name.Substring(0, name.Length - 5) : name;
                    int dash = stem.IndexOf('-');
                    if (stem == keep || dash < 1 || dash > 10 || Http.Number(stem.Substring(0, dash)) == null
                        || !Documents.IsLowerHex(stem.Substring(dash + 1), 16))
                        continue;
                    if (piece) Disk.Delete(path);
                    else if (Directory.Exists(path)) Directory.Delete(path, true);
                }
            }
            catch (Exception e)
            {
                if (!Disk.IsDiskError(e)) throw; // something is in use: the next update tries again
            }
        }

        // -- reports --

        /// <summary>The version that was downloaded is the one that runs now: the installation worked.</summary>
        private void NoticeInstalledUpdate()
        {
            PendingUpdate update = _state.Data.Update;
            if (update == null || update.Version != _version) return;
            _state.Change(d =>
            {
                d.MarkInstalled(update.Sequence, update.Version);
                d.Report = new Report { ReleaseId = update.ReleaseId, State = "installed", Detail = "" };
                d.Update = null;
            });
        }

        private Task<bool> StoreAndSendReport(string releaseId, string state, string detail, CancellationToken stop)
        {
            var report = new Report { ReleaseId = releaseId, State = state, Detail = Cut(detail, 200) };
            _state.Change(d => d.Report = report);
            return SendReport(stop);
        }

        /// <summary>Delivers the waiting report. A lost report never stops an update or a sign-in: false, and it is tried again later.</summary>
        private async Task<bool> SendReport(CancellationToken stop)
        {
            Report report = _state.Data.Report;
            if (report == null) return true;
            try
            {
                await OpenCall("update.result", report.ToJson(), stop).ConfigureAwait(false);
            }
            catch (AuthException e)
            {
                if (NoVerdict.Contains(e.Code) || e.Code == "RATE_LIMITED" || e.Code == "BLOCKED" || e.Code == "MAINTENANCE"
                    || e.Code == "INSTALLATION_UNKNOWN")
                    return false;
            }
            catch (WardfixException)
            {
                return false;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            _state.Change(d =>
            {
                if (report.Same(d.Report)) d.Report = null;
            });
            return true;
        }
    }
}
