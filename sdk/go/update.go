package wardfix

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

// openCall is a call that works before a sign-in too. It uses the signed-in session if there is one, otherwise a side
// session of its own, so that asking for an update never disturbs a sign-in.
func (c *Client) openCall(method string, params map[string]any) (map[string]any, error) {
	if c.sess != nil && c.user != nil && !c.offline {
		data, err := dataOf(c.rpcOnce(method, params, 0))
		if err == nil || !isSessionExpired(err) {
			return data, err
		}
		// the next check signs in again; this call goes on without
	}
	if inst := c.state.snapshot().Installation; inst != nil && inst.Token != "" {
		p := map[string]any{"installation": inst.Token}
		for k, v := range params {
			p[k] = v
		}
		params = p
	}
	var result map[string]any
	for _, fresh := range []bool{false, true} {
		if fresh || c.side == nil || time.Since(c.side.opened) > 50*time.Second { // it lives for 60 s
			c.side = nil
			s, err := c.handshake(true)
			if err != nil {
				return nil, err
			}
			c.side = s
		}
		r, err := c.exchange(c.side, method, params, 0)
		if err == nil {
			result = r
			break
		}
		if isSessionExpired(err) || isIntegrity(err) {
			c.side = nil
			if fresh || isIntegrity(err) {
				return nil, err
			}
			continue
		}
		return nil, err
	}
	if result["code"] == "INSTALLATION_UNKNOWN" {
		c.state.change(func(d *stateData) { d.Installation = nil })
	}
	return dataOf(result, nil)
}

func sameChanges(a, b []core.KeyChange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// judge is the whole check of one release, with the clock and the numbers of this moment.
func (c *Client) judge(offer any, changes any) (string, *core.Manifest, error) {
	known := c.state.snapshot().KeyChanges
	current, keep, err := core.CurrentReleaseKey(c.appID, c.releaseKey, known, changes)
	if err != nil {
		return "", nil, newUpdateError(err.(*core.UpdateError).Code)
	}
	if !sameChanges(keep, known) { // kept before the release is looked at: it is often still signed with the old key
		if len(keep) == 0 {
			keep = nil
		}
		c.state.change(func(d *stateData) { d.KeyChanges = keep })
	}
	if offer == nil {
		return "none", nil, nil
	}
	d := c.state.snapshot()
	result, m, err := core.CheckRelease(offer, core.ReleaseCheck{ReleaseKey: current, AppID: c.appID, Platform: c.platform,
		Channel: c.channel, Version: c.version, InstalledVersion: d.InstalledVersion, HighestInstalled: d.InstalledSequence,
		Now: max(core.Now(), c.serverTime)})
	if err != nil {
		return "", nil, newUpdateError(err.(*core.UpdateError).Code)
	}
	if result == "current" {
		c.rememberInstalled(m.Sequence, m.Version)
	}
	return result, m, nil
}

func (c *Client) rememberInstalled(sequence int64, version string) {
	d := c.state.snapshot()
	if sequence > d.InstalledSequence || core.NewerVersion(d.InstalledVersion, version) != d.InstalledVersion {
		c.state.change(func(d *stateData) { d.markInstalled(sequence, version) })
	}
}

// CheckUpdate is the newest release for this computer if it is newer than this program, otherwise nil. It works
// without a sign-in. key is a license key somebody typed in ("" for none); it opens the download on a computer that
// never signed in. An *UpdateError means the update cannot be trusted. That is not "no update": show it, because
// somebody may be holding a fix back.
func (c *Client) CheckUpdate(key string) (u *Update, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	params := map[string]any{"platform": c.platform, "channel": c.channel}
	if key != "" {
		params["key"] = key
	}
	data, err := c.openCall("release.latest", params)
	if err != nil {
		return nil, err
	}
	c.sawServerTime(data["server_time"])
	if s, ok := data["support"].(map[string]any); ok {
		var ends *int64
		if n, ok := core.Int(s["ends_at"], 0, core.MaxTime); ok {
			ends = &n
		}
		c.support = &SupportInfo{ends, s["ended"] == true}
	}
	offer := data["release"]
	changes, has := data["key_changes"]
	if !has {
		changes = []any{}
	}
	result, m, err := c.judge(offer, changes)
	if err != nil {
		return nil, err
	}
	if held := c.heldFix; held != nil && result != "current" {
		o, isObj := offer.(map[string]any)
		if !(isObj && core.Truthy(o["download"])) {
			// The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
			r2, m2, err := c.judge(held, changes)
			if err != nil {
				return nil, err
			}
			if r2 == "update" {
				offer, result, m = held, r2, m2
			}
		}
	}
	c.sendReport()
	if result != "update" {
		return nil, nil
	}
	return asUpdate(offer.(map[string]any), m), nil
}

// plain is text to show: no control or direction characters, whatever the server sends.
func plain(v any) string {
	s, _ := v.(string)
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n':
			return r
		case r <= 0x1F, r >= 0x7F && r <= 0x9F, r == 0x61C, r == 0x200E, r == 0x200F, r >= 0x2028 && r <= 0x202E,
			r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

func asUpdate(offer map[string]any, m *core.Manifest) *Update {
	refused := ""
	if _, ok := offer["download"].(map[string]any); !ok {
		refused = "LOGIN_REQUIRED"
		if offer["download_refused"] == "LICENSE_EXPIRED" {
			refused = "LICENSE_EXPIRED"
		}
	}
	id, _ := offer["id"].(string)
	var published *int64
	if n, ok := core.Int(offer["published_at"], 0, core.MaxTime); ok {
		published = &n
	}
	return &Update{ID: id, Version: m.Version, Sequence: m.Sequence, Channel: m.Channel, Security: m.Security,
		FileName: m.FileName, Size: m.Size, Sha256: m.Sha256, ExpiresAt: m.ExpiresAt, Notes: plain(offer["notes"]),
		PublishedAt: published, DownloadRefused: refused, offer: offer}
}

// --- download -----------------------------------------------------------------------------------------------

// progressStop carries an error of the program's progress function through the download.
type progressStop struct{ err error }

func (p *progressStop) Error() string { return "stopped by the program" }

// DownloadUpdate fetches the file, checks size and SHA-256 and returns its path. It never runs, installs or unpacks
// anything. It blocks until the file is there, so call it from a goroutine of its own. An interrupted download goes on
// where it stopped, if the server can do that. progress(done, total) is called now and then; an error from it stops the
// download (the piece stays) and is returned. The file gets a folder of its own under folder (default: "downloads"
// next to the state file).
func (c *Client) DownloadUpdate(update *Update, folder string, progress func(done, total int64) error) (path string, err error) {
	defer guard(&err)
	if update == nil {
		return "", &SDKError{"no update"}
	}
	c.lock()
	_, m, err := c.judge(update.offer, []any{})
	c.unlock()
	if err != nil {
		return "", err
	}
	if m == nil {
		return "", newUpdateError("BAD_RELEASE")
	}
	if update.DownloadRefused != "" {
		return "", newUpdateError(update.DownloadRefused)
	}
	if folder == "" {
		if c.state.folder != "" {
			folder = filepath.Join(c.state.folder, "downloads")
		} else if folder, err = os.MkdirTemp("", "wardfix-"); err != nil {
			return "", newUpdateError("CANNOT_WRITE")
		}
	}
	if folder, err = filepath.Abs(folder); err != nil {
		return "", newUpdateError("CANNOT_WRITE")
	}
	name := strconv.FormatInt(m.Sequence, 10) + "-" + m.Sha256[:16]
	final, part := filepath.Join(folder, name, m.FileName), filepath.Join(folder, name+".part")
	err = func() error {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return err
		}
		lock := takeLock(filepath.Join(folder, "wardfix-download.lock"), 0)
		defer lock.release()
		if !lock.held {
			return newUpdateError("DOWNLOAD_BUSY")
		}
		if core.FileProblem(final, m.Size, m.Sha256) != "" {
			deleteFile(final)
			if err := c.fetch(update, m, part, progress); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
				return err
			}
			if err := patiently(func() error { return os.Rename(part, final) }); err != nil {
				return err
			}
		}
		tidy(folder, name)
		return nil
	}()
	if err != nil {
		var stop *progressStop
		var ue *UpdateError
		switch {
		case errors.As(err, &stop):
			return "", stop.err
		case errors.As(err, &ue):
			if ue.Code == "WRONG_SIZE" || ue.Code == "WRONG_HASH" {
				c.lock()
				c.report(update.ID, "failed", ue.Code)
				c.unlock()
			}
			return "", err
		case isOurs(err):
			return "", err
		}
		return "", newUpdateError(diskProblem(err))
	}
	c.lock()
	defer c.unlock()
	c.state.change(func(d *stateData) { d.Update = &updateRecord{update.ID, m.Version, m.Sequence} })
	c.report(update.ID, "downloaded", "")
	return final, nil
}

func diskProblem(err error) string {
	if diskFull(err) {
		return "DISK_FULL"
	}
	return "CANNOT_WRITE"
}

var reLeftOver = regexp.MustCompile(`^[0-9]{1,10}-[0-9a-f]{16}(\.part)?$`)

// tidy removes what earlier updates left behind: only names this SDK makes.
func tidy(folder, keep string) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return
	}
	for _, e := range entries {
		n := e.Name()
		if reLeftOver.MatchString(n) && strings.Replace(n, ".part", "", 1) != keep {
			p := filepath.Join(folder, n)
			if strings.HasSuffix(n, ".part") {
				deleteFile(p)
			} else {
				_ = os.RemoveAll(p)
			}
		}
	}
}

func fileSize(path string) int64 {
	st, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// fetch brings part to the signed size and content, or fails and leaves at most a piece that can be continued.
func (c *Client) fetch(update *Update, m *core.Manifest, part string, progress func(int64, int64) error) error {
	refreshed := false
	for {
		have := fileSize(part)
		if have > m.Size {
			deleteFile(part)
			have = 0
		}
		if have < m.Size {
			if err := c.stream(update.offer, m, part, have, progress); err != nil {
				var ue *UpdateError
				if !errors.As(err, &ue) || ue.Code != "LINK_EXPIRED" || refreshed {
					return err
				}
				refreshed = true
				if err := c.refreshLink(update, m); err != nil {
					return err
				}
				continue
			}
		}
		problem := core.FileProblem(part, m.Size, m.Sha256)
		if problem == "" {
			return nil
		}
		deleteFile(part)
		if have == 0 {
			return newUpdateError(problem)
		}
		// The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
	}
}

func (c *Client) refreshLink(update *Update, m *core.Manifest) error {
	fresh, err := c.CheckUpdate("")
	if err != nil {
		return err
	}
	if fresh == nil || fresh.Sha256 != m.Sha256 || !fresh.CanDownload() {
		return newUpdateError("LINK_EXPIRED")
	}
	update.offer = fresh.offer
	return nil
}

// watchdog cancels a download when it brings nothing for too long.
type watchdog struct {
	timer *time.Timer
	wait  time.Duration
}

func (w *watchdog) feed() { w.timer.Reset(w.wait) }
func (w *watchdog) stop() { w.timer.Stop() }

func (c *Client) openDownload(ctx context.Context, offer map[string]any, have int64) (*http.Response, error) {
	var link any
	if d, ok := offer["download"].(map[string]any); ok {
		link = d["url"]
	}
	address, own, err := core.DownloadAddress(c.server, link)
	if err != nil {
		return nil, newUpdateError("BAD_LINK")
	}
	for range 6 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, newUpdateError("BAD_LINK")
		}
		req.Header.Set("Accept-Encoding", "identity")
		if have > 0 {
			req.Header.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
		}
		resp, err := c.fileClient.Do(req)
		if err != nil {
			return nil, netError(err)
		}
		switch resp.StatusCode {
		case 301, 302, 303, 307, 308:
		default:
			return resp, nil
		}
		location := resp.Header.Get("Location")
		resp.Body.Close()
		if own {
			return nil, newUpdateError("BAD_LINK") // the license server sends the file itself
		}
		// Other servers may send us on, also to another host: no secret goes along, and the signature decides.
		base, err1 := url.Parse(address)
		next, err2 := url.Parse(location)
		if err1 != nil || err2 != nil {
			return nil, newUpdateError("BAD_LINK")
		}
		if address, err = core.ExternalAddress(c.server, base.ResolveReference(next).String()); err != nil {
			return nil, newUpdateError("BAD_LINK")
		}
	}
	return nil, newUpdateError("BAD_LINK")
}

var (
	reRange = regexp.MustCompile(`^bytes ([0-9]{1,18})-[0-9]{1,18}/([0-9]{1,18})$`)
	reWait  = regexp.MustCompile(`^[0-9]{1,9}$`)
)

func (c *Client) stream(offer map[string]any, m *core.Manifest, part string, have int64, progress func(int64, int64) error) (err error) {
	size := m.Size
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Until the answer begins: the limit of a whole call, plus the time a download may bring nothing.
	dog := &watchdog{time.AfterFunc(3*c.timeout+stall, cancel), stall}
	defer dog.stop()
	resp, err := c.openDownload(ctx, offer, have)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dog.feed()
	switch status := resp.StatusCode; status {
	case 206:
		span := reRange.FindStringSubmatch(resp.Header.Get("Content-Range"))
		if have == 0 || span == nil || span[1] != strconv.FormatInt(have, 10) || span[2] != strconv.FormatInt(size, 10) {
			deleteFile(part)
			return &NetworkError{Message: "the server sent another part of the file"}
		}
	case 200:
		have = 0
	case 416:
		deleteFile(part)
		return &NetworkError{Message: "the download cannot be continued; try again"}
	case 404, 410:
		return newUpdateError("LINK_EXPIRED")
	case 429:
		var wait int64
		if w := resp.Header.Get("Retry-After"); reWait.MatchString(w) {
			wait, _ = strconv.ParseInt(w, 10, 64)
		}
		return &RateLimitedError{AuthError{Code: "RATE_LIMITED", Message: "Too many downloads. Try again later.",
			Data: map[string]any{"retry_after": wait}}, wait}
	default:
		return httpStatus("download", status)
	}
	if resp.ContentLength >= 0 && have+resp.ContentLength != size {
		deleteFile(part)
		return newUpdateError("WRONG_SIZE")
	}
	if free := freeSpace(filepath.Dir(part)); free >= 0 && free < size-have {
		return newUpdateError("DISK_FULL")
	}
	if have == 0 {
		deleteFile(part)
	}
	flags := os.O_WRONLY | os.O_APPEND
	if have == 0 {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil && diskFull(err) {
			deleteFile(part)
		}
	}()
	giveUp := time.Now().Add(10*time.Minute + time.Duration(float64(size-have)/slowest*float64(time.Second)))
	buf := make([]byte, block)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			dog.feed()
			have += int64(n)
			if have > size {
				break
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				return werr
			}
			if progress != nil {
				if perr := progress(have, size); perr != nil {
					f.Close()
					return &progressStop{perr}
				}
			}
			if time.Now().After(giveUp) {
				f.Close()
				return newUpdateError("DOWNLOAD_TOO_SLOW")
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			return netError(rerr)
		}
	}
	if serr := f.Sync(); serr != nil {
		f.Close()
		return serr
	}
	if cerr := f.Close(); cerr != nil {
		return cerr
	}
	if have > size {
		deleteFile(part)
		return newUpdateError("WRONG_SIZE")
	}
	if have < size {
		return &NetworkError{Message: "the download was cut short"}
	}
	return nil
}

// VerifyFile checks a downloaded file again; call it right before you start the installer. An *UpdateError says it is
// not the signed one.
func (c *Client) VerifyFile(path string, update *Update) (err error) {
	defer guard(&err)
	if update == nil {
		return &SDKError{"no update"}
	}
	c.lock()
	_, m, err := c.judge(update.offer, []any{})
	c.unlock()
	if err != nil {
		return err
	}
	if m == nil {
		return newUpdateError("BAD_RELEASE")
	}
	if p := core.FileProblem(path, m.Size, m.Sha256); p != "" {
		return newUpdateError(p)
	}
	return nil
}

// --- reports and notices ----------------------------------------------------------------------------------------

// ReportUpdate tells the company what became of an update: "downloaded", "installed" or "failed". DownloadUpdate
// reports "downloaded" itself, and the new version reports "installed" at its start. detail is a short text without
// personal data. false: not delivered yet; the SDK tries again at the next contact.
func (c *Client) ReportUpdate(update *Update, state, detail string) (delivered bool, err error) {
	defer guard(&err)
	if state != "downloaded" && state != "installed" && state != "failed" {
		return false, &SDKError{"state must be downloaded, installed or failed"}
	}
	if update == nil {
		return false, &SDKError{"no update"}
	}
	c.lock()
	defer c.unlock()
	if state == "installed" {
		c.rememberInstalled(update.Sequence, update.Version)
		c.state.change(func(d *stateData) { d.Update = nil })
	}
	return c.report(update.ID, state, detail), nil
}

func (c *Client) report(releaseID, state, detail string) bool {
	r := reportRecord{releaseID, state, cut(detail, 200)}
	c.state.change(func(d *stateData) { d.Report = &r })
	return c.sendReport()
}

// sendReport delivers the waiting report. A lost report never stops an update or a sign-in.
func (c *Client) sendReport() (delivered bool) {
	defer func() {
		if recover() != nil {
			delivered = false
		}
	}()
	r := c.state.snapshot().Report
	if r == nil {
		return true
	}
	_, err := c.openCall("update.result", map[string]any{"release_id": r.ReleaseID, "state": r.State, "detail": r.Detail})
	if err != nil {
		a, isAuth := AsAuthError(err)
		if !isAuth || reportRetry[a.Code] {
			return false
		}
	}
	sent := *r
	c.state.change(func(d *stateData) {
		if d.Report != nil && *d.Report == sent {
			d.Report = nil
		}
	})
	return true
}

// noticeInstalledUpdate: the version that was downloaded is the one that runs now, so the installation worked.
func (c *Client) noticeInstalledUpdate() {
	u := c.state.snapshot().Update
	if u != nil && u.Version == c.version {
		rec := *u
		c.state.change(func(d *stateData) {
			d.markInstalled(rec.Sequence, rec.Version)
			d.Report = &reportRecord{rec.ReleaseID, "installed", ""}
			d.Update = nil
		})
	}
}

// Notices are the security notices for this installation, oldest first. Show each one as plain text (never as HTML),
// then call NoticeShown.
func (c *Client) Notices(language string) (out []Notice, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	if language == "" {
		language = "en"
	}
	data, err := c.openCall("notice.list", map[string]any{"language": cut(language, 16)})
	if err != nil {
		return nil, err
	}
	list, _ := data["notices"].([]any)
	out = []Notice{}
	for _, item := range list {
		n, ok := item.(map[string]any)
		if !ok || !core.IsID(n["id"]) {
			continue
		}
		created, _ := core.Int(n["created_at"], 0, core.MaxTime)
		versions := []string{}
		if vs, ok := n["versions"].([]any); ok {
			for _, v := range vs {
				versions = append(versions, plain(v))
			}
		}
		out = append(out, Notice{ID: n["id"].(string), CreatedAt: created, Severity: plain(n["severity"]),
			Exploited: n["exploited"] == true, Subject: plain(n["subject"]), Body: plain(n["body"]), Versions: versions,
			FixedIn: plain(n["fixed_in"]), ReleaseID: plain(n["release_id"])})
	}
	return out, nil
}

// NoticeShown tells the server that the person has seen this notice.
func (c *Client) NoticeShown(n Notice) (err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	if _, err := c.openCall("notice.shown", map[string]any{"id": n.ID}); err != nil {
		return err
	}
	if c.noticesWaiting > 0 {
		c.noticesWaiting--
	}
	return nil
}
