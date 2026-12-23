package wardfix

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

const (
	stateFormat = "wardfix/state/v1"
	maxState    = 1024 * 1024
)

type installation struct{ ID, Token string }
type passAnswer struct{ Pass, Sig, Kid string }
type updateRecord struct {
	ReleaseID, Version string
	Sequence           int64
}
type reportRecord struct{ ReleaseID, State, Detail string }

// stateData is the content of state.json (SPEC section 13). Zero values stand for missing fields.
type stateData struct {
	Installation      *installation
	OfflinePass       *passAnswer
	LatestSeen        int64
	InstalledSequence int64
	InstalledVersion  string
	KeyChanges        []core.KeyChange // nil: missing
	Update            *updateRecord
	Report            *reportRecord
}

func (d stateData) clone() stateData {
	out := d
	if d.Installation != nil {
		v := *d.Installation
		out.Installation = &v
	}
	if d.OfflinePass != nil {
		v := *d.OfflinePass
		out.OfflinePass = &v
	}
	if d.KeyChanges != nil {
		out.KeyChanges = append([]core.KeyChange{}, d.KeyChanges...)
	}
	if d.Update != nil {
		v := *d.Update
		out.Update = &v
	}
	if d.Report != nil {
		v := *d.Report
		out.Report = &v
	}
	return out
}

// markInstalled: neither the number nor the version installed ever goes down.
func (d *stateData) markInstalled(sequence int64, version string) {
	if sequence > d.InstalledSequence {
		d.InstalledSequence = sequence
	}
	if core.IsVersion(version) {
		d.InstalledVersion = core.NewerVersion(d.InstalledVersion, version)
	}
}

func defaultStateFolder() string {
	if v := strings.TrimSpace(os.Getenv("WARDFIX_STATE_DIR")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		home = ""
	}
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("LOCALAPPDATA")
		if base == "" && home != "" {
			base = filepath.Join(home, "AppData", "Local")
		}
		if !filepath.IsAbs(base) {
			return ""
		}
		return filepath.Join(base, "Wardfix")
	case "darwin":
		if home == "" {
			return ""
		}
		return filepath.Join(home, "Library", "Application Support", "Wardfix")
	}
	base := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		base = ""
		if home != "" {
			base = filepath.Join(home, ".local", "state")
		}
	}
	if base == "" {
		return ""
	}
	return filepath.Join(base, "wardfix")
}

// patiently: on Windows a virus scanner or a second copy can hold a file for a moment.
func patiently(action func() error) error {
	var err error
	for _, pause := range []time.Duration{20, 50, 100, 200, 400, 0} {
		err = action()
		if err == nil || errors.Is(err, fs.ErrNotExist) || pause == 0 || runtime.GOOS != "windows" && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		time.Sleep(pause * time.Millisecond)
	}
	return err
}

func deleteFile(path string) { _ = patiently(func() error { return os.Remove(path) }) }

// fileLock is a lock between processes that the system gives back when the process dies.
type fileLock struct {
	f    *os.File
	held bool
}

func takeLock(path string, wait time.Duration) *fileLock {
	l := &fileLock{}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return l
	}
	l.f = f
	giveUp := time.Now().Add(wait)
	for {
		if tryLock(f) {
			l.held = true
			return l
		}
		if !time.Now().Before(giveUp) {
			return l
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (l *fileLock) release() {
	if l.f != nil {
		if l.held {
			unlock(l.f)
		}
		l.f.Close()
	}
}

var reAppID = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,64}$`)

// state is one small JSON file per product, user and computer. A problem with the disk never stops the program: then
// the values live in memory until it ends, and err says why.
type state struct {
	mu     sync.Mutex
	folder string // "": in memory only
	err    string
	appID  string
	hwid   string
	data   stateData
}

func newState(folder, appID, hwid string) *state {
	s := &state{appID: appID, hwid: hwid}
	if folder != "" && reAppID.MatchString(appID) {
		s.folder = filepath.Join(folder, appID)
	}
	if d, ok := s.read(); ok {
		s.data = d
	}
	return s
}

func (s *state) path() string { return filepath.Join(s.folder, "state.json") }

func (s *state) snapshot() stateData {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.clone()
}

func (s *state) problem() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func strings2(v any, limit int, names ...string) ([]string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(names))
	for i, n := range names {
		t, ok := m[n].(string)
		if !ok || utf8.RuneCountInString(t) > limit {
			return nil, false
		}
		out[i] = t
	}
	return out, true
}

// clean keeps only what has the right shape. The file belongs to the user, so it can contain anything.
func (s *state) clean(raw map[string]any) stateData {
	var out stateData
	if f, _ := raw["format"].(string); f != stateFormat {
		return out
	}
	if a, ok := raw["app_id"].(string); !ok || a != s.appID {
		return out
	}
	if list, ok := raw["key_changes"].([]any); ok && len(list) <= core.MaxKeyChanges && len(list) > 0 {
		kept := []core.KeyChange{}
		for _, item := range list {
			v, ok := strings2(item, 6000, "statement", "signature")
			if !ok {
				kept = nil
				break
			}
			kept = append(kept, core.KeyChange{Statement: v[0], Signature: v[1]})
		}
		if kept != nil {
			out.KeyChanges = kept
		}
	}
	if h, ok := raw["hwid"].(string); !ok || h != s.hwid {
		return out // copied from another computer: only what proves itself is of use here
	}
	if v, ok := strings2(raw["installation"], 120, "id", "token"); ok {
		out.Installation = &installation{v[0], v[1]}
	}
	if v, ok := strings2(raw["offline_pass"], 100_000, "pass", "sig", "kid"); ok {
		out.OfflinePass = &passAnswer{v[0], v[1], v[2]}
	}
	if v, ok := strings2(raw["report"], 200, "release_id", "state", "detail"); ok {
		out.Report = &reportRecord{v[0], v[1], v[2]}
	}
	if u, ok := raw["update"].(map[string]any); ok {
		if seq, ok := core.Int(u["sequence"], 1, core.MaxSequence); ok {
			if v, ok := strings2(u, 64, "release_id", "version"); ok {
				out.Update = &updateRecord{v[0], v[1], seq}
			}
		}
	}
	if n, ok := core.Int(raw["latest_seen"], 1, core.MaxTime); ok {
		out.LatestSeen = n
	}
	if n, ok := core.Int(raw["installed_sequence"], 1, core.MaxSequence); ok {
		out.InstalledSequence = n
	}
	if core.IsVersionValue(raw["installed_version"]) {
		out.InstalledVersion = raw["installed_version"].(string)
	}
	return out
}

// read gives the state on the disk; false when there is none or it is damaged (then it counts as empty).
func (s *state) read() (stateData, bool) {
	if s.folder == "" {
		return stateData{}, false
	}
	var raw []byte
	err := patiently(func() error {
		f, err := os.Open(s.path())
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, maxState+1))
		return err
	})
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.err = describe(err)
		}
		return stateData{}, false
	}
	if len(raw) > maxState {
		return stateData{}, false
	}
	m, err := core.ParseObject(raw)
	if err != nil {
		return stateData{}, false // damaged: start again
	}
	return s.clean(m), true
}

func describe(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "PermissionError"
	case errors.Is(err, fs.ErrExist):
		return "FileExistsError"
	}
	return "OSError"
}

type jsonState struct {
	Format            string              `json:"format"`
	AppID             string              `json:"app_id"`
	Hwid              string              `json:"hwid"`
	Installation      map[string]string   `json:"installation,omitempty"`
	OfflinePass       map[string]string   `json:"offline_pass,omitempty"`
	LatestSeen        int64               `json:"latest_seen,omitempty"`
	InstalledSequence int64               `json:"installed_sequence,omitempty"`
	InstalledVersion  string              `json:"installed_version,omitempty"`
	KeyChanges        []map[string]string `json:"key_changes,omitempty"`
	Update            map[string]any      `json:"update,omitempty"`
	Report            map[string]string   `json:"report,omitempty"`
}

// write: complete or not at all. A new file under another name, flushed to the disk, then put in place.
func (s *state) write(d stateData) error {
	j := jsonState{Format: stateFormat, AppID: s.appID, Hwid: s.hwid, LatestSeen: d.LatestSeen,
		InstalledSequence: d.InstalledSequence, InstalledVersion: d.InstalledVersion}
	if d.Installation != nil {
		j.Installation = map[string]string{"id": d.Installation.ID, "token": d.Installation.Token}
	}
	if d.OfflinePass != nil {
		j.OfflinePass = map[string]string{"pass": d.OfflinePass.Pass, "sig": d.OfflinePass.Sig, "kid": d.OfflinePass.Kid}
	}
	for _, k := range d.KeyChanges {
		j.KeyChanges = append(j.KeyChanges, map[string]string{"statement": k.Statement, "signature": k.Signature})
	}
	if d.Update != nil {
		j.Update = map[string]any{"release_id": d.Update.ReleaseID, "version": d.Update.Version, "sequence": d.Update.Sequence}
	}
	if d.Report != nil {
		j.Report = map[string]string{"release_id": d.Report.ReleaseID, "state": d.Report.State, "detail": d.Report.Detail}
	}
	text, err := json.MarshalIndent(j, "", " ")
	if err != nil {
		return err
	}
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	part := s.path() + "." + strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(random) + ".tmp"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(text)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = patiently(func() error { return os.Rename(part, s.path()) })
	}
	if err != nil {
		deleteFile(part)
	}
	return err
}

// change reads again, edits and writes: a second copy of the program may have written in the meantime.
func (s *state) change(edit func(*stateData)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	memory := s.data
	if s.folder == "" {
		d := memory.clone()
		edit(&d)
		s.data = d
		return
	}
	d, err := func() (stateData, error) {
		if err := os.MkdirAll(s.folder, 0o700); err != nil {
			return stateData{}, err
		}
		lock := takeLock(filepath.Join(s.folder, "state.lock"), 2*time.Second)
		defer lock.release()
		disk, ok := s.read()
		d := memory.clone()
		if ok {
			d = disk.clone()
		}
		if memory.InstalledSequence > d.InstalledSequence {
			d.InstalledSequence = memory.InstalledSequence // never goes down
		}
		d.InstalledVersion = core.NewerVersion(memory.InstalledVersion, d.InstalledVersion) // neither does this
		edit(&d)
		if !ok || !reflect.DeepEqual(d, disk) {
			if err := s.write(d); err != nil {
				return stateData{}, err
			}
		}
		return d, nil
	}()
	if err != nil {
		s.err = describe(err)
		d = memory.clone()
		edit(&d)
	} else {
		s.err = ""
	}
	s.data = d
}
