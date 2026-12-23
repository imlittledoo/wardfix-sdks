package wardfix

// Own tests: what needs the inside of the SDK (SPEC "[own test]"). Everything else is checked by the vectors and by
// sdk/conformance/run.py against a real server.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

const testApp = "bbbbbbbbbbbbbbbbbbbbbbbbbb"

func testConfig(server string, releaseKey []byte) Config {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	c := Config{ServerURL: server, OwnerID: "aaaaaaaaaaaaaaaaaaaaaaaaaa", AppID: testApp, Protocol: 1,
		PublicKeys: []PublicKey{{"k1", core.B64u(pub)}}}
	if releaseKey != nil {
		c.ReleasePublicKey = core.B64u(releaseKey)
	}
	return c
}

func testClient(t *testing.T, server string, releaseKey []byte) *Client {
	t.Helper()
	c, err := New(testConfig(server, releaseKey), Options{Version: "1.0.0", StateDir: t.TempDir(), Fingerprint: []byte("test"),
		Platform: "windows-x64", Timeout: time.Second, HeartbeatInterval: HeartbeatNone, NoClientHash: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWrongSettingsAreRefusedAtTheStart(t *testing.T) {
	for _, version := range []string{"", "1.0 beta", "1.0.0\n", strings.Repeat("1", 33), "1.0/2"} {
		_, err := New(testConfig("https://license.example.com", nil), Options{Version: version, InMemory: true, Fingerprint: []byte("x")})
		var s *SDKError
		if !errors.As(err, &s) {
			t.Errorf("version %q: expected SDKError, got %v", version, err)
		}
	}
	for _, address := range []string{"http://license.example.com", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "license"} {
		_, err := New(testConfig(address, nil), Options{Version: "1.0.0", InMemory: true, Fingerprint: []byte("x")})
		var s *SDKError
		if !errors.As(err, &s) {
			t.Errorf("%s: expected SDKError, got %v", address, err)
		}
	}
	if _, err := New(testConfig("http://127.0.0.1:1", nil), Options{Version: "1.0.0", InMemory: true, Fingerprint: []byte("x")}); err != nil {
		t.Errorf("http on this computer: %v", err)
	}
}

func TestAnAnswerShorterThanItsLengthIsANetworkError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, _ := w.(http.Hijacker).Hijack()
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
		buf.Flush()
		conn.Close()
	}))
	defer server.Close()
	c := testClient(t, server.URL, nil)
	_, err := c.post("/api/v1/init", []byte("{}"), "application/json", smallAnswer, 0)
	var n *NetworkError
	if !errors.As(err, &n) {
		t.Fatalf("expected NetworkError, got %v", err)
	}
}

func TestNoSecretInErrors(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	address := "http://" + l.Addr().String()
	l.Close() // nobody answers there
	c := testClient(t, address, nil)
	key := "SECRET-LICENSE-KEY-0123456789"
	_, err := c.License(key)
	var n *NetworkError
	if !errors.As(err, &n) || n.Offline != "no_pass" {
		t.Fatalf("expected NetworkError with no_pass, got %v", err)
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", c), fmt.Sprint(c)} {
		if strings.Contains(text, key) || strings.Contains(text, l.Addr().String()) {
			t.Errorf("a secret or an address in %q", text)
		}
	}
}

// signedUpdate is an update whose manifest is signed with releasePriv, with a download link on the license server.
func signedUpdate(t *testing.T, releasePriv ed25519.PrivateKey, content []byte) *Update {
	t.Helper()
	pub := releasePriv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(content)
	manifest, _ := json.Marshal(map[string]any{"type": "wardfix/release/v1", "app_id": testApp, "key_id": core.KeyID(pub),
		"version": "1.0.1", "sequence": 7, "channel": "stable", "platform": "windows-x64", "file_name": "setup.exe",
		"size": len(content), "sha256": hex.EncodeToString(sum[:]), "security": true, "created_at": 1,
		"expires_at": time.Now().Unix() + 3600})
	sig := ed25519.Sign(releasePriv, core.SignedMessage("release", manifest))
	offer := map[string]any{"id": "r1", "version": "1.0.1", "manifest": core.B64u(manifest), "signature": core.B64u(sig),
		"key_id": core.KeyID(pub), "download": map[string]any{"url": "/api/v1/download/SECRET-LINK"}}
	_, m, err := core.CheckRelease(offer, core.ReleaseCheck{ReleaseKey: pub, AppID: testApp, Platform: "windows-x64",
		Channel: "stable", Version: "1.0.0", HighestInstalled: 0, Now: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return asUpdate(offer, m)
}

func TestASecondDownloadAtTheSameTimeIsRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := testClient(t, "http://127.0.0.1:1", pub)
	update := signedUpdate(t, priv, []byte("content"))
	folder := t.TempDir()
	held := takeLock(filepath.Join(folder, "wardfix-download.lock"), 0)
	if !held.held {
		t.Fatal("could not take the lock")
	}
	_, err := c.DownloadUpdate(update, folder, nil)
	held.release()
	var u *UpdateError
	if !errors.As(err, &u) || u.Code != "DOWNLOAD_BUSY" {
		t.Fatalf("expected DOWNLOAD_BUSY, got %v", err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", *update, *update, *update), "SECRET-LINK") {
		t.Error("the download link shows in the text of an update")
	}
}

func TestADownloadThatGetsTooMuchIsRefusedAndDeleted(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("content and more")) // no Content-Length known in advance: chunked
		w.(http.Flusher).Flush()
	}))
	defer server.Close()
	c := testClient(t, server.URL, pub)
	update := signedUpdate(t, priv, []byte("content"))
	folder := t.TempDir()
	_, err := c.DownloadUpdate(update, folder, nil)
	var u *UpdateError
	if !errors.As(err, &u) || u.Code != "WRONG_SIZE" {
		t.Fatalf("expected WRONG_SIZE, got %v", err)
	}
	entries, _ := os.ReadDir(folder)
	for _, e := range entries {
		if e.Name() != "wardfix-download.lock" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	// and the right file is accepted
	update = signedUpdate(t, priv, []byte("content and more"))
	path, err := c.DownloadUpdate(update, folder, nil)
	if err != nil || filepath.Base(path) != "setup.exe" {
		t.Fatalf("download: %v %s", err, path)
	}
	if err := c.VerifyFile(path, update); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("content and mord"), 0o600)
	if err := c.VerifyFile(path, update); err == nil || codeOf(err) != "WRONG_HASH" {
		t.Fatalf("expected WRONG_HASH, got %v", err)
	}
}

func TestCloseWaitsOnlyAFewSeconds(t *testing.T) {
	c := testClient(t, "http://127.0.0.1:1", nil)
	c.lock() // a call that hangs
	started := time.Now()
	c.Close()
	if d := time.Since(started); d > 6*time.Second {
		t.Fatalf("Close waited %v", d)
	}
	c.unlock()
}

func TestTheInstalledNumberNeverGoesDown(t *testing.T) {
	dir := t.TempDir()
	first := newState(dir, testApp, "h")
	first.change(func(d *stateData) { d.markInstalled(7, "1.2.0") })
	second := newState(dir, testApp, "h")
	// Somebody writes an older state; the next change of the second copy keeps what it knew.
	old, _ := json.Marshal(map[string]any{"format": stateFormat, "app_id": testApp, "hwid": "h", "installed_sequence": 3,
		"installed_version": "1.0.0"})
	os.WriteFile(filepath.Join(dir, testApp, "state.json"), old, 0o600)
	second.change(func(d *stateData) { d.Report = &reportRecord{"r", "installed", ""} })
	third := newState(dir, testApp, "h")
	if third.data.InstalledSequence != 7 || third.data.InstalledVersion != "1.2.0" || third.data.Report == nil {
		t.Fatalf("state: %+v", third.data)
	}
	// A damaged file counts as empty and is no reason to stop.
	os.WriteFile(filepath.Join(dir, testApp, "state.json"), []byte(strings.Repeat("[", 100000)), 0o600)
	if s := newState(dir, testApp, "h"); s.data.InstalledSequence != 0 || s.err != "" {
		t.Fatalf("damaged: %+v %q", s.data, s.err)
	}
}

func TestAPanicInOnInvalidIsCaught(t *testing.T) {
	c := testClient(t, "http://127.0.0.1:1", nil)
	called := false
	c.onInvalid = func(string) { called = true; panic("the program's mistake") }
	c.invalid(nil, "NETWORK")
	if !called {
		t.Fatal("OnInvalid was not called")
	}
}
