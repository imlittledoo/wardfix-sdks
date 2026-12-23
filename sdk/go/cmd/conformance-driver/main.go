// The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
//
// One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sync"

	"github.com/imlittledoo/wardfix-sdks/sdk/go"
	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/vectors"
)

// --- the live part -----------------------------------------------------------------------------------------

type driver struct {
	client  *wardfix.Client
	update  *wardfix.Update
	notices map[string]wardfix.Notice
	mu      sync.Mutex
	invalid []string
}

type noUpdate struct{}

func (noUpdate) Error() string { return "no update" }

func userOut(u *wardfix.UserInfo, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return map[string]any{"username": u.Username, "level": u.Level, "offline": u.Offline}, nil
}

func (d *driver) close() {
	if d.client != nil {
		d.client.Close()
		d.client = nil
	}
}

func (d *driver) run(cmd string, a vectors.Args) (any, error) {
	if cmd != "hello" && cmd != "vector" && cmd != "start" && cmd != "clock" && d.client == nil {
		return nil, &wardfix.SDKError{Message: "no client: start first"}
	}
	switch cmd {
	case "hello":
		return map[string]any{"sdk": "go", "sdk_version": wardfix.Version, "language": runtime.Version(),
			"platform": wardfix.DetectPlatform(), "missing": []string{}}, nil
	case "vector":
		c, _ := a["case"].(map[string]any)
		return vectors.Answer(a.Str("group"), c), nil
	case "start":
		d.close()
		core.SetClockOffset(a.Int("clock_offset"))
		d.update = nil
		d.mu.Lock()
		d.invalid = []string{}
		d.mu.Unlock()
		raw, _ := json.Marshal(a["config"])
		config, err := wardfix.ParseConfig(raw)
		if err != nil {
			return nil, err
		}
		platform := a.Str("platform")
		if platform == "" {
			platform = "windows-x64"
		}
		hb := a.Seconds("heartbeat", 0)
		if hb <= 0 {
			hb = wardfix.HeartbeatNone
		}
		client, err := wardfix.New(config, wardfix.Options{Version: a.Str("version"), StateDir: a.Str("state_dir"),
			Fingerprint: a.Hex("fingerprint_hex"), Platform: platform, Channel: a.Str("channel"),
			Timeout: a.Seconds("timeout", 5), HeartbeatInterval: hb, NoClientHash: true,
			OnInvalid: func(reason string) { d.mu.Lock(); d.invalid = append(d.invalid, reason); d.mu.Unlock() }})
		if err != nil {
			return nil, err
		}
		d.client = client
		return map[string]any{"hwid": client.Hwid()}, nil
	case "clock":
		core.SetClockOffset(a.Int("offset"))
		return map[string]any{}, nil
	case "license":
		return userOut(d.client.License(a.Str("key")))
	case "login":
		return userOut(d.client.Login(a.Str("username"), a.Str("password")))
	case "register":
		return userOut(d.client.Register(a.Str("username"), a.Str("password"), a.Str("key")))
	case "check":
		return userOut(d.client.Check())
	case "status":
		c, o := d.client, d.client.OfflineStatus()
		var latest any
		if l := c.Latest(); l != nil {
			latest = map[string]any{"version": l.Version, "sequence": l.Sequence, "security": l.Security}
		}
		d.mu.Lock()
		invalid := append([]string{}, d.invalid...)
		d.mu.Unlock()
		return map[string]any{"authenticated": c.Authenticated(), "offline": c.Offline(), "notices_waiting": c.NoticesWaiting(),
			"latest": latest, "invalid": invalid, "state_ok": c.StateError() == "",
			"pass": map[string]any{"usable": o.Usable, "reason": o.Reason, "seconds_left": o.SecondsLeft, "level": o.Level}}, nil
	case "check_update":
		d.update = nil
		u, err := d.client.CheckUpdate(a.Str("key"))
		if err != nil {
			return nil, err
		}
		d.update = u
		if u == nil {
			return map[string]any{"update": nil}, nil
		}
		return map[string]any{"update": map[string]any{"id": u.ID, "version": u.Version, "sequence": u.Sequence,
			"security": u.Security, "file_name": u.FileName, "size": u.Size, "sha256": u.Sha256,
			"download_refused": u.DownloadRefused}}, nil
	case "download":
		if d.update == nil {
			return nil, noUpdate{}
		}
		path, err := d.client.DownloadUpdate(d.update, a.Str("folder"), nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"path": path}, nil
	case "verify_file":
		if d.update == nil {
			return nil, noUpdate{}
		}
		return map[string]any{}, d.client.VerifyFile(a.Str("path"), d.update)
	case "report":
		if d.update == nil {
			return nil, noUpdate{}
		}
		delivered, err := d.client.ReportUpdate(d.update, a.Str("state"), a.Str("detail"))
		return map[string]any{"delivered": delivered}, err
	case "list_notices":
		found, err := d.client.Notices(a.Str("language"))
		if err != nil {
			return nil, err
		}
		d.notices = map[string]wardfix.Notice{}
		for _, n := range found {
			d.notices[n.ID] = n
		}
		return map[string]any{"notices": found}, nil
	case "notice_shown":
		return map[string]any{}, d.client.NoticeShown(d.notices[a.Str("notice")])
	case "forget":
		d.client.Forget()
		return map[string]any{}, nil
	case "logout":
		return map[string]any{}, d.client.Logout()
	case "close":
		d.close()
		return map[string]any{}, nil
	}
	return nil, &unknown{}
}

type unknown struct{}

func (*unknown) Error() string { return "UnknownCommand" }

func errorOut(err error) map[string]any {
	name := "Unexpected " + fmt.Sprintf("%T", err)
	out := map[string]any{}
	var code, offline string
	var retry int64
	switch e := err.(type) {
	case *wardfix.SDKError:
		name = "SDKError"
	case *wardfix.NetworkError:
		name, offline = "NetworkError", e.Offline
	case *wardfix.IntegrityError:
		name = "IntegrityError"
	case *wardfix.SessionExpiredError:
		name = "SessionExpiredError"
	case *wardfix.AuthError:
		name, code = "AuthError", e.Code
	case *wardfix.RateLimitedError:
		name, code, retry = "RateLimitedError", e.Code, e.RetryAfter
	case *wardfix.UpdateRequiredError:
		name, code = "UpdateRequiredError", e.Code
	case *wardfix.MaintenanceError:
		name, code = "MaintenanceError", e.Code
	case *wardfix.UpdateError:
		name, code = "UpdateError", e.Code
	case noUpdate:
		name = "NoUpdate"
	case *unknown:
		name = "UnknownCommand"
	}
	out["name"] = name
	if code != "" {
		out["code"] = code
	}
	if offline != "" {
		out["offline"] = offline
	}
	if retry != 0 {
		out["retry_after"] = retry
	}
	return out
}

func (d *driver) answer(line []byte) (out map[string]any) {
	out = map[string]any{"id": nil}
	defer func() {
		if r := recover(); r != nil {
			out["ok"], out["error"] = false, map[string]any{"name": fmt.Sprintf("Unexpected panic %T", r)}
			delete(out, "result")
		}
	}()
	req, err := core.ParseObject(line)
	if err != nil {
		out["ok"], out["error"] = false, map[string]any{"name": "Unexpected bad request"}
		return out
	}
	out["id"] = req["id"]
	cmd, _ := req["cmd"].(string)
	result, err := d.run(cmd, vectors.Args(req))
	if err != nil {
		out["ok"], out["error"] = false, errorOut(err)
		return out
	}
	out["ok"], out["result"] = true, result
	return out
}

func main() {
	d := &driver{}
	in := bufio.NewReader(os.Stdin)
	out := bufio.NewWriter(os.Stdout)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			if trimmed := trim(line); len(trimmed) > 0 {
				b, merr := json.Marshal(d.answer(trimmed))
				if merr != nil {
					b = []byte(`{"id": null, "ok": false, "error": {"name": "Unexpected output"}}`)
				}
				out.Write(b)
				out.WriteByte('\n')
				out.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	d.close()
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
