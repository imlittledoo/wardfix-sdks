// Package vectors answers the test vectors of sdk/conformance/vectors.json with the functions of the SDK (SPEC
// section 14). The conformance driver and the unit tests both use it.
package vectors

import (
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

// Args are the arguments of a command or a vector.
type Args map[string]any

// Str is a text argument.
func (a Args) Str(name string) string { s, _ := a[name].(string); return s }

// Hex is an argument in hex.
func (a Args) Hex(name string) []byte { b, _ := hex.DecodeString(a.Str(name)); return b }

func (a Args) uint(name string) uint64 {
	n, ok := a[name].(core.Num)
	if !ok {
		return 0
	}
	var v uint64
	fmt.Sscan(string(n), &v)
	return v
}

// Int is a whole-number argument.
func (a Args) Int(name string) int64 {
	v, _ := core.Int(a[name], math.MinInt64, math.MaxInt64)
	return v
}

// Seconds is a time argument in seconds.
func (a Args) Seconds(name string, fallback float64) time.Duration {
	f, ok := core.Float(a[name])
	if !ok {
		f = fallback
	}
	return time.Duration(f * float64(time.Second))
}

// --- vectors -----------------------------------------------------------------------------------------------

func keysOf(v any) map[string][]byte {
	out := map[string][]byte{}
	m, _ := v.(map[string]any)
	for kid, key := range m {
		if b, err := core.B64uDecode(key); err == nil {
			out[kid] = b
		}
	}
	return out
}

func asVectorError(err error) map[string]any {
	switch e := err.(type) {
	case *core.UpdateError:
		return map[string]any{"error": e.Code}
	case *core.IntegrityError:
		return map[string]any{"error": "IntegrityError"}
	}
	return map[string]any{"error": "Unexpected " + err.Error()}
}

// Answer gives the result of one vector, to compare with its "expect".
func Answer(group string, c Args) map[string]any {
	switch group {
	case "base64url":
		b, err := core.B64uDecode(c["text"])
		if err != nil {
			return map[string]any{"error": "INVALID"}
		}
		return map[string]any{"hex": hex.EncodeToString(b)}
	case "device_id":
		return map[string]any{"hwid": hex.EncodeToString(core.Hwid(c.Str("app_id"), c.Hex("raw_fingerprint_hex")))}
	case "version_order":
		return map[string]any{"older": core.VersionOlder(c.Str("a"), c.Str("b"))}
	case "file_name":
		return map[string]any{"allowed": core.SafeFileName(c["name"])}
	case "download_address":
		address, own, err := core.DownloadAddress(c.Str("server_url"), c["url"])
		if err != nil {
			return asVectorError(err)
		}
		return map[string]any{"address": address, "own": own}
	case "file":
		dir, err := os.MkdirTemp("", "wardfix-vector-")
		if err != nil {
			return map[string]any{"error": "Unexpected disk"}
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "file")
		content, _ := core.B64uDecode(c["content_b64u"])
		if err := os.WriteFile(path, content, 0o600); err != nil {
			return map[string]any{"error": "Unexpected disk"}
		}
		sha, _ := c["sha256"].(string)
		result := core.FileProblem(path, c.Int("size"), sha)
		if result == "" {
			result = "ok"
		}
		return map[string]any{"result": result}
	case "handshake":
		priv, err := ecdh.X25519().NewPrivateKey(c.Hex("client_private"))
		if err != nil {
			return map[string]any{"error": "Unexpected key"}
		}
		sess, data, err := core.FinishHandshake([]byte(c.Str("answer_utf8")), keysOf(c["public_keys"]), c.Str("owner_id"),
			c.Str("app_id"), c.Str("version"), c.Hex("hwid"), priv, c.Hex("client_nonce"))
		if err != nil {
			return asVectorError(err)
		}
		if sess == nil {
			code, has := data["code"]
			if !has {
				code = "ERROR"
			}
			return map[string]any{"ok": false, "code": code}
		}
		return map[string]any{"ok": true, "k_c2s": hex.EncodeToString(sess.KC2S), "k_s2c": hex.EncodeToString(sess.KS2C),
			"session_id": hex.EncodeToString(sess.ID), "server_time": data["server_time"]}
	case "call_request":
		frame, err := core.EncodeRequest(c.Hex("k_c2s"), c.Hex("session_id"), c.uint("counter"), []byte(c.Str("plaintext_utf8")))
		if err != nil {
			return asVectorError(err)
		}
		return map[string]any{"frame": hex.EncodeToString(frame)}
	case "call_answer":
		pub, _ := core.B64uDecode(c["public_key"])
		plain, err := core.DecodeResponse(c.Hex("frame"), c.Hex("k_s2c"), pub, c.Hex("session_id"), c.uint("counter"))
		if err != nil {
			return asVectorError(err)
		}
		return map[string]any{"plaintext_utf8": string(plain)}
	case "key_changes":
		builtIn, _ := core.B64uDecode(c["built_in"])
		key, _, err := core.FollowKeyChanges(c.Str("app_id"), builtIn, c["changes"])
		if err != nil {
			return asVectorError(err)
		}
		return map[string]any{"key_id": core.KeyID(key)}
	case "release":
		builtIn, _ := core.B64uDecode(c["built_in"])
		answer, _ := c["answer"].(map[string]any)
		key, _, err := core.CurrentReleaseKey(c.Str("app_id"), builtIn, nil, answer["key_changes"])
		if err != nil {
			return asVectorError(err)
		}
		if answer["release"] == nil {
			return map[string]any{"result": "none"}
		}
		result, _, err := core.CheckRelease(answer["release"], core.ReleaseCheck{ReleaseKey: key, AppID: c.Str("app_id"),
			Platform: c.Str("platform"), Channel: c.Str("channel"), Version: c.Str("version"),
			InstalledVersion: c.Str("installed_version"), HighestInstalled: c.Int("highest_installed"), Now: c.Int("now")})
		if err != nil {
			return asVectorError(err)
		}
		return map[string]any{"result": result}
	case "offline_pass":
		reason, doc := core.OpenPass(c["answer"], keysOf(c["public_keys"]), c.Str("app_id"), c.Str("hwid"))
		var level int64
		if doc != nil {
			latest, _ := core.Int(c["latest_seen"], 0, math.MaxInt64)
			reason, level = core.JudgePass(doc, c.Int("now"), latest)
		}
		return map[string]any{"reason": reason, "level": level}
	}
	return map[string]any{"error": "UNSUPPORTED"}
}
