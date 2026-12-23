// Package core holds the pure functions of the Wardfix protocol (sdk/SPEC.md) and the clock of the SDK. It is internal:
// the conformance driver uses it for the vectors, programs use the package wardfix.
package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const Proto = "wardfix/v1"

// --- the clock ----------------------------------------------------------------------------------------

var clockOffset atomic.Int64

// Now is the computer's clock in Unix seconds, plus the offset a test set.
func Now() int64 { return time.Now().Unix() + clockOffset.Load() }

// SetClockOffset moves the clock of the SDK. Only for the conformance driver.
func SetClockOffset(seconds int64) { clockOffset.Store(seconds) }

// --- errors of this package ------------------------------------------------------------------------------

// UpdateError is a refused update with its code (SPEC section 16). The package wardfix turns it into its own type.
type UpdateError struct{ Code string }

func (e *UpdateError) Error() string { return e.Code }

// IntegrityError says that an answer is not genuine.
type IntegrityError struct{ Msg string }

func (e *IntegrityError) Error() string { return e.Msg }

func upd(code string) error { return &UpdateError{code} }

// --- building blocks ------------------------------------------------------------------------------------

var errB64 = errors.New("invalid base64url")

// B64u encodes without padding.
func B64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// B64uDecode reads base64url exactly as SPEC section 2 says: only A-Z a-z 0-9 - _, no padding, the unused bits zero.
func B64uDecode(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok || len(s)%4 == 1 {
		return nil, errB64
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errB64
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || B64u(b) != s {
		return nil, errB64
	}
	return b, nil
}

// LP is the length in 4 bytes, big-endian, then the bytes.
func LP(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	return append(out, b...)
}

func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func Sha256(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// SignedMessage is what a key signs outside a session.
func SignedMessage(kind string, body []byte) []byte {
	return append(LP([]byte(Proto+"/"+kind)), LP(body)...)
}

// Verified checks an Ed25519 signature. The standard library refuses an S that is not below the group order.
func Verified(pub, sig, msg []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// KeyID is the first 16 characters of b64u(SHA-256(key)).
func KeyID(pub []byte) string { return B64u(Sha256(pub))[:16] }

// Hwid is the device ID of SPEC section 4.
func Hwid(appID string, raw []byte) []byte {
	return Sha256(LP([]byte(Proto+"/hwid")), LP([]byte(appID)), LP(raw))
}

// --- handshake and calls ------------------------------------------------------------------------------------

// Session is what a handshake yields.
type Session struct {
	ID, KC2S, KS2C, Pub []byte
}

// FinishHandshake checks the answer to /api/v1/init (SPEC section 6). It returns the session, or nil and the body of a
// refusal the server signed. Everything that is not genuine is an IntegrityError.
func FinishHandshake(content []byte, keys map[string][]byte, ownerID, appID, version string, hwid []byte,
	private *ecdh.PrivateKey, clientNonce []byte) (*Session, map[string]any, error) {
	bad := func(msg string) (*Session, map[string]any, error) { return nil, nil, &IntegrityError{msg} }
	env, err := ParseObject(content)
	if err != nil {
		return bad("malformed init response")
	}
	kidV, hasKid := env["kid"]
	body, err1 := B64uDecode(env["body"])
	sig, err2 := B64uDecode(env["sig"])
	if v, ok := Int(env["v"], 1, 1); !hasKid || err1 != nil || err2 != nil || !ok || v != 1 {
		return bad("malformed init response")
	}
	kid, _ := kidV.(string)
	pub, ok := keys[kid]
	if _, isText := kidV.(string); !isText || !ok {
		return bad("init response signed with an unknown key")
	}
	msg := append(append(LP([]byte(Proto+"/init-resp")), LP(clientNonce)...), LP(body)...)
	if !Verified(pub, sig, msg) {
		return bad("invalid init signature")
	}
	data, err := ParseObject(body)
	if err != nil {
		return bad("malformed init body")
	}
	if data["ok"] != true {
		return nil, data, nil
	}
	var parts [3][]byte
	for i, name := range []string{"session_id", "server_pub", "server_nonce"} {
		b, err := B64uDecode(data[name])
		if err != nil || len(b) != 32 {
			return bad("malformed init body")
		}
		parts[i] = b
	}
	if _, ok := data["app"].(map[string]any); !ok {
		return bad("malformed init body")
	}
	sessionID, serverPub, serverNonce := parts[0], parts[1], parts[2]
	peer, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return bad("invalid server key")
	}
	shared, err := private.ECDH(peer) // refuses a result of 32 zero bytes
	if err != nil || bytes.Equal(shared, make([]byte, 32)) {
		return bad("invalid server key")
	}
	clientPub := private.PublicKey().Bytes()
	th := Sha256(LP([]byte(Proto+"/init")), LP([]byte(ownerID)), LP([]byte(appID)), LP([]byte(version)), LP(hwid),
		LP(clientPub), LP(clientNonce), LP(serverPub), LP(serverNonce), LP(sessionID))
	info := append([]byte(Proto+"/keys"), th...)
	salt := append(append([]byte{}, clientNonce...), serverNonce...)
	okm, err := hkdf.Key(sha256.New, shared, salt, string(info), 64)
	if err != nil {
		return bad("key derivation failed")
	}
	return &Session{ID: sessionID, KC2S: okm[:32], KS2C: okm[32:], Pub: pub}, data, nil
}

func nonce(counter uint64) []byte { return append([]byte{0, 0, 0, 0}, u64(counter)...) }

// EncodeRequest makes the frame of one call (SPEC section 7).
func EncodeRequest(kC2S, sessionID []byte, counter uint64, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(kC2S)
	if err != nil {
		return nil, err
	}
	head := append(append([]byte{1}, sessionID...), u64(counter)...)
	return aead.Seal(head, nonce(counter), plaintext, head), nil
}

// DecodeResponse checks counter and signature, then decrypts. Every failure is an IntegrityError.
func DecodeResponse(frame, kS2C, pub, sessionID []byte, counter uint64) ([]byte, error) {
	if len(frame) < 1+8+16+64 || frame[0] != 1 {
		return nil, &IntegrityError{"malformed response frame"}
	}
	c := frame[1:9]
	if binary.BigEndian.Uint64(c) != counter {
		return nil, &IntegrityError{"response counter mismatch"}
	}
	ct, sig := frame[9:len(frame)-64], frame[len(frame)-64:]
	signed := append(append(append(LP([]byte(Proto+"/rpc-resp")), sessionID...), c...), ct...)
	if !Verified(pub, sig, signed) {
		return nil, &IntegrityError{"invalid response signature"}
	}
	aead, err := chacha20poly1305.New(kS2C)
	if err != nil {
		return nil, &IntegrityError{"bad key"}
	}
	aad := append(append([]byte{2}, sessionID...), c...)
	plain, err := aead.Open(nil, nonce(counter), ct, aad)
	if err != nil {
		return nil, &IntegrityError{"response decryption failed"}
	}
	return plain, nil
}

// --- signed documents ----------------------------------------------------------------------------------------

var (
	reID       = regexp.MustCompile(`^[a-z2-7]{26}$`)
	reVersion  = regexp.MustCompile(`^[0-9A-Za-z.+\-]{1,32}$`)
	rePlatform = regexp.MustCompile(`^[0-9A-Za-z._\-]{1,32}$`)
	reSha256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const (
	MaxSigned      = 4096
	MaxPass        = 65536
	MaxKeyChanges  = 100
	MaxSequence    = 2_000_000_000
	MaxSize        = 1<<53 - 1
	MaxTime        = 1 << 40
	ClockTolerance = 300
)

func IsVersion(s string) bool  { return reVersion.MatchString(s) }
func IsPlatform(s string) bool { return rePlatform.MatchString(s) }
func IsID(v any) bool          { s, ok := v.(string); return ok && reID.MatchString(s) }
func IsVersionValue(v any) bool {
	s, ok := v.(string)
	return ok && IsVersion(s)
}

func signedPair(body, signature any, limit int) ([]byte, []byte, error) {
	raw, err := B64uDecode(body)
	if err != nil {
		return nil, nil, err
	}
	sig, err := B64uDecode(signature)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < 1 || len(raw) > limit || len(sig) != 64 {
		return nil, nil, errB64
	}
	return raw, sig, nil
}

// KeyChange is one signed statement about a change of the release key, kept as it was received.
type KeyChange struct{ Statement, Signature string }

// FollowKeyChanges returns the release key that counts after `changes` (any JSON value), and the statements followed.
func FollowKeyChanges(appID string, builtIn []byte, changes any) ([]byte, []KeyChange, error) {
	list, ok := changes.([]any)
	if !ok || len(list) > MaxKeyChanges {
		return nil, nil, upd("BAD_KEY_CHANGE")
	}
	current := builtIn
	seen := map[string]bool{string(builtIn): true}
	var used []KeyChange
	for _, item := range list {
		change, ok := item.(map[string]any)
		if !ok {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		st, hasSt := change["statement"]
		sg, hasSg := change["signature"]
		if !hasSt || !hasSg {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		raw, signature, err := signedPair(st, sg, MaxSigned)
		if err != nil {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		data, err := ParseObject(raw)
		if err != nil {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		if old, _ := data["old_key_id"].(string); old != KeyID(current) || !isString(data["old_key_id"]) {
			continue // a change from before this program was built, or of a key it never had
		}
		newKey, err := B64uDecode(data["new_public_key"])
		if err != nil {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		typ, _ := data["type"].(string)
		app, _ := data["app_id"].(string)
		newID, _ := data["new_key_id"].(string)
		genuine := Verified(current, signature, SignedMessage("release-key", raw)) &&
			isString(data["type"]) && typ == "wardfix/release-key/v1" && isString(data["app_id"]) && app == appID &&
			len(newKey) == 32 && isString(data["new_key_id"]) && newID == KeyID(newKey) && !seen[string(newKey)]
		if !genuine {
			return nil, nil, upd("BAD_KEY_CHANGE")
		}
		current = newKey
		seen[string(newKey)] = true
		used = append(used, KeyChange{st.(string), sg.(string)})
	}
	return current, used, nil
}

func isString(v any) bool { _, ok := v.(string); return ok }

// CurrentReleaseKey follows first the changes kept on the disk, then the received ones (SPEC section 10, step A).
func CurrentReleaseKey(appID string, builtIn []byte, known []KeyChange, received any) ([]byte, []KeyChange, error) {
	if len(builtIn) == 0 {
		return nil, nil, upd("NO_RELEASE_KEY")
	}
	knownList := make([]any, len(known))
	for i, k := range known {
		knownList[i] = map[string]any{"statement": k.Statement, "signature": k.Signature}
	}
	current, _, err := FollowKeyChanges(appID, builtIn, knownList)
	if err != nil {
		current, known = builtIn, nil // the file on the disk was damaged; the server sends the statements again
	}
	current, fresh, err := FollowKeyChanges(appID, current, received)
	if err != nil {
		return nil, nil, err
	}
	keep := append(append([]KeyChange{}, known...), fresh...)
	if len(keep) > MaxKeyChanges {
		keep = keep[len(keep)-MaxKeyChanges:]
	}
	return current, keep, nil
}

// Manifest is a checked release manifest.
type Manifest struct {
	AppID, KeyID, Version, Channel, Platform, FileName, Sha256 string
	Sequence, Size, CreatedAt, ExpiresAt                       int64
	Security                                                   bool
}

func readManifest(m map[string]any) (*Manifest, bool) {
	var out Manifest
	var ok [13]bool
	var t string
	t, ok[0] = m["type"].(string)
	ok[0] = ok[0] && t == "wardfix/release/v1"
	out.AppID, ok[1] = m["app_id"].(string)
	out.KeyID, ok[2] = m["key_id"].(string)
	out.Version, ok[3] = m["version"].(string)
	ok[3] = ok[3] && IsVersion(out.Version)
	out.Sequence, ok[4] = Int(m["sequence"], 1, MaxSequence)
	out.Channel, ok[5] = m["channel"].(string)
	ok[5] = ok[5] && (out.Channel == "stable" || out.Channel == "beta")
	out.Platform, ok[6] = m["platform"].(string)
	out.FileName, ok[7] = m["file_name"].(string)
	out.Size, ok[8] = Int(m["size"], 1, MaxSize)
	out.Sha256, ok[9] = m["sha256"].(string)
	ok[9] = ok[9] && reSha256.MatchString(out.Sha256)
	out.Security, ok[10] = m["security"].(bool)
	out.CreatedAt, ok[11] = Int(m["created_at"], 1, MaxTime)
	out.ExpiresAt, ok[12] = Int(m["expires_at"], 1, MaxTime)
	for _, good := range ok {
		if !good {
			return nil, false
		}
	}
	return &out, true
}

// ReleaseCheck holds what the program knows when it looks at a release.
type ReleaseCheck struct {
	ReleaseKey                []byte
	AppID, Platform, Channel  string
	Version, InstalledVersion string
	HighestInstalled, Now     int64
}

// CheckRelease runs step B of SPEC section 10 on the `release` part of an answer: "update" or "current" with the
// manifest, or an UpdateError.
func CheckRelease(offer any, c ReleaseCheck) (string, *Manifest, error) {
	o, ok := offer.(map[string]any)
	if !ok {
		return "", nil, upd("BAD_RELEASE")
	}
	raw, signature, err := signedPair(o["manifest"], o["signature"], MaxSigned)
	if err != nil {
		return "", nil, upd("BAD_RELEASE")
	}
	if kid, ok := o["key_id"].(string); !ok || kid != KeyID(c.ReleaseKey) {
		return "", nil, upd("WRONG_KEY")
	}
	if !Verified(c.ReleaseKey, signature, SignedMessage("release", raw)) {
		return "", nil, upd("BAD_SIGNATURE")
	}
	doc, err := ParseObject(raw)
	if err != nil {
		return "", nil, upd("BAD_RELEASE")
	}
	m, ok := readManifest(doc)
	if !ok {
		return "", nil, upd("BAD_RELEASE")
	}
	claimed, isText := o["version"].(string)
	for _, check := range []struct {
		wrong bool
		code  string
	}{
		{m.KeyID != KeyID(c.ReleaseKey), "WRONG_KEY"},
		{m.AppID != c.AppID, "WRONG_PRODUCT"},
		{m.Platform != c.Platform && m.Platform != "any", "WRONG_PLATFORM"},
		{m.Channel == "beta" && c.Channel != "beta", "WRONG_CHANNEL"},
		{!isText || m.Version != claimed, "WRONG_VERSION"},
		{!SafeFileName(m.FileName), "BAD_FILE_NAME"},
		// Also when this version is installed already: an old answer may be hiding a newer release.
		{m.ExpiresAt <= c.Now, "EXPIRED_MANIFEST"},
	} {
		if check.wrong {
			return "", nil, upd(check.code)
		}
	}
	if m.Version == c.Version {
		return "current", m, nil
	}
	// The version decides, against this program and against the newest version this computer ever installed. The
	// signed number decides only between equally old versions, and only against a known installed number.
	floor := c.Version
	if c.InstalledVersion != "" && VersionOlder(c.Version, c.InstalledVersion) {
		floor = c.InstalledVersion
	}
	if VersionOlder(m.Version, floor) ||
		(!VersionOlder(floor, m.Version) && (c.HighestInstalled < 1 || m.Sequence < c.HighestInstalled)) {
		return "", nil, upd("OLDER_VERSION")
	}
	return "update", m, nil
}

// --- names, versions and addresses --------------------------------------------------------------------------

var reDevice = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$`)

func badInName(r rune) bool {
	switch {
	case r == '/' || r == '\\' || r == ':' || r == '*' || r == '?' || r == '"' || r == '<' || r == '>' || r == '|':
		return true
	case r <= 0x1F, r >= 0x7F && r <= 0x9F, r == 0xAD, r == 0x61C, r >= 0x200B && r <= 0x200F,
		r >= 0x2028 && r <= 0x202E, r >= 0x2060 && r <= 0x206F, r == 0xFEFF:
		return true
	}
	return false
}

// SafeFileName: a plain name, no folder, no drive, no invisible or reversing character, nothing Windows reserves.
func SafeFileName(v any) bool {
	name, ok := v.(string)
	if !ok || name == "" || len(name) > 255 || !validUTF8(name) { // a half surrogate is not valid UTF-8 here
		return false
	}
	for _, r := range name {
		if badInName(r) {
			return false
		}
	}
	first, last := name[0], name[len(name)-1]
	if first == ' ' || first == '.' || last == ' ' || last == '.' {
		return false
	}
	return !reDevice.MatchString(name)
}

// versionNumbers: the numbers before the first "-" or "+", without leading zeros; zeros at the end removed.
func versionNumbers(v string) []string {
	for i := 0; i < len(v); i++ {
		if v[i] == '-' || v[i] == '+' {
			v = v[:i]
			break
		}
	}
	var out []string
	start := 0
	for i := 0; i <= len(v); i++ {
		if i == len(v) || v[i] == '.' {
			part := v[start:i]
			j := 0
			for j < len(part) && digit(part[j]) {
				j++
			}
			n := part[:j]
			for len(n) > 1 && n[0] == '0' {
				n = n[1:]
			}
			if n == "" {
				n = "0"
			}
			out = append(out, n)
			start = i + 1
		}
	}
	for len(out) > 1 && out[len(out)-1] == "0" {
		out = out[:len(out)-1]
	}
	return out
}

func cmpNumber(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// VersionOlder: is a older than b? (SPEC section 10, "Older version")
func VersionOlder(a, b string) bool {
	x, y := versionNumbers(a), versionNumbers(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if c := cmpNumber(x[i], y[i]); c != 0 {
			return c < 0
		}
	}
	return len(x) < len(y)
}

// NewerVersion is the newer of two versions; "" stands for none.
func NewerVersion(a, b string) string {
	if a == "" || b == "" {
		if a != "" {
			return a
		}
		return b
	}
	if VersionOlder(a, b) {
		return b
	}
	return a
}

// --- offline pass ---------------------------------------------------------------------------------------

// Tier of an offline pass.
type Tier struct {
	Name      string
	Level     int64
	ExpiresAt *int64
}

// Pass is an opened offline pass.
type Pass struct {
	Raw                  map[string]any
	User                 string
	Tiers                []Tier
	IssuedAt, ValidUntil int64
}

// OpenPass checks an offline pass of SPEC section 9: "valid" and the document, or the reason and nil. No dates yet.
func OpenPass(answer any, keys map[string][]byte, appID, hwid string) (string, *Pass) {
	a, ok := answer.(map[string]any)
	if !ok {
		return "no_pass", nil
	}
	raw, signature, err := signedPair(a["pass"], a["sig"], MaxPass)
	if err != nil {
		return "malformed", nil
	}
	kid, ok := a["kid"].(string)
	pub, known := keys[kid]
	if !ok || !known {
		return "unknown_key", nil
	}
	if !Verified(pub, signature, SignedMessage("offline", raw)) {
		return "bad_signature", nil
	}
	doc, err := ParseObject(raw)
	if err != nil {
		return "malformed", nil
	}
	p := &Pass{Raw: doc}
	typ, ok1 := doc["type"].(string)
	app, ok2 := doc["app_id"].(string)
	hw, ok3 := doc["hwid"].(string)
	var ok4, ok5, ok6 bool
	p.User, ok4 = doc["user"].(string)
	tiers, ok5 := doc["tiers"].([]any)
	p.IssuedAt, ok6 = Int(doc["issued_at"], 1, MaxTime)
	var ok7 bool
	p.ValidUntil, ok7 = Int(doc["valid_until"], 1, MaxTime)
	sound := ok1 && typ == "wardfix/offline/v1" && ok2 && ok3 && ok4 && ok5 && ok6 && ok7
	for _, item := range tiers {
		if !sound {
			break
		}
		t, ok := item.(map[string]any)
		if !ok {
			sound = false
			break
		}
		name, okN := t["name"].(string)
		level, okL := Int(t["level"], -(1 << 31), 1<<31-1)
		exp, hasExp := t["expires_at"]
		tier := Tier{Name: name, Level: level}
		okE := hasExp
		if hasExp && exp != nil {
			e, good := Int(exp, 0, MaxTime)
			okE = good
			tier.ExpiresAt = &e
		}
		if !okN || !okL || !okE {
			sound = false
			break
		}
		p.Tiers = append(p.Tiers, tier)
	}
	if !sound {
		return "malformed", nil
	}
	if app != appID {
		return "wrong_product", nil
	}
	if hw != hwid {
		return "wrong_device", nil
	}
	return "valid", p
}

// JudgePass is the reason and the access level of an opened pass at this moment. Below "valid" the level is 0.
func JudgePass(p *Pass, now, latestSeen int64) (string, int64) {
	floor := p.IssuedAt
	if latestSeen > floor {
		floor = latestSeen
	}
	if now < floor-ClockTolerance {
		return "clock_turned_back", 0
	}
	if now >= p.ValidUntil {
		return "expired", 0
	}
	var level int64
	found := false
	for _, t := range p.Tiers {
		if t.ExpiresAt == nil || *t.ExpiresAt > now {
			if !found || t.Level > level {
				level, found = t.Level, true
			}
		}
	}
	return "valid", level
}

// HexHwid is the device ID as 64 hex digits.
func HexHwid(b []byte) string { return hex.EncodeToString(b) }
