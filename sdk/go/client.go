package wardfix

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

type session struct {
	core.Session
	counter  uint64
	opened   time.Time
	signedIn bool
}

type creds struct{ kind, a, b string } // kind "login" (username, password) or "license" (key)

// Client is safe for use from several goroutines. All calls on a session are serialised with one lock.
//
// Call Close when the program ends (for example with defer): Go has no hook at the end of a process, and an open
// session counts against the customer's limit until it times out.
type Client struct {
	lockCh chan struct{} // the lock of SPEC section 7; a channel, so that Close can give up after a few seconds

	server, ownerID, appID string
	keys                   map[string][]byte
	kids                   []string
	releaseKey             []byte
	platform, channel      string
	version                string
	timeout                time.Duration
	heartbeat              time.Duration
	onInvalid              func(string)
	log                    *slog.Logger
	hwid                   []byte
	clientHash             string
	state                  *state

	sess, side     *session
	creds          *creds
	credsAccepted  bool // false: typed in while offline, so they may be wrong
	typedName      *string
	serverTime     int64
	latestSeen     int64
	user           *UserInfo
	app            *AppInfo
	offline        bool
	heldFix        map[string]any // the security release named in a refused sign-in
	pass           *core.Pass
	passAnswer     *passAnswer
	noticesWaiting int64
	latest         *LatestHint
	support        *SupportInfo

	hbMu   sync.Mutex
	hbStop chan struct{}
	hbDone chan struct{}

	rpcClient, fileClient *http.Client
}

func (c *Client) lock()   { c.lockCh <- struct{}{} }
func (c *Client) unlock() { <-c.lockCh }

// lockWithin takes the lock, or gives up after d.
func (c *Client) lockWithin(d time.Duration) bool {
	select {
	case c.lockCh <- struct{}{}:
		return true
	case <-time.After(d):
		return false
	}
}

// String never shows a key, a password or a token.
func (c *Client) String() string { return "wardfix.Client{" + c.appID + "}" }

// GoString never shows a key, a password or a token.
func (c *Client) GoString() string { return c.String() }

func serverURL(domain string) string {
	domain = strings.TrimRight(strings.TrimSpace(domain), "/")
	if strings.Contains(domain, "://") {
		return domain
	}
	p, _ := core.SplitURL("//" + domain)
	if core.IsLocal(p.Host) {
		return "http://" + domain
	}
	return "https://" + domain
}

// New makes a client. Wrong settings are an *SDKError; nothing is sent.
func New(config Config, opts Options) (c *Client, err error) {
	defer guard(&err)
	if override := strings.TrimSpace(config.Domain); override != "" {
		config.ServerURL = serverURL(override)
	} else if env := strings.TrimSpace(os.Getenv("WARDFIX_DOMAIN")); env != "" {
		config.ServerURL = serverURL(env)
	}
	c = &Client{lockCh: make(chan struct{}, 1), keys: map[string][]byte{}}
	c.server = strings.TrimRight(config.ServerURL, "/")
	c.ownerID, c.appID = config.OwnerID, config.AppID
	if c.server == "" || c.ownerID == "" || c.appID == "" || len(config.PublicKeys) == 0 {
		return nil, &SDKError{"invalid config: server_url, owner_id, app_id and public_keys are required"}
	}
	if config.Protocol != 0 && config.Protocol != 1 {
		return nil, &SDKError{"unsupported protocol version"}
	}
	for _, k := range config.PublicKeys {
		key, err := core.B64uDecode(k.Key)
		if err != nil || len(key) != 32 {
			return nil, &SDKError{"invalid config: public_keys must contain Ed25519 keys"}
		}
		if _, dup := c.keys[k.Kid]; !dup {
			c.kids = append(c.kids, k.Kid)
		}
		c.keys[k.Kid] = key
	}
	if config.ReleasePublicKey != "" {
		key, err := core.B64uDecode(config.ReleasePublicKey)
		if err != nil || len(key) != 32 {
			return nil, &SDKError{"invalid config: release_public_key must be an Ed25519 public key"}
		}
		c.releaseKey = key
	}
	parts, ok := core.SplitURL(c.server)
	if !ok || !(parts.Scheme == "https" || parts.Scheme == "http" && core.IsLocal(parts.Host)) || parts.Host == "" {
		return nil, &SDKError{"server_url must use https://"}
	}
	if _, err := url.Parse(c.server); err != nil {
		return nil, &SDKError{"server_url is not an address"}
	}
	if !core.IsVersion(opts.Version) {
		return nil, &SDKError{"version may contain letters, digits, dots, plus and minus, at most 32 characters"}
	}
	c.version = opts.Version
	c.platform = opts.Platform
	if c.platform == "" {
		c.platform = detectPlatform()
	}
	if !core.IsPlatform(c.platform) {
		return nil, &SDKError{"platform must be a name such as windows-x64"}
	}
	c.channel = opts.Channel
	if c.channel == "" {
		c.channel = config.Channel
	}
	if c.channel == "" {
		c.channel = "stable"
	}
	if c.channel != "stable" && c.channel != "beta" {
		return nil, &SDKError{"channel must be stable or beta"}
	}
	c.timeout = opts.Timeout
	if c.timeout <= 0 {
		c.timeout = 10 * time.Second
	}
	c.heartbeat = opts.HeartbeatInterval
	if c.heartbeat == 0 {
		c.heartbeat = 60 * time.Second
	}
	c.onInvalid = opts.OnInvalid
	if c.onInvalid == nil {
		c.onInvalid = func(string) { os.Exit(1) }
	}
	c.log = opts.Logger
	if c.log == nil {
		c.log = slog.Default()
	}
	fingerprint := opts.Fingerprint
	if fingerprint == nil {
		fingerprint = rawFingerprint()
	}
	c.hwid = core.Hwid(c.appID, fingerprint)
	switch {
	case opts.NoClientHash:
	case opts.ClientHash != "":
		c.clientHash = opts.ClientHash
	default:
		c.clientHash = ownHash()
	}
	rpcClient, fileClient, err := newHTTP(c.timeout, opts.Proxy, opts.CAFile)
	if err != nil {
		return nil, err
	}
	c.rpcClient, c.fileClient = rpcClient, fileClient
	folder := opts.StateDir
	if opts.InMemory {
		folder = ""
	} else if folder == "" {
		folder = defaultStateFolder()
	}
	c.state = newState(folder, c.appID, c.Hwid())
	c.loadPass()
	c.noticeInstalledUpdate()
	return c, nil
}

// --- properties --------------------------------------------------------------------------------------------

// Hwid is this device's ID as hex, the same value the dashboard shows.
func (c *Client) Hwid() string { return core.HexHwid(c.hwid) }

// Platform is the platform whose files updates must have.
func (c *Client) Platform() string { return c.platform }

// User is the signed-in user, or nil.
func (c *Client) User() *UserInfo { c.lock(); defer c.unlock(); return c.user }

// App is what the last handshake said about the product, or nil.
func (c *Client) App() *AppInfo { c.lock(); defer c.unlock(); return c.app }

// ServerTime is the Unix time of the last signed answer, or 0.
func (c *Client) ServerTime() int64 { c.lock(); defer c.unlock(); return c.serverTime }

// Authenticated: somebody is signed in, or the offline pass stands in for that.
func (c *Client) Authenticated() bool {
	c.lock()
	defer c.unlock()
	return c.user != nil && (c.sess != nil || c.offline)
}

// Offline: the program runs on its offline pass.
func (c *Client) Offline() bool { c.lock(); defer c.unlock(); return c.offline }

// NoticesWaiting is how many notices wait, as of the last answer.
func (c *Client) NoticesWaiting() int64 { c.lock(); defer c.unlock(); return c.noticesWaiting }

// Latest is the hint of the last check, or nil. It is not verified.
func (c *Client) Latest() *LatestHint { c.lock(); defer c.unlock(); return c.latest }

// Support is what the last update check said about the end of support, or nil.
func (c *Client) Support() *SupportInfo { c.lock(); defer c.unlock(); return c.support }

// StateError says why the state file could not be read or written the last time, or "". The program works all the
// same, but it forgets the offline pass when it ends.
func (c *Client) StateError() string { return c.state.problem() }

// --- calls -------------------------------------------------------------------------------------------------

func (c *Client) destroy() {
	c.sess = nil
	c.user = nil
	c.offline = false
}

func (c *Client) handshake(update bool) (*session, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, &SDKError{"no random numbers"}
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, &SDKError{"no random numbers"}
	}
	kids := c.kids
	if len(kids) > 16 {
		kids = kids[:16]
	}
	req := map[string]any{"v": 1, "owner_id": c.ownerID, "app_id": c.appID, "version": c.version,
		"hwid": core.B64u(c.hwid), "client_pub": core.B64u(priv.PublicKey().Bytes()), "client_nonce": core.B64u(nonce), "kids": kids}
	if update {
		req["update"] = true
	}
	body, _ := json.Marshal(req)
	resp, err := c.post("/api/v1/init", body, "application/json", smallAnswer, 0)
	if err != nil {
		return nil, err
	}
	if resp.status != 200 {
		return nil, httpStatus("init", resp.status)
	}
	sess, data, err := core.FinishHandshake(resp.body, c.keys, c.ownerID, c.appID, c.version, c.hwid, priv, nonce)
	if err != nil {
		return nil, &IntegrityError{err.Error()}
	}
	if sess == nil {
		return nil, raiseFor(data)
	}
	app, _ := data["app"].(map[string]any)
	text := func(n string) string { s, _ := app[n].(string); return s }
	c.app = &AppInfo{text("name"), text("status"), text("latest_version"), text("min_version"), text("download_url"), text("message")}
	c.sawServerTime(data["server_time"])
	return &session{Session: *sess, opened: time.Now()}, nil
}

func (c *Client) open() error {
	c.sess = nil
	s, err := c.handshake(false)
	if err != nil {
		return err
	}
	c.sess = s
	return nil
}

// raiseFor turns a refusal of the server into the error of SPEC section 16.
func raiseFor(data map[string]any) error {
	code, ok := data["code"].(string)
	if !ok {
		code = "ERROR"
	}
	message, _ := data["message"].(string)
	extra, ok := data["data"].(map[string]any)
	if !ok {
		extra = data
	}
	switch code {
	case "RATE_LIMITED", "BLOCKED":
		wait, _ := core.Int(extra["retry_after"], 0, core.MaxTime)
		return &RateLimitedError{AuthError{Code: code, Message: message, Data: map[string]any{"retry_after": wait}}, wait}
	case "UPDATE_REQUIRED":
		link, _ := extra["download_url"].(string)
		return &UpdateRequiredError{AuthError{Code: code, Message: message, Data: map[string]any{"download_url": link}}, link}
	case "MAINTENANCE":
		return &MaintenanceError{AuthError{Code: code, Message: message, Data: map[string]any{}}}
	}
	return &AuthError{Code: code, Message: message, Data: extra}
}

// exchange is one call on s. SessionExpiredError and IntegrityError mean that s must not be used again.
func (c *Client) exchange(s *session, method string, params map[string]any, total time.Duration) (map[string]any, error) {
	s.counter++
	counter := s.counter
	plain, _ := json.Marshal(map[string]any{"m": method, "p": params})
	frame, err := core.EncodeRequest(s.KC2S, s.ID, counter, plain)
	if err != nil {
		return nil, &IntegrityError{"bad session key"}
	}
	var resp *reply
	if method == "payload.get" {
		resp, err = c.post("/api/v1/rpc", frame, "application/octet-stream", largeAnswer, max(600*time.Second, 3*c.timeout))
	} else {
		resp, err = c.post("/api/v1/rpc", frame, "application/octet-stream", smallAnswer, total)
	}
	if err != nil {
		return nil, err
	}
	switch resp.status {
	case 200:
	case 401, 409:
		return nil, &SessionExpiredError{fmt.Sprintf("session rejected (HTTP %d)", resp.status)}
	case 400:
		return nil, &IntegrityError{"server rejected the request frame (tampered in transit?)"}
	default:
		return nil, httpStatus("rpc", resp.status)
	}
	out, err := core.DecodeResponse(resp.body, s.KS2C, s.Pub, s.ID, counter)
	if err != nil {
		return nil, &IntegrityError{err.Error()}
	}
	result, err := core.ParseObject(out)
	if err != nil {
		return nil, &IntegrityError{"malformed response"}
	}
	if _, ok := result["ok"]; !ok {
		return nil, &IntegrityError{"malformed response"}
	}
	return result, nil
}

func (c *Client) rpcOnce(method string, params map[string]any, total time.Duration) (map[string]any, error) {
	if c.sess == nil {
		return nil, &SessionExpiredError{"no session: sign in first"}
	}
	r, err := c.exchange(c.sess, method, params, total)
	if err != nil && (isSessionExpired(err) || isIntegrity(err)) {
		c.destroy()
	}
	return r, err
}

func dataOf(result map[string]any, err error) (map[string]any, error) {
	if err != nil {
		return nil, err
	}
	data, ok := result["data"].(map[string]any)
	if !ok {
		data = map[string]any{}
	}
	if result["ok"] != true {
		return nil, raiseFor(map[string]any{"code": result["code"], "message": result["message"], "data": data})
	}
	return data, nil
}

func (c *Client) rpc(method string, params map[string]any, retry bool) (map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	if c.creds != nil && c.sess != nil && !c.sess.signedIn {
		c.sess = nil // a sign-in did not come to an end in it, so for this call it is worth nothing
	}
	result, err := c.rpcOnce(method, params, 0)
	if err != nil && isSessionExpired(err) {
		if !retry || c.creds == nil {
			return nil, err
		}
		if err := c.reauthenticate(); err != nil {
			return nil, err
		}
		result, err = c.rpcOnce(method, params, 0)
	}
	return dataOf(result, err)
}

func (c *Client) reauthenticate() error {
	cr, typed := *c.creds, !c.credsAccepted
	c.sess = nil
	if !c.offline {
		c.user = nil
	}
	method, params := "license", map[string]any{"key": cr.a}
	if cr.kind == "login" {
		method, params = "login", map[string]any{"username": cr.a, "password": cr.b}
	}
	err := c.signIn(method, params, cr, typed)
	if err != nil && !isNetwork(err) {
		if code := codeOf(err); code != "BUSY" && code != "INTERNAL_ERROR" && code != "RATE_LIMITED" {
			c.destroy()
		}
	}
	return err
}

// signIn is one sign-in at the server. typed: a person just entered these details, so they may be wrong.
func (c *Client) signIn(method string, params map[string]any, cr creds, typed bool) error {
	p := map[string]any{"platform": c.platform}
	for k, v := range params {
		p[k] = v
	}
	if c.clientHash != "" {
		p["client_hash"] = c.clientHash
	}
	data, err := func() (map[string]any, error) {
		if c.sess == nil {
			if err := c.open(); err != nil {
				return nil, err
			}
		}
		data, err := dataOf(c.rpcOnce(method, p, 0))
		if err != nil && isSessionExpired(err) {
			// The server drops a session without sign-in after 60 s, e.g. while the user looks for the key.
			if !typed {
				return nil, err
			}
			if err := c.open(); err != nil {
				return nil, err
			}
			data, err = dataOf(c.rpcOnce(method, p, 0))
		}
		return data, err
	}()
	if err != nil {
		if isNetwork(err) {
			c.sess = nil // the server may have signed the user in and only the answer was lost: nobody can tell
		} else if a, ok := AsAuthError(err); ok {
			c.refused(a, typed)
		}
		return err
	}
	c.sess.signedIn = true
	if err := c.absorb(data); err != nil {
		return err
	}
	c.creds, c.credsAccepted = &cr, true
	return nil
}

func (c *Client) auth(method string, params map[string]any, cr creds) (u *UserInfo, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	if c.offline || c.sess == nil {
		c.destroy() // somebody new may be signing in
	}
	before := c.typedName
	c.typedName = nil
	if cr.kind == "login" {
		name := cr.a
		c.typedName = &name
	}
	if err := c.signIn(method, params, cr, true); err != nil {
		_, isAuth := AsAuthError(err)
		if !(isNetwork(err) || isAuth) {
			return nil, err
		}
		// A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
		if method == "register" || !c.continueOffline(err) {
			c.typedName = before // whoever was signed in still is
			return nil, err
		}
		c.creds, c.credsAccepted = &cr, false // tried again at every heartbeat
	}
	user := c.user
	c.startHeartbeat()
	if !c.offline {
		c.sendReport()
	}
	return user, nil
}

// --- what an answer changes ---------------------------------------------------------------------------------

func (c *Client) sawServerTime(v any) {
	if t, ok := core.Int(v, 1, core.MaxTime); ok {
		c.serverTime = t
		c.latestSeen = t // signed and fresh, so it also puts right a clock that once ran ahead
	}
}

func optInt(v any) *int64 {
	if n, ok := core.Int(v, -1<<53, 1<<53); ok {
		return &n
	}
	return nil
}

func userFrom(v any) (*UserInfo, bool) {
	d, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	u := &UserInfo{}
	u.Username, _ = d["username"].(string)
	if lv, has := d["level"]; has {
		if u.Level, ok = core.Int(lv, -1<<53, 1<<53); !ok {
			return nil, false
		}
	}
	if tv, has := d["tiers"]; has {
		list, ok := tv.([]any)
		if !ok {
			return nil, false
		}
		for _, item := range list {
			t, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			var ti TierInfo
			ti.Name, _ = t["name"].(string)
			if lv, has := t["level"]; has {
				if ti.Level, ok = core.Int(lv, -1<<53, 1<<53); !ok {
					return nil, false
				}
			}
			ti.ExpiresAt = optInt(t["expires_at"])
			ti.Active = t["active"] == true
			u.Tiers = append(u.Tiers, ti)
		}
	}
	u.CreatedAt, u.LastLogin = optInt(d["created_at"]), optInt(d["last_login"])
	return u, true
}

// absorb takes over the answer to a successful sign-in or check.
func (c *Client) absorb(data map[string]any) error {
	user, ok := userFrom(data["user"])
	if !ok {
		c.destroy()
		return &IntegrityError{"malformed answer"}
	}
	c.user, c.offline, c.heldFix = user, false, nil
	c.sawServerTime(data["server_time"])
	if l, has := data["latest"]; has {
		if m, ok := l.(map[string]any); ok {
			c.latest = &LatestHint{m["version"], m["sequence"], m["security"]}
		} else {
			c.latest = nil
		}
	}
	c.absorbInstallation(data)
	reason, doc := core.OpenPass(data["offline_pass"], c.keys, c.appID, c.Hwid())
	c.pass, c.passAnswer = doc, nil
	if doc != nil {
		a := data["offline_pass"].(map[string]any)
		c.passAnswer = &passAnswer{a["pass"].(string), a["sig"].(string), a["kid"].(string)}
		c.sawServerTime(core.Num(fmt.Sprint(max(doc.IssuedAt, c.serverTime))))
	} else if reason != "no_pass" {
		c.log.Warn("wardfix: the server sent an offline pass that cannot be used", "reason", reason)
	}
	c.savePass(false)
	return nil
}

func (c *Client) absorbInstallation(data map[string]any) {
	c.noticesWaiting, _ = core.Int(data["notices"], 0, 1<<31)
	if v, ok := strings2(data["installation"], 120, "id", "token"); ok {
		inst := installation{v[0], v[1]}
		if cur := c.state.snapshot().Installation; cur == nil || *cur != inst {
			c.state.change(func(d *stateData) { d.Installation = &inst })
		}
	}
}

var (
	noVerdict = set("BUSY", "INTERNAL_ERROR")
	// Refusals that say nothing about whether this customer may use the program: the offline pass stays.
	passStays = set("BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "MAINTENANCE", "UPDATE_REQUIRED", "SESSION_LIMIT",
		"LIMIT_REACHED", "INVALID_PARAMS", "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED", "NOT_AUTHENTICATED")
	// These may be about a typing mistake. They count only when the same details were accepted before.
	mayBeATypo = set("INVALID_CREDENTIALS", "BLOCKED", "KEY_USED", "KEY_EXPIRED", "KEY_REQUIRED", "USERNAME_TAKEN",
		"REGISTRATION_CLOSED")
	reportRetry = set("BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "BLOCKED", "INSTALLATION_UNKNOWN", "MAINTENANCE")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// refused: the real server said no. A pass must not outlive that, unless the answer was about something else.
func (c *Client) refused(e *AuthError, typed bool) {
	if e.handled {
		return
	}
	e.handled = true
	if e.Code == "SUBSCRIPTION_EXPIRED" {
		c.heldFix, _ = e.Data["security_release"].(map[string]any)
		c.absorbInstallation(e.Data)
	}
	if !passStays[e.Code] && !(typed && mayBeATypo[e.Code]) {
		c.dropPass()
	}
	// The installation token and a download link have no place in an error that a program may log.
	clean := map[string]any{}
	for k, v := range e.Data {
		if k != "installation" && k != "security_release" {
			clean[k] = v
		}
	}
	e.Data = clean
}

// --- offline ------------------------------------------------------------------------------------------------

func (c *Client) answerOf(p *passAnswer) map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{"pass": p.Pass, "sig": p.Sig, "kid": p.Kid}
}

func (c *Client) loadPass() {
	d := c.state.snapshot()
	c.latestSeen = d.LatestSeen
	_, c.pass = core.OpenPass(c.answerOf(d.OfflinePass), c.keys, c.appID, c.Hwid())
	if c.pass != nil {
		c.passAnswer = d.OfflinePass
	}
}

func withoutDates(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if k != "issued_at" && k != "valid_until" {
			out[k] = v
		}
	}
	return out
}

// savePass: every check brings a new pass. The disk gets one an hour, or when something else than the dates changed.
func (c *Client) savePass(always bool) {
	stored := c.state.snapshot()
	old := stored.OfflinePass
	if c.passAnswer == nil {
		if old != nil {
			c.dropPass()
		}
		return
	}
	answer, seen := *c.passAnswer, c.latestSeen
	if !always && old != nil {
		_, doc := core.OpenPass(c.answerOf(old), c.keys, c.appID, c.Hwid())
		if doc != nil && reflect.DeepEqual(withoutDates(doc.Raw), withoutDates(c.pass.Raw)) &&
			c.pass.IssuedAt-doc.IssuedAt >= 0 && c.pass.IssuedAt-doc.IssuedAt < 3600 &&
			doc.ValidUntil <= c.pass.ValidUntil && stored.LatestSeen <= seen {
			return
		}
	}
	if old == nil || *old != answer || stored.LatestSeen != seen {
		c.state.change(func(d *stateData) { d.OfflinePass, d.LatestSeen = &answer, seen })
	}
}

func (c *Client) dropPass() {
	c.pass, c.passAnswer = nil, nil
	if c.state.snapshot().OfflinePass != nil {
		c.state.change(func(d *stateData) { d.OfflinePass = nil })
	}
}

func (c *Client) offlineStatus() OfflineStatus {
	if c.pass == nil {
		return OfflineStatus{Reason: "no_pass"}
	}
	now, until := core.Now(), c.pass.ValidUntil
	reason, level := core.JudgePass(c.pass, now, c.latestSeen)
	s := OfflineStatus{Usable: reason == "valid", Reason: reason, Until: &until, Level: level}
	if s.Usable {
		s.SecondsLeft = until - now
	}
	return s
}

// OfflineStatus says whether this program could go on without a connection, and for how long. It asks nobody.
func (c *Client) OfflineStatus() OfflineStatus { c.lock(); defer c.unlock(); return c.offlineStatus() }

// continueOffline: after err, go on with the offline pass if there is one. false: err stands.
func (c *Client) continueOffline(err error) bool {
	var ne *NetworkError
	isNet := false
	if e, ok := err.(*NetworkError); ok {
		ne, isNet = e, true
	}
	if !isNet && !noVerdict[codeOf(err)] {
		return false
	}
	status := c.offlineStatus()
	if isNet {
		ne.Offline = ""
		if !status.Usable {
			ne.Offline = status.Reason
		}
	}
	doc := c.pass
	// The name can be compared here. A password or a key cannot be checked without the server; see SPEC, "Offline".
	if !status.Usable || doc == nil || (c.typedName != nil && strings.ToLower(*c.typedName) != strings.ToLower(doc.User)) {
		if isNet && status.Usable {
			ne.Offline = "other_user"
		}
		return false
	}
	now := core.Now()
	u := &UserInfo{Username: doc.User, Level: status.Level, Offline: true}
	for _, t := range doc.Tiers {
		u.Tiers = append(u.Tiers, TierInfo{t.Name, t.Level, t.ExpiresAt, t.ExpiresAt == nil || *t.ExpiresAt > now})
	}
	c.user, c.offline = u, true
	if now > c.latestSeen {
		c.latestSeen = now
		if now-c.state.snapshot().LatestSeen >= core.ClockTolerance {
			c.state.change(func(d *stateData) { d.LatestSeen = now })
		}
	}
	return true
}

// Forget removes the offline pass, the installation token and a waiting report from this computer, e.g. when somebody
// signs out of a shared one. The number of the installed release and the release key stay: they protect against old
// versions.
func (c *Client) Forget() {
	c.lock()
	defer c.unlock()
	c.pass, c.passAnswer = nil, nil
	c.state.change(func(d *stateData) { d.OfflinePass, d.Installation, d.Report = nil, nil, nil })
}

// --- public calls -------------------------------------------------------------------------------------------

// Register creates an end-user account. key is required in the product's key mode ("" for none).
func (c *Client) Register(username, password, key string) (*UserInfo, error) {
	params := map[string]any{"username": username, "password": password}
	if key != "" {
		params["key"] = key
	}
	return c.auth("register", params, creds{"login", username, password})
}

// Login signs an existing account in. Without a connection the offline pass of the same account stands in; the
// password cannot be checked then.
func (c *Client) Login(username, password string) (*UserInfo, error) {
	return c.auth("login", map[string]any{"username": username, "password": password}, creds{"login", username, password})
}

// License signs in with a license key alone. Without a connection the offline pass of this device stands in.
func (c *Client) License(key string) (*UserInfo, error) {
	return c.auth("license", map[string]any{"key": key}, creds{"license", key, ""})
}

// Redeem adds another key's tier and time to the user who is signed in.
func (c *Client) Redeem(key string) (u *UserInfo, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	data, err := c.rpc("redeem", map[string]any{"key": key}, true)
	if err != nil {
		return nil, err
	}
	user, ok := userFrom(data["user"])
	if !ok {
		return nil, &IntegrityError{"malformed answer"}
	}
	c.user = user
	return user, nil
}

// Check validates access again now. The heartbeat calls it for you. When the server cannot be reached and the offline
// pass is good, the user comes back with Offline set.
func (c *Client) Check() (u *UserInfo, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	data, err := c.rpc("check", map[string]any{"platform": c.platform}, true)
	if err == nil {
		err = c.absorb(data)
	}
	if err != nil {
		a, isAuth := AsAuthError(err)
		if !isAuth && !isNetwork(err) {
			return nil, err
		}
		if isAuth {
			c.refused(a, false)
		}
		if c.creds == nil || !c.continueOffline(err) {
			return nil, err
		}
	}
	return c.user, nil
}

func (c *Client) simple(method string, params map[string]any, retry bool) (data map[string]any, err error) {
	defer guard(&err)
	c.lock()
	defer c.unlock()
	return c.rpc(method, params, retry)
}

// GetVar is a variable of the product, set in the dashboard (its minimum level applies).
func (c *Client) GetVar(name string) (string, error) {
	data, err := c.simple("var.get", map[string]any{"name": name}, true)
	v, _ := data["value"].(string)
	return v, err
}

// GetUserVar is a variable stored per customer. A missing name is AuthError NOT_FOUND.
func (c *Client) GetUserVar(name string) (string, error) {
	data, err := c.simple("uservar.get", map[string]any{"name": name}, true)
	v, _ := data["value"].(string)
	return v, err
}

// SetUserVar writes a variable of this customer, if the program may change it (otherwise AuthError FORBIDDEN).
func (c *Client) SetUserVar(name, value string) error {
	_, err := c.simple("uservar.set", map[string]any{"name": name, "value": value}, true)
	return err
}

// GetPayload downloads a protected file into memory, decrypted, marked for this customer. A payload is protected on its
// way but not signed with the release key: whoever controls the server can change it. Code that you run from one runs
// what the server sends.
func (c *Client) GetPayload(name string) ([]byte, error) {
	data, err := c.simple("payload.get", map[string]any{"name": name}, true)
	if err != nil {
		return nil, err
	}
	s, ok := data["data"].(string)
	b, err := base64.StdEncoding.DecodeString(s)
	if !ok || err != nil {
		return nil, &IntegrityError{"malformed payload"}
	}
	return b, nil
}

// Call calls one of the company's proxy endpoints through the server.
func (c *Client) Call(name string, params map[string]any) (*ProxyResponse, error) {
	if params == nil {
		params = map[string]any{}
	}
	data, err := c.simple("proxy.call", map[string]any{"name": name, "params": params}, true)
	if err != nil {
		return nil, err
	}
	s, _ := data["body"].(string)
	body, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, &IntegrityError{"malformed proxy response"}
	}
	status, _ := core.Int(data["status"], 0, 999)
	ct, _ := data["content_type"].(string)
	return &ProxyResponse{status, ct, body}, nil
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// Log writes one line (at most 256 characters) to the product's event log.
func (c *Client) Log(message string) error {
	_, err := c.simple("log", map[string]any{"message": cut(message, 256)}, true)
	return err
}

// Selfban bans this user and device for good, if the product allows it. There is no undo from the program.
func (c *Client) Selfban(reason string) error {
	if _, err := c.simple("selfban", map[string]any{"reason": cut(reason, 256)}, false); err != nil {
		return err
	}
	c.stopHeartbeat()
	c.lock()
	defer c.unlock()
	c.dropPass()
	c.destroy()
	c.creds = nil
	return nil
}

// Logout ends the session and stops the heartbeat. The offline pass stays, so that a program which logs out whenever
// it ends can start without a connection; call Forget as well when a person signs out for good.
func (c *Client) Logout() (err error) {
	defer guard(&err)
	c.stopHeartbeat()
	c.lock()
	defer c.unlock()
	defer func() { c.destroy(); c.creds = nil }()
	if c.sess != nil && c.sess.signedIn {
		_, err = c.rpc("logout", nil, false)
	}
	return err
}

// endSession is a sign-out that never fails and does not wait long.
func (c *Client) endSession() {
	c.signalHeartbeat()
	if !c.lockWithin(3 * time.Second) {
		return
	}
	defer c.unlock()
	defer func() { _ = recover() }()
	if c.sess != nil && c.sess.signedIn && c.user != nil {
		c.savePass(true)
		_, _ = c.rpcOnce("logout", map[string]any{}, 4*time.Second)
	}
	c.destroy()
}

// Close signs out if necessary (waiting a few seconds at most) and stops the heartbeat. Call it when the program ends.
func (c *Client) Close() {
	c.endSession()
	c.stopHeartbeat()
	if c.lockWithin(time.Second) {
		c.creds = nil
		c.unlock()
	}
	c.rpcClient.CloseIdleConnections()
	c.fileClient.CloseIdleConnections()
}

// guard turns a panic inside the SDK into an error, so that a mistake in here never ends the host program.
func guard(err *error) {
	if r := recover(); r != nil {
		*err = &SDKError{fmt.Sprintf("internal error in the Wardfix SDK (%T)", r)}
	}
}
