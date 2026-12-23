package wardfix.sdk;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The Wardfix client, protocol {@code wardfix/v1}, as {@code sdk/SPEC.md} describes it. Thread-safe: all calls on a session
 * are one after the other.
 *
 * <pre>
 * WardfixClient client = new WardfixClient(WardfixClient.loadConfig(Path.of("sdk-config.json")), new Options("1.0.0"));
 * User user = client.license(key);
 * ...
 * client.close();
 * </pre>
 *
 * Every answer is checked against the public keys built into the settings; a fake server, an intercepting proxy, a changed
 * or replayed answer is an {@link IntegrityError} and never a success. Updates are checked against the company's release
 * key, which the server never sees. What somebody with full control of the computer, or of the server, can still do is
 * written in the README.
 */
public final class WardfixClient implements AutoCloseable {
    /** The version of this SDK. */
    public static final String SDK_VERSION = "1.0.0";
    private static final System.Logger LOG = System.getLogger("wardfix");
    private static final long SMALL = 4L * 1024 * 1024;
    private static final long LARGE = 700L * 1024 * 1024;
    private static final int STALL = 30;
    private static final long SLOWEST = 16 * 1024;
    private static final Set<String> ERRORS_TO_RAISE = Set.of("RATE_LIMITED", "BLOCKED");
    /** The server is there but gave no verdict. For the offline pass this is the same as not reaching it. */
    private static final Set<String> NO_VERDICT = Set.of("BUSY", "INTERNAL_ERROR");
    /** Refusals that say nothing about whether this customer may use the program: the offline pass stays. */
    private static final Set<String> PASS_STAYS = Set.of("BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "MAINTENANCE", "UPDATE_REQUIRED",
            "SESSION_LIMIT", "LIMIT_REACHED", "INVALID_PARAMS", "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED",
            "NOT_AUTHENTICATED");
    /** These may be about a typing mistake. They count only when the same details were accepted before. */
    private static final Set<String> MAY_BE_A_TYPO = Set.of("INVALID_CREDENTIALS", "BLOCKED", "KEY_USED", "KEY_EXPIRED", "KEY_REQUIRED",
            "USERNAME_TAKEN", "REGISTRATION_CLOSED");
    private static final Set<String> REPORT_LATER = Set.of("BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "BLOCKED", "INSTALLATION_UNKNOWN",
            "MAINTENANCE");
    private static final Pattern PLAIN = Pattern.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u061c\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069]");
    private static final Set<WardfixClient> SIGNED_IN = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    static {
        try {
            // A session left open counts against the customer's limit until it times out.
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                List<WardfixClient> all;
                synchronized (SIGNED_IN) {
                    all = new ArrayList<>(SIGNED_IN);
                }
                for (WardfixClient client : all) {
                    client.endSession();
                }
            }, "wardfix-exit"));
        } catch (IllegalStateException e) {
            // the process is ending already
        }
    }

    private final String server;
    private final String ownerId;
    private final String appId;
    private final Map<String, byte[]> keys = new LinkedHashMap<>();
    private final byte[] releaseKey;
    private final String platform;
    private final String channel;
    private final String version;
    private volatile double timeout;
    private final double heartbeatInterval;
    private final Consumer<String> onInvalid;
    private final byte[] hwid;
    private final String hwidHex;
    private final String clientHash;
    private final Http http;
    private final ReentrantLock lock = new ReentrantLock();
    private final StateFile state;

    private volatile Protocol.Session sess;   // the session somebody signs in with
    private volatile Protocol.Session side;   // a session without sign-in, for updates and notices
    private volatile String[] creds;          // {"login", name, password} or {"license", key}; never stored
    private volatile boolean credsAccepted;   // false: typed in while offline, so they may be wrong
    private volatile String typedName;
    private volatile Long serverTime;
    private volatile User user;
    private volatile AppInfo app;
    private volatile Thread hbThread;
    private volatile CountDownLatch hbStop = new CountDownLatch(0);
    private volatile boolean offline;
    private volatile Map<String, Object> heldFix;  // the security release named in a refused sign-in
    private volatile int noticesWaiting;
    private volatile Map<String, Object> latest;
    private volatile SupportInfo support;
    private volatile Map<String, Object> pass;       // the opened document of the offline pass
    private volatile Map<String, Object> passAnswer; // the pass as the server sent it
    private volatile Long latestSeen;

    // --- settings ---------------------------------------------------------------------------------------------

    /** Reads the dashboard's {@code sdk-config.json}. */
    public static Map<String, Object> loadConfig(Path path) {
        byte[] raw;
        try {
            raw = Files.readAllBytes(path);
        } catch (IOException e) {
            throw new SDKError("cannot read " + path.getFileName() + ": " + e.getClass().getSimpleName());
        }
        try {
            return Json.object(raw);
        } catch (IllegalArgumentException e) {
            throw new SDKError(path.getFileName() + " must contain a JSON object");
        }
    }

    static String serverUrl(String domain) {
        domain = domain.strip();
        while (domain.endsWith("/")) {
            domain = domain.substring(0, domain.length() - 1);
        }
        if (domain.contains("://")) {
            return domain;
        }
        boolean local;
        try {
            local = Protocol.isLocal(Protocol.split("//" + domain).hostname);
        } catch (IllegalArgumentException e) {
            local = false;
        }
        return (local ? "http://" : "https://") + domain;
    }

    private static String str(Object value) {
        if (value == null || value == Json.NULL) {
            return "";
        }
        return value instanceof String ? (String) value : String.valueOf(value);
    }

    private static boolean truthy(Object value) {
        if (value == null || value == Json.NULL || Boolean.FALSE.equals(value)) {
            return false;
        }
        if (value instanceof Number) {
            return ((Number) value).doubleValue() != 0;
        }
        if (value instanceof String) {
            return !((String) value).isEmpty();
        }
        if (value instanceof Map) {
            return !((Map<?, ?>) value).isEmpty();
        }
        if (value instanceof List) {
            return !((List<?>) value).isEmpty();
        }
        return true;
    }

    /**
     * @param config the dashboard's settings ({@link #loadConfig}): server_url (or domain), owner_id, app_id, protocol,
     *               public_keys, release_public_key, channel. A {@code domain} there, or WARDFIX_DOMAIN in the environment,
     *               replaces server_url. Never load these from a server at run time.
     */
    public WardfixClient(Map<String, Object> config, Options options) {
        if (config == null || options == null) {
            throw new SDKError("config and options are required");
        }
        config = new LinkedHashMap<>(config);
        String override = str(config.get("domain")).strip();
        if (override.isEmpty()) {
            override = Objects.requireNonNullElse(System.getenv("WARDFIX_DOMAIN"), "").strip();
        }
        if (!override.isEmpty()) {
            config.put("server_url", serverUrl(override));
        }
        try {
            if (!config.containsKey("server_url") || !config.containsKey("owner_id") || !config.containsKey("app_id")) {
                throw new IllegalArgumentException();
            }
            String url = str(config.get("server_url"));
            while (url.endsWith("/")) {
                url = url.substring(0, url.length() - 1);
            }
            server = url;
            ownerId = str(config.get("owner_id"));
            appId = str(config.get("app_id"));
            List<Object> list = Json.asList(config.get("public_keys"));
            if (list == null) {
                throw new IllegalArgumentException();
            }
            for (Object item : list) {
                Map<String, Object> k = Json.asMap(item);
                if (k == null || !k.containsKey("kid") || !k.containsKey("key")) {
                    throw new IllegalArgumentException();
                }
                keys.put(str(k.get("kid")), Crypto.b64uDecode(str(k.get("key"))));
            }
        } catch (IllegalArgumentException e) {
            throw new SDKError("invalid config: server_url, owner_id, app_id and public_keys are required");
        }
        Object protocol = config.getOrDefault("protocol", 1L);
        if (!(Long.valueOf(1).equals(protocol) || "1".equals(protocol) || Double.valueOf(1).equals(protocol))) {
            throw new SDKError("unsupported protocol version");
        }
        if (keys.isEmpty() || keys.values().stream().anyMatch(k -> k.length != 32)) {
            throw new SDKError("invalid config: public_keys must contain Ed25519 keys");
        }
        byte[] release;
        try {
            Object value = config.get("release_public_key");
            release = Crypto.b64uDecode(truthy(value) ? str(value) : "");
        } catch (IllegalArgumentException e) {
            release = new byte[1];
        }
        if (release.length != 0 && release.length != 32) {
            throw new SDKError("invalid config: release_public_key must be an Ed25519 public key");
        }
        releaseKey = release;
        Protocol.Url parts;
        try {
            parts = Protocol.split(server);
        } catch (IllegalArgumentException e) {
            throw new SDKError("server_url must use https://");
        }
        if (!parts.scheme.equals("https") && !(parts.scheme.equals("http") && Protocol.isLocal(parts.hostname))) {
            throw new SDKError("server_url must use https://");
        }
        if (!Protocol.isText(options.version, Protocol.VERSION)) {
            throw new SDKError("version may contain letters, digits, dots, plus and minus, at most 32 characters");
        }
        version = options.version;
        platform = options.platform != null && !options.platform.isEmpty() ? options.platform : Device.detectPlatform();
        if (!Protocol.isText(platform, Protocol.PLATFORM)) {
            throw new SDKError("platform must be a name such as windows-x64");
        }
        String chosen = options.channel != null && !options.channel.isEmpty() ? options.channel
                : truthy(config.get("channel")) ? str(config.get("channel")) : "stable";
        if (!chosen.equals("stable") && !chosen.equals("beta")) {
            throw new SDKError("channel must be stable or beta");
        }
        channel = chosen;
        timeout = options.timeoutSeconds;
        heartbeatInterval = options.heartbeatSeconds;
        onInvalid = options.onInvalid != null ? options.onInvalid : reason -> System.exit(1);
        hwid = Protocol.hwid(appId, options.fingerprint != null ? options.fingerprint : Device.rawFingerprint());
        hwidHex = Crypto.hex(hwid);
        clientHash = options.clientHashAuto ? Device.programHash() : options.clientHash;
        http = new Http(options.proxy, options.caFile, timeout);
        state = new StateFile(options.stateDirAuto ? Device.defaultStateFolder() : options.stateDir, appId, hwidHex);
        loadPass();
        noticeInstalledUpdate();
    }

    // --- what the program can ask -----------------------------------------------------------------------------

    /** The customer who is signed in, or null. */
    public User user() {
        return user;
    }

    /** What the server said about the product in the last handshake, or null. */
    public AppInfo app() {
        return app;
    }

    /** This device's ID as hex, the value the dashboard shows. */
    public String hwid() {
        return hwidHex;
    }

    /** Unix time of the last signed answer, or null. Compare tier dates with this, not with the computer's clock. */
    public Long serverTime() {
        return serverTime;
    }

    /** Somebody is signed in, or the offline pass stands in for that. */
    public boolean authenticated() {
        return user != null && (sess != null || offline);
    }

    /** True while the program runs on its offline pass. */
    public boolean offline() {
        return offline;
    }

    /** How many security notices wait, as of the last answer. */
    public int noticesWaiting() {
        return noticesWaiting;
    }

    /** {version, sequence, security} of the last check: a hint that {@link #checkUpdate} is worth a call, not checked. */
    public Map<String, Object> latest() {
        Map<String, Object> value = latest;
        return value == null ? null : Collections.unmodifiableMap(value);
    }

    /** Until when the company supports this program, as of the last {@link #checkUpdate}; null before. */
    public SupportInfo support() {
        return support;
    }

    /** Why the state file could not be read or written the last time, or "". The program works all the same. */
    public String stateError() {
        return state.error;
    }

    /** The platform updates must be made for. */
    public String platform() {
        return platform;
    }

    // --- transport --------------------------------------------------------------------------------------------

    private Http.Reply post(String path, byte[] data, String contentType, long limit, Double total) {
        double wait = timeout;
        return http.post(server + path, data, contentType, limit, wait, total == null ? 3 * wait : total);
    }

    private void destroy() {
        sess = null;
        user = null;
        offline = false;
    }

    // --- handshake --------------------------------------------------------------------------------------------

    /** Runs the signed handshake and opens a new session. Sign-ins do this by themselves; you rarely need it. */
    public AppInfo init() {
        lock.lock();
        try {
            destroy();
            open();
            return app;
        } finally {
            lock.unlock();
        }
    }

    private void open() {
        sess = null;
        sess = handshake(false);
    }

    /** A new session. With `update` the server lets a program in that is too old to sign in, so it can get the fix. */
    private Protocol.Session handshake(boolean update) {
        KeyPair pair = Crypto.x25519KeyPair();
        byte[] clientPub = Crypto.x25519PublicBytes(pair.getPublic());
        byte[] clientNonce = Crypto.random(32);
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("v", 1L);
        request.put("owner_id", ownerId);
        request.put("app_id", appId);
        request.put("version", version);
        request.put("hwid", Crypto.b64u(hwid));
        request.put("client_pub", Crypto.b64u(clientPub));
        request.put("client_nonce", Crypto.b64u(clientNonce));
        request.put("kids", new ArrayList<Object>(keys.keySet()).subList(0, Math.min(16, keys.size())));
        if (update) {
            request.put("update", true);
        }
        Http.Reply reply = post("/api/v1/init", Crypto.utf8(Json.write(request)), "application/json", SMALL, null);
        if (reply.status != 200) {
            throw new NetworkError("init failed with HTTP " + reply.status);
        }
        Protocol.Handshake done = Protocol.finishHandshake(reply.body, keys, ownerId, appId, version, hwid, pair.getPrivate(), clientNonce);
        if (done.session == null) {
            raiseFor(done.body.get("code"), done.body.get("message"), done.body);
        }
        Map<String, Object> about = Json.asMap(done.body.get("app"));
        app = new AppInfo(str(about.get("name")), str(about.get("status")), str(about.get("latest_version")), str(about.get("min_version")),
                str(about.get("download_url")), str(about.get("message")));
        sawServerTime(done.body.get("server_time"));
        done.session.opened = System.nanoTime();
        return done.session;
    }

    private static void raiseFor(Object codeValue, Object messageValue, Map<String, Object> whole) {
        String code = codeValue == null || codeValue == Json.NULL ? "ERROR" : str(codeValue);
        String message = str(messageValue);
        Map<String, Object> extra = Json.asMap(whole.get("data")) != null ? Json.asMap(whole.get("data")) : whole;
        if (ERRORS_TO_RAISE.contains(code)) {
            Object wait = extra.get("retry_after");
            throw new RateLimitedError(message, Json.isInt(wait, 0, Protocol.MAX_TIME) ? (Long) wait : 0, code);
        }
        if (code.equals("UPDATE_REQUIRED")) {
            throw new UpdateRequiredError(message, str(extra.get("download_url")));
        }
        if (code.equals("MAINTENANCE")) {
            throw new MaintenanceError(message);
        }
        throw new AuthError(code, message, extra);
    }

    // --- calls ------------------------------------------------------------------------------------------------

    /** One call on `s`. SessionExpiredError and IntegrityError mean that this session must not be used again. */
    private Map<String, Object> exchange(Protocol.Session s, String method, Map<String, Object> params, Double total) {
        long counter = ++s.counter;
        Map<String, Object> call = new LinkedHashMap<>();
        call.put("m", method);
        call.put("p", params);
        byte[] frame = Protocol.encodeRequest(s.kC2s, s.id, counter, Crypto.utf8(Json.write(call)));
        Http.Reply reply = method.equals("payload.get")
                ? post("/api/v1/rpc", frame, "application/octet-stream", LARGE, Math.max(600, 3 * timeout))
                : post("/api/v1/rpc", frame, "application/octet-stream", SMALL, total);
        if (reply.status == 401 || reply.status == 409) {
            throw new SessionExpiredError("session rejected (HTTP " + reply.status + ")");
        }
        if (reply.status == 400) {
            throw new IntegrityError("server rejected the request frame (tampered in transit?)");
        }
        if (reply.status != 200) {
            throw new NetworkError("rpc failed with HTTP " + reply.status);
        }
        byte[] plain = Protocol.decodeResponse(reply.body, s.kS2c, s.pub, s.id, counter);
        Map<String, Object> result;
        try {
            result = Json.object(plain);
        } catch (IllegalArgumentException e) {
            throw new IntegrityError("malformed response");
        }
        if (!result.containsKey("ok")) {
            throw new IntegrityError("malformed response");
        }
        return result;
    }

    private Map<String, Object> rpcOnce(String method, Map<String, Object> params, Double total) {
        lock.lock();
        try {
            Protocol.Session s = sess;
            if (s == null) {
                throw new SessionExpiredError("no session: sign in first");
            }
            try {
                return exchange(s, method, params, total);
            } catch (SessionExpiredError | IntegrityError e) {
                destroy();
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    private static Map<String, Object> dataOf(Map<String, Object> result) {
        Map<String, Object> data = Json.asMap(result.get("data"));
        if (data == null) {
            data = new LinkedHashMap<>();
        }
        if (!Boolean.TRUE.equals(result.get("ok"))) {
            Map<String, Object> whole = new LinkedHashMap<>();
            whole.put("data", data);
            raiseFor(result.get("code"), result.get("message"), whole);
        }
        return data;
    }

    private Map<String, Object> rpc(String method, Map<String, Object> params, boolean retry) {
        lock.lock();
        try {
            Protocol.Session s = sess;
            if (creds != null && s != null && !s.signedIn) {
                sess = null; // a sign-in did not come to an end in it, so for this call it is worth nothing
            }
            Map<String, Object> result;
            try {
                result = rpcOnce(method, params, null);
            } catch (SessionExpiredError e) {
                if (!retry || creds == null) {
                    throw e;
                }
                reauthenticate();
                result = rpcOnce(method, params, null);
            }
            return dataOf(result);
        } finally {
            lock.unlock();
        }
    }

    private static Map<String, Object> params(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    private static Map<String, Object> signInParams(String[] c) {
        return c[0].equals("login") ? params("username", c[1], "password", c[2]) : params("key", c[1]);
    }

    private void reauthenticate() {
        String[] c = creds;
        boolean typed = !credsAccepted;
        sess = null;
        if (!offline) {
            user = null;
        }
        try {
            signIn(c[0], signInParams(c), c, typed);
        } catch (NetworkError e) {
            throw e; // whoever was offline before still is: nothing new was learned
        } catch (SDKError e) {
            String code = e instanceof AuthError ? ((AuthError) e).code() : "";
            if (!NO_VERDICT.contains(code) && !code.equals("RATE_LIMITED")) {
                destroy();
            }
            throw e;
        }
    }

    /** One sign-in at the server. `typed`: a person just entered these details, so they may be wrong. */
    private void signIn(String method, Map<String, Object> given, String[] c, boolean typed) {
        Map<String, Object> p = new LinkedHashMap<>(given);
        p.put("platform", platform);
        if (clientHash != null && !clientHash.isEmpty()) {
            p.put("client_hash", clientHash);
        }
        Map<String, Object> data;
        try {
            if (sess == null) {
                open();
            }
            try {
                data = dataOf(rpcOnce(method, p, null));
            } catch (SessionExpiredError e) {
                // The server drops a session without sign-in after 60 s, e.g. while the person looks for the key.
                if (!typed) {
                    throw e;
                }
                open();
                data = dataOf(rpcOnce(method, p, null));
            }
        } catch (NetworkError e) {
            sess = null; // the server may have signed the user in and only the answer was lost: nobody can tell
            throw e;
        } catch (AuthError e) {
            refused(e, typed);
            throw e;
        }
        Protocol.Session s = sess;
        if (s != null) {
            s.signedIn = true;
        }
        absorb(data);
        creds = c;
        credsAccepted = true;
    }

    private User auth(String method, Map<String, Object> p, String[] c) {
        lock.lock();
        try {
            if (offline || sess == null) {
                destroy(); // somebody new may be signing in
            }
            String before = typedName;
            typedName = c[0].equals("login") ? c[1] : null;
            try {
                signIn(method, p, c, true);
            } catch (NetworkError | AuthError e) {
                // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
                if (method.equals("register") || !continueOffline(e)) {
                    typedName = before; // whoever was signed in still is
                    throw e;
                }
                creds = c;
                credsAccepted = false; // tried again at every heartbeat
            }
            User signedIn = user;
            SIGNED_IN.add(this);
            startHeartbeat();
            if (!offline) {
                sendReport();
            }
            return signedIn;
        } finally {
            lock.unlock();
        }
    }

    // --- what an answer changes -------------------------------------------------------------------------------

    private void sawServerTime(Object value) {
        if (Json.isInt(value, 1, Protocol.MAX_TIME)) {
            serverTime = (Long) value;
            latestSeen = (Long) value; // signed and fresh, so it also puts right a clock that once ran ahead
        }
    }

    private static int toInt(Object value) {
        if (value instanceof Long) {
            return (int) (long) (Long) value;
        }
        if (value instanceof Double) {
            return (int) (double) (Double) value;
        }
        if (value instanceof Boolean) {
            return (Boolean) value ? 1 : 0;
        }
        if (value instanceof String) {
            return Integer.parseInt(((String) value).strip());
        }
        throw new IllegalArgumentException("not a number");
    }

    private static Long timeOf(Object value) {
        return value instanceof Long ? (Long) value : null;
    }

    static User userOf(Object value) {
        Map<String, Object> d = Json.asMap(value);
        if (d == null) {
            throw new IllegalArgumentException();
        }
        List<Tier> tiers = new ArrayList<>();
        Object tierList = d.containsKey("tiers") ? d.get("tiers") : new ArrayList<>();
        if (Json.asList(tierList) == null) {
            throw new IllegalArgumentException();
        }
        for (Object item : Json.asList(tierList)) {
            Map<String, Object> t = Json.asMap(item);
            if (t == null) {
                throw new IllegalArgumentException();
            }
            tiers.add(new Tier(str(t.get("name")), toInt(t.getOrDefault("level", 0L)), timeOf(t.get("expires_at")), truthy(t.get("active"))));
        }
        return new User(str(d.get("username")), toInt(d.getOrDefault("level", 0L)), Collections.unmodifiableList(tiers),
                timeOf(d.get("created_at")), timeOf(d.get("last_login")), false);
    }

    /** Takes over the answer to a successful sign-in or {@code check}. */
    private void absorb(Map<String, Object> data) {
        User u;
        try {
            u = userOf(data.get("user"));
        } catch (IllegalArgumentException e) {
            destroy();
            throw new IntegrityError("malformed answer");
        }
        user = u;
        offline = false;
        heldFix = null;
        sawServerTime(data.get("server_time"));
        if (data.containsKey("latest")) {
            Map<String, Object> l = Json.asMap(data.get("latest"));
            if (l == null) {
                latest = null;
            } else {
                Map<String, Object> hint = new LinkedHashMap<>();
                for (String k : new String[] {"version", "sequence", "security"}) {
                    Object v = l.get(k);
                    hint.put(k, v == Json.NULL ? null : v);
                }
                latest = hint;
            }
        }
        absorbInstallation(data);
        Protocol.Opened opened = Protocol.openPass(data.get("offline_pass"), keys, appId, hwidHex);
        pass = opened.doc;
        passAnswer = opened.doc != null ? Json.asMap(data.get("offline_pass")) : null;
        if (opened.doc != null) {
            long issued = (Long) opened.doc.get("issued_at");
            Long known = serverTime;
            sawServerTime(Math.max(issued, known == null ? 0 : known));
        } else if (!opened.reason.equals("no_pass")) {
            LOG.log(Level.WARNING, "the server sent an offline pass that cannot be used: " + opened.reason);
        }
        savePass(false);
    }

    private void absorbInstallation(Map<String, Object> data) {
        Map<String, Object> inst = StateFile.strings(data.get("installation"), 120, "id", "token");
        Object waiting = data.get("notices");
        noticesWaiting = Json.isInt(waiting, 0, 1L << 31) ? (int) Math.min(Integer.MAX_VALUE, (Long) waiting) : 0;
        if (inst != null && !inst.equals(state.data.get("installation"))) {
            state.change(d -> d.put("installation", inst));
        }
    }

    /** The real server said no. A pass must not outlive that, unless the answer was about something else. */
    private void refused(AuthError e, boolean typed) {
        if (e.handled) {
            return;
        }
        e.handled = true;
        if (e.code().equals("SUBSCRIPTION_EXPIRED")) {
            heldFix = Json.asMap(e.rawData().get("security_release"));
            absorbInstallation(e.rawData());
        }
        if (!PASS_STAYS.contains(e.code()) && !(typed && MAY_BE_A_TYPO.contains(e.code()))) {
            dropPass();
        }
        // The installation token and a download link have no place in an error that a program may log.
        Map<String, Object> kept = new LinkedHashMap<>(e.rawData());
        kept.remove("installation");
        kept.remove("security_release");
        e.setData(kept);
    }

    // --- offline ----------------------------------------------------------------------------------------------

    private void loadPass() {
        Object seen = state.data.get("latest_seen");
        latestSeen = seen instanceof Long ? (Long) seen : null;
        Object answer = state.data.get("offline_pass");
        Protocol.Opened opened = Protocol.openPass(answer, keys, appId, hwidHex);
        pass = opened.doc;
        passAnswer = opened.doc != null ? Json.asMap(answer) : null;
    }

    private static Map<String, Object> withoutDates(Map<String, Object> doc) {
        Map<String, Object> out = new LinkedHashMap<>(doc);
        out.remove("issued_at");
        out.remove("valid_until");
        return out;
    }

    /** Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed. */
    private void savePass(boolean always) {
        Map<String, Object> stored = state.data;
        Object old = stored.get("offline_pass");
        Map<String, Object> current = passAnswer, doc = pass;
        if (current == null || doc == null) {
            if (old != null) {
                dropPass();
            }
            return;
        }
        Map<String, Object> answer = params("pass", current.get("pass"), "sig", current.get("sig"), "kid", current.get("kid"));
        Long seen = latestSeen;
        long storedSeen = stored.get("latest_seen") instanceof Long ? (Long) stored.get("latest_seen") : 0;
        if (!always && old != null) {
            Map<String, Object> before = Protocol.openPass(old, keys, appId, hwidHex).doc;
            if (before != null && withoutDates(before).equals(withoutDates(doc))) {
                long newIssued = (Long) doc.get("issued_at"), oldIssued = (Long) before.get("issued_at");
                if (newIssued - oldIssued >= 0 && newIssued - oldIssued < 3600 && (Long) before.get("valid_until") <= (Long) doc.get("valid_until")
                        && storedSeen <= (seen == null ? 0 : seen)) {
                    return;
                }
            }
        }
        if (!answer.equals(old) || !Objects.equals(stored.get("latest_seen"), seen)) {
            state.change(d -> {
                d.put("offline_pass", answer);
                if (seen != null) {
                    d.put("latest_seen", seen);
                } else {
                    d.remove("latest_seen");
                }
            });
        }
    }

    private void dropPass() {
        pass = null;
        passAnswer = null;
        if (state.data.containsKey("offline_pass")) {
            state.change(d -> d.remove("offline_pass"));
        }
    }

    /** Whether this program could go on without a connection, and for how long. Asks nobody. */
    public OfflineStatus offlineStatus() {
        Map<String, Object> doc = pass;
        if (doc == null) {
            return new OfflineStatus(false, "no_pass", null, 0, 0);
        }
        long now = Clock.now(), until = (Long) doc.get("valid_until");
        Protocol.Judged judged = Protocol.judgePass(doc, now, latestSeen);
        boolean valid = judged.reason.equals("valid");
        return new OfflineStatus(valid, judged.reason, until, valid ? until - now : 0, judged.level);
    }

    /** After `e`, go on with the offline pass if there is one. False: `e` stands. */
    private boolean continueOffline(SDKError e) {
        String code = e instanceof AuthError ? ((AuthError) e).code() : "";
        if (!(e instanceof NetworkError) && !NO_VERDICT.contains(code)) {
            return false;
        }
        OfflineStatus status = offlineStatus();
        if (e instanceof NetworkError) {
            ((NetworkError) e).offline = status.usable() ? "" : status.reason();
        }
        Map<String, Object> doc = pass;
        String typed = typedName;
        // The name can be compared here. A password or a key cannot be checked without the server.
        if (!status.usable() || doc == null
                || (typed != null && !typed.toLowerCase(java.util.Locale.ROOT).equals(((String) doc.get("user")).toLowerCase(java.util.Locale.ROOT)))) {
            if (e instanceof NetworkError && status.usable()) {
                ((NetworkError) e).offline = "other_user";
            }
            return false;
        }
        long now = Clock.now();
        List<Tier> tiers = new ArrayList<>();
        for (Object item : Json.asList(doc.get("tiers"))) {
            Map<String, Object> t = Json.asMap(item);
            Long expires = timeOf(t.get("expires_at"));
            tiers.add(new Tier((String) t.get("name"), (int) (long) (Long) t.get("level"), expires, expires == null || expires > now));
        }
        user = new User((String) doc.get("user"), status.level(), Collections.unmodifiableList(tiers), null, null, true);
        offline = true;
        Long seen = latestSeen;
        if (now > (seen == null ? 0 : seen)) {
            latestSeen = now;
            Object storedSeen = state.data.get("latest_seen");
            if (now - (storedSeen instanceof Long ? (Long) storedSeen : 0) >= Protocol.CLOCK_TOLERANCE) {
                state.change(d -> d.put("latest_seen", now));
            }
        }
        return true;
    }

    /**
     * Removes the offline pass, the installation token and a waiting report from this computer, e.g. when somebody leaves a
     * shared one. The number of the installed release and the release key stay: they protect against old versions.
     */
    public void forget() {
        lock.lock();
        try {
            pass = null;
            passAnswer = null;
            state.change(d -> {
                d.remove("offline_pass");
                d.remove("installation");
                d.remove("report");
            });
        } finally {
            lock.unlock();
        }
    }

    // --- signing in -------------------------------------------------------------------------------------------

    /** Creates an account. {@code key} is needed when the product is in key mode; otherwise null. */
    public User register(String username, String password, String key) {
        Map<String, Object> p = params("username", username, "password", password);
        if (key != null && !key.isEmpty()) {
            p.put("key", key);
        }
        return auth("register", p, new String[] {"login", username, password});
    }

    /** Signs in with an account. Without a connection the offline pass of the same account stands in; the password cannot be checked then. */
    public User login(String username, String password) {
        return auth("login", params("username", username, "password", password), new String[] {"login", username, password});
    }

    /** Signs in with a license key alone; the account is made on first use. Without a connection the offline pass of this device stands in. */
    public User license(String key) {
        return auth("license", params("key", key), new String[] {"license", key});
    }

    /** Adds another key's tier and time to the customer who is signed in. */
    public User redeem(String key) {
        Map<String, Object> data = rpc("redeem", params("key", key), true);
        try {
            user = userOf(data.get("user"));
        } catch (IllegalArgumentException e) {
            throw new IntegrityError("malformed answer");
        }
        return user;
    }

    /** Checks access again now. The heartbeat does this by itself. Offline with a good pass, the user comes back with {@code offline} set. */
    public User check() {
        lock.lock();
        try {
            try {
                absorb(rpc("check", params("platform", platform), true));
            } catch (NetworkError | AuthError e) {
                if (e instanceof AuthError) {
                    refused((AuthError) e, false);
                }
                if (creds == null || !continueOffline(e)) {
                    throw e;
                }
            }
            return user;
        } finally {
            lock.unlock();
        }
    }

    /** A variable of the product, set in the dashboard (its minimum level applies). */
    public String getVar(String name) {
        return str(rpc("var.get", params("name", name), true).getOrDefault("value", ""));
    }

    /** A variable stored for this customer. Missing names: {@code AuthError} NOT_FOUND. */
    public String getUserVar(String name) {
        return str(rpc("uservar.get", params("name", name), true).getOrDefault("value", ""));
    }

    /** Writes a variable of this customer, if the program may change it (otherwise {@code AuthError} FORBIDDEN). */
    public void setUserVar(String name, String value) {
        rpc("uservar.set", params("name", name, "value", value), true);
    }

    /**
     * A protected file, in memory, decrypted, marked for this customer. It is protected on its way but not signed with your
     * release key: whoever controls the server can change it. If you run it as code, you run what the server sends.
     */
    public byte[] getPayload(String name) {
        Map<String, Object> data = rpc("payload.get", params("name", name), true);
        try {
            return Base64.getDecoder().decode((String) data.get("data"));
        } catch (RuntimeException e) {
            throw new IntegrityError("malformed payload");
        }
    }

    /** Calls one of your proxy endpoints through the server. Your secrets stay on your server. */
    public ProxyResponse call(String name, Map<String, Object> parameters) {
        Map<String, Object> data = rpc("proxy.call", params("name", name, "params", parameters == null ? new LinkedHashMap<>() : parameters), true);
        byte[] body;
        int status;
        try {
            body = Base64.getDecoder().decode(str(data.getOrDefault("body", "")));
            status = toInt(data.getOrDefault("status", 0L));
        } catch (RuntimeException e) {
            throw new IntegrityError("malformed proxy response");
        }
        return new ProxyResponse(status, str(data.get("content_type")), body);
    }

    /** Writes one line (at most 256 characters) to the product's event log. */
    public void log(String message) {
        rpc("log", params("message", cut(message, 256)), true);
    }

    private static String cut(String text, int most) {
        text = text == null ? "" : text;
        return text.length() <= most ? text : text.substring(0, most);
    }

    /** Bans this customer and device for good, if the product allows it. There is no undo from the program. */
    public void selfban(String reason) {
        rpc("selfban", params("reason", cut(reason, 256)), false);
        stopHeartbeat();
        dropPass();
        destroy();
        creds = null;
    }

    /** Ends the session now and stops the heartbeat. The offline pass stays; call {@link #forget} as well when a person leaves for good. */
    public void logout() {
        stopHeartbeat();
        lock.lock();
        try {
            Protocol.Session s = sess;
            if (s != null && s.signedIn) {
                rpc("logout", new LinkedHashMap<>(), false);
            }
        } finally {
            destroy();
            creds = null;
            lock.unlock();
        }
    }

    /** Best-effort logout that never throws and does not wait long. */
    private void endSession() {
        hbStop.countDown();
        SIGNED_IN.remove(this);
        try {
            if (!lock.tryLock(3, TimeUnit.SECONDS)) {
                return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        double limit = timeout;
        try {
            Protocol.Session s = sess;
            if (s != null && s.signedIn && user != null) {
                savePass(true);
                timeout = Math.min(timeout, 3);
                rpcOnce("logout", new LinkedHashMap<>(), 4.0);
            }
        } catch (RuntimeException e) {
            // best effort
        } finally {
            timeout = limit;
            destroy();
            lock.unlock();
        }
    }

    /** Signs out if necessary (waiting a few seconds at most) and stops the heartbeat. */
    @Override
    public void close() {
        endSession();
        stopHeartbeat();
        creds = null;
        http.close();
    }

    // --- updates and notices: also without a sign-in ----------------------------------------------------------

    /** A call that works before a sign-in too: on the signed-in session if there is one, otherwise on a side session. */
    private Map<String, Object> openCall(String method, Map<String, Object> given) {
        lock.lock();
        try {
            if (sess != null && user != null && !offline) {
                try {
                    return dataOf(rpcOnce(method, given, null));
                } catch (SessionExpiredError e) {
                    // the next check signs in again; this call goes on without
                }
            }
            Map<String, Object> p = new LinkedHashMap<>(given);
            Map<String, Object> inst = Json.asMap(state.data.get("installation"));
            if (inst != null && truthy(inst.get("token"))) {
                p.put("installation", inst.get("token"));
            }
            Map<String, Object> result = null;
            for (boolean fresh : new boolean[] {false, true}) {
                Protocol.Session s = side;
                if (fresh || s == null || System.nanoTime() - s.opened > TimeUnit.SECONDS.toNanos(50)) { // it lives for 60 s
                    side = null;
                    side = handshake(true);
                }
                try {
                    result = exchange(side, method, p, null);
                    break;
                } catch (SessionExpiredError | IntegrityError e) {
                    side = null;
                    if (fresh || e instanceof IntegrityError) {
                        throw e;
                    }
                }
            }
            if ("INSTALLATION_UNKNOWN".equals(result.get("code"))) {
                state.change(d -> d.remove("installation"));
            }
            return dataOf(result);
        } finally {
            lock.unlock();
        }
    }

    @SuppressWarnings("unchecked")
    private Protocol.Verdict judge(Object offer, Object changes) {
        Object stored = state.data.get("key_changes");
        List<Map<String, Object>> known = stored instanceof List ? (List<Map<String, Object>>) stored : new ArrayList<>();
        Protocol.KeyChain chain = Protocol.currentReleaseKey(appId, releaseKey, known, changes);
        if (!chain.used.equals(known)) { // kept before the release is looked at: it is often still signed with the old key
            List<Object> keep = new ArrayList<>(chain.used);
            state.change(d -> d.put("key_changes", keep));
        }
        if (offer == null || offer == Json.NULL) {
            return new Protocol.Verdict("none", new LinkedHashMap<>());
        }
        Long known2 = serverTime;
        Protocol.Verdict verdict = Protocol.checkRelease(offer, chain.key, appId, platform, channel, version, StateFile.sequence(state.data),
                Math.max(Clock.now(), known2 == null ? 0 : known2), StateFile.text(state.data.get("installed_version")));
        if (verdict.result.equals("current")) {
            rememberInstalled((Long) verdict.manifest.get("sequence"), (String) verdict.manifest.get("version"));
        }
        return verdict;
    }

    private void rememberInstalled(long sequence, String installed) {
        Map<String, Object> d = state.data;
        if (sequence > StateFile.sequence(d) || !Protocol.newerVersion(StateFile.text(d.get("installed_version")), installed)
                .equals(d.get("installed_version"))) {
            state.change(x -> StateFile.markInstalled(x, sequence, installed));
        }
    }

    /**
     * The newest release for this computer if it is newer than this program, otherwise null. Works without a sign-in.
     * {@code key} is a license key somebody typed in (or null): it opens the download on a computer that never signed in.
     * Throws {@link UpdateError} when an update cannot be trusted. That is not "no update": show it.
     */
    public Update checkUpdate(String key) {
        lock.lock();
        try {
            Map<String, Object> p = params("platform", platform, "channel", channel);
            if (key != null && !key.isEmpty()) {
                p.put("key", key);
            }
            Map<String, Object> data = openCall("release.latest", p);
            sawServerTime(data.get("server_time"));
            Map<String, Object> about = Json.asMap(data.get("support"));
            if (about != null) {
                Object ends = about.get("ends_at");
                support = new SupportInfo(Json.isInt(ends, 0, Protocol.MAX_TIME) ? (Long) ends : null, Boolean.TRUE.equals(about.get("ended")));
            }
            Object offer = data.get("release");
            Object changes = data.containsKey("key_changes") ? data.get("key_changes") : new ArrayList<>();
            Protocol.Verdict verdict = judge(offer, changes);
            Map<String, Object> held = heldFix;
            Map<String, Object> offered = Json.asMap(offer);
            if (held != null && !verdict.result.equals("current") && !(offered != null && truthy(offered.get("download")))) {
                // The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
                Protocol.Verdict fix = judge(held, changes);
                if (fix.result.equals("update")) {
                    offer = held;
                    verdict = fix;
                }
            }
            sendReport();
            return verdict.result.equals("update") ? asUpdate(Json.asMap(offer), verdict.manifest) : null;
        } finally {
            lock.unlock();
        }
    }

    /** The same as {@code checkUpdate(null)}. */
    public Update checkUpdate() {
        return checkUpdate(null);
    }

    private static String plain(Object value) {
        return value instanceof String ? PLAIN.matcher((String) value).replaceAll("") : "";
    }

    private static Update asUpdate(Map<String, Object> offer, Map<String, Object> manifest) {
        Object published = offer.get("published_at");
        String refused = Json.asMap(offer.get("download")) != null ? ""
                : "LICENSE_EXPIRED".equals(offer.get("download_refused")) ? "LICENSE_EXPIRED" : "LOGIN_REQUIRED";
        return new Update(str(offer.get("id")), manifest, plain(offer.get("notes")),
                Json.isInt(published, 0, Protocol.MAX_TIME) ? (Long) published : null, refused, offer);
    }

    /** {@link #downloadUpdate(Update, Path, BiConsumer)} into the default folder, without progress. */
    public Path downloadUpdate(Update update) {
        return downloadUpdate(update, null, null);
    }

    /**
     * Fetches the file, checks size and SHA-256 from the disk, and returns its path. It does not run, install or unpack
     * anything. Blocks until the file is there, so call it from a worker thread. An interrupted download goes on where it
     * stopped, if the server can do that. {@code progress(done, total)} is called now and then; an exception from it stops
     * the download and reaches you. The file gets a folder of its own under {@code folder} (default: next to the state file).
     */
    public Path downloadUpdate(Update update, Path folder, BiConsumer<Long, Long> progress) {
        Map<String, Object> manifest;
        lock.lock();
        try {
            manifest = judge(update.offer, new ArrayList<>()).manifest;
        } finally {
            lock.unlock();
        }
        if (!update.downloadRefused.isEmpty()) {
            throw new UpdateError(update.downloadRefused);
        }
        long size = (Long) manifest.get("size");
        String sha = (String) manifest.get("sha256");
        Path target;
        try {
            target = (folder != null ? folder : state.folder != null ? state.folder.resolve("downloads")
                    : Files.createTempDirectory("wardfix-")).toAbsolutePath();
        } catch (IOException e) {
            throw new UpdateError("CANNOT_WRITE");
        }
        String name = manifest.get("sequence") + "-" + sha.substring(0, 16);
        Path finished = target.resolve(name).resolve((String) manifest.get("file_name"));
        Path part = target.resolve(name + ".part");
        try {
            StateFile.createFolder(target);
            try (StateFile.Lock held = StateFile.Lock.take(target.resolve("wardfix-download.lock"), 0)) {
                if (!held.held) {
                    throw new UpdateError("DOWNLOAD_BUSY");
                }
                if (Protocol.fileProblem(finished, size, sha) != null) {
                    StateFile.delete(finished);
                    fetch(update, manifest, part, progress);
                    StateFile.createFolder(finished.getParent());
                    StateFile.patiently(() -> Files.move(part, finished, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE));
                }
                tidy(target, name);
            }
        } catch (UpdateError e) {
            if (e.code().equals("WRONG_SIZE") || e.code().equals("WRONG_HASH")) {
                report(update.id, "failed", e.code());
            }
            throw e;
        } catch (IOException e) {
            throw new UpdateError(diskProblem(e));
        }
        lock.lock();
        try {
            Map<String, Object> done = params("release_id", update.id, "version", manifest.get("version"), "sequence", manifest.get("sequence"));
            state.change(d -> d.put("update", done));
            report(update.id, "downloaded", "");
        } finally {
            lock.unlock();
        }
        return finished;
    }

    private static String diskProblem(IOException e) {
        String text = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
        return text.contains("space") || text.contains("quota") ? "DISK_FULL" : "CANNOT_WRITE";
    }

    private static long size(Path path) {
        try {
            return Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).size();
        } catch (IOException e) {
            return 0;
        }
    }

    /** Removes what earlier updates left behind. Only names this SDK makes. */
    private static void tidy(Path folder, String keep) {
        List<Path> names;
        try (Stream<Path> list = Files.list(folder)) {
            names = list.collect(java.util.stream.Collectors.toList());
        } catch (IOException | RuntimeException e) {
            return;
        }
        for (Path path : names) {
            String name = path.getFileName().toString();
            if (name.matches("[0-9]{1,10}-[0-9a-f]{16}(\\.part)?") && !name.replace(".part", "").equals(keep)) {
                if (name.endsWith(".part")) {
                    StateFile.delete(path);
                } else {
                    deleteTree(path);
                }
            }
        }
    }

    private static void deleteTree(Path path) {
        try (Stream<Path> walk = Files.walk(path)) {
            List<Path> all = walk.collect(java.util.stream.Collectors.toList());
            Collections.reverse(all);
            for (Path p : all) {
                StateFile.delete(p);
            }
        } catch (IOException | RuntimeException e) {
            // left behind
        }
    }

    /** Brings `part` to the signed size and content, or throws and leaves at most a piece that can be continued. */
    private void fetch(Update update, Map<String, Object> manifest, Path part, BiConsumer<Long, Long> progress) throws IOException {
        long size = (Long) manifest.get("size");
        boolean refreshed = false;
        while (true) {
            long have = size(part);
            if (have > size) {
                StateFile.delete(part);
                have = 0;
            }
            try {
                if (have < size) {
                    stream(update.offer, manifest, part, have, progress);
                }
            } catch (UpdateError e) {
                if (!e.code().equals("LINK_EXPIRED") || refreshed) {
                    throw e;
                }
                refreshed = true;
                refreshLink(update, manifest);
                continue;
            }
            String problem = Protocol.fileProblem(part, size, (String) manifest.get("sha256"));
            if (problem == null) {
                return;
            }
            StateFile.delete(part);
            if (have == 0) {
                throw new UpdateError(problem);
            }
            // The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
        }
    }

    private void refreshLink(Update update, Map<String, Object> manifest) {
        Update fresh = checkUpdate(null);
        if (fresh == null || !fresh.sha256.equals(manifest.get("sha256")) || !fresh.canDownload()) {
            throw new UpdateError("LINK_EXPIRED");
        }
        update.offer = fresh.offer;
    }

    private static String join(String base, String location) {
        if (location.isEmpty()) {
            return base;
        }
        try {
            return Http.uri(base).resolve(Http.uri(location)).toString();
        } catch (RuntimeException e) {
            throw new UpdateError("BAD_LINK");
        }
    }

    private Http.Stream openDownload(Map<String, Object> offer, long have) {
        Map<String, Object> download = Json.asMap(offer.get("download"));
        Protocol.Address address = Protocol.downloadAddress(server, download != null ? download.get("url") : null);
        Map<String, String> headers = have > 0 ? Map.of("Range", "bytes=" + have + "-") : Map.of();
        String url = address.url;
        long limit = Http.millis(3 * timeout + STALL);
        for (int i = 0; i < 6; i++) {
            Http.Stream response = http.open("GET", url, headers, null, limit, limit);
            int status = response.status;
            if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
                return response;
            }
            String location = response.header("Location");
            response.close();
            if (address.own) {
                throw new UpdateError("BAD_LINK"); // the license server sends the file itself
            }
            // Other servers may send us on, also to another host: no secret goes along, and the signature decides.
            url = Protocol.externalAddress(server, join(url, location));
        }
        throw new UpdateError("BAD_LINK");
    }

    private static final Pattern RANGE = Pattern.compile("bytes ([0-9]{1,18})-[0-9]{1,18}/([0-9]{1,18})");

    private void stream(Map<String, Object> offer, Map<String, Object> manifest, Path part, long have, BiConsumer<Long, Long> progress)
            throws IOException {
        long size = (Long) manifest.get("size");
        try (Http.Stream response = openDownload(offer, have)) {
            int status = response.status;
            if (status == 206) {
                Matcher span = RANGE.matcher(response.header("Content-Range"));
                if (have == 0 || !span.matches() || Long.parseLong(span.group(1)) != have || Long.parseLong(span.group(2)) != size) {
                    StateFile.delete(part);
                    throw new NetworkError("the server sent another part of the file");
                }
            } else if (status == 200) {
                have = 0;
            } else if (status == 416) {
                StateFile.delete(part);
                throw new NetworkError("the download cannot be continued; try again");
            } else if (status == 404 || status == 410) {
                throw new UpdateError("LINK_EXPIRED");
            } else if (status == 429) {
                String wait = response.header("Retry-After");
                throw new RateLimitedError("Too many downloads. Try again later.", wait.matches("[0-9]{1,9}") ? Long.parseLong(wait) : 0,
                        "RATE_LIMITED");
            } else {
                throw new NetworkError("download failed with HTTP " + status);
            }
            Long expected = Http.length(response.header("Content-Length"));
            if (expected != null && have + expected != size) {
                StateFile.delete(part);
                throw new UpdateError("WRONG_SIZE");
            }
            if (Files.getFileStore(part.getParent()).getUsableSpace() < size - have) {
                throw new UpdateError("DISK_FULL");
            }
            if (have == 0) {
                StateFile.delete(part);
            }
            Set<StandardOpenOption> options = new HashSet<>(Arrays.asList(StandardOpenOption.WRITE, StandardOpenOption.APPEND));
            if (have == 0) {
                options.add(StandardOpenOption.CREATE_NEW);
            }
            long giveUp = System.nanoTime() + TimeUnit.SECONDS.toNanos(600 + (size - have) / SLOWEST);
            try (FileChannel out = FileChannel.open(part, withNoFollow(options), StateFile.privateFile())) {
                while (true) {
                    byte[] block = response.next(STALL * 1000L);
                    if (block == null) {
                        break;
                    }
                    have += block.length;
                    if (have > size) {
                        break;
                    }
                    java.nio.ByteBuffer buffer = java.nio.ByteBuffer.wrap(block);
                    while (buffer.hasRemaining()) {
                        out.write(buffer);
                    }
                    if (progress != null) {
                        progress.accept(have, size);
                    }
                    if (System.nanoTime() > giveUp) {
                        throw new UpdateError("DOWNLOAD_TOO_SLOW");
                    }
                }
                out.force(true);
            }
            if (have > size) {
                StateFile.delete(part);
                throw new UpdateError("WRONG_SIZE");
            }
            if (have < size) {
                throw new NetworkError("the download was cut short");
            }
        } catch (IOException e) {
            if (diskProblem(e).equals("DISK_FULL")) {
                StateFile.delete(part);
            }
            throw e;
        }
    }

    private static Set<java.nio.file.OpenOption> withNoFollow(Set<StandardOpenOption> options) {
        Set<java.nio.file.OpenOption> all = new HashSet<>(options);
        all.add(LinkOption.NOFOLLOW_LINKS);
        return all;
    }

    /** Checks a downloaded file again, e.g. right before you start it. {@link UpdateError} when it is not the signed one. */
    public void verifyFile(Path path, Update update) {
        Map<String, Object> manifest;
        lock.lock();
        try {
            manifest = judge(update.offer, new ArrayList<>()).manifest;
        } finally {
            lock.unlock();
        }
        String problem = Protocol.fileProblem(path, (Long) manifest.get("size"), (String) manifest.get("sha256"));
        if (problem != null) {
            throw new UpdateError(problem);
        }
    }

    /**
     * Tells the company what became of an update: "downloaded", "installed" or "failed". {@code downloadUpdate} reports
     * "downloaded" itself, and the new version reports "installed" at its start. {@code detail}: a short text without personal
     * data. False: not delivered yet; the SDK tries again at the next contact.
     */
    public boolean reportUpdate(Update update, String result, String detail) {
        if (!"downloaded".equals(result) && !"installed".equals(result) && !"failed".equals(result)) {
            throw new IllegalArgumentException("state must be downloaded, installed or failed");
        }
        lock.lock();
        try {
            if (result.equals("installed")) {
                rememberInstalled(update.sequence, update.version);
                state.change(d -> d.remove("update"));
            }
            return report(update.id, result, detail == null ? "" : detail);
        } finally {
            lock.unlock();
        }
    }

    private boolean report(String releaseId, String result, String detail) {
        lock.lock();
        try {
            Map<String, Object> r = params("release_id", releaseId, "state", result, "detail", cut(detail, 200));
            state.change(d -> d.put("report", r));
            return sendReport();
        } finally {
            lock.unlock();
        }
    }

    /** Delivers the waiting report. Never throws: a lost report must not stop an update or a sign-in. */
    private boolean sendReport() {
        Map<String, Object> r = Json.asMap(state.data.get("report"));
        if (r == null) {
            return true;
        }
        try {
            openCall("update.result", new LinkedHashMap<>(r));
        } catch (AuthError e) {
            if (REPORT_LATER.contains(e.code())) {
                return false;
            }
        } catch (RuntimeException e) {
            return false;
        }
        state.change(d -> {
            if (r.equals(d.get("report"))) {
                d.remove("report");
            }
        });
        return true;
    }

    /** The version that was downloaded is the one that runs now: the installation worked. */
    private void noticeInstalledUpdate() {
        Map<String, Object> u = Json.asMap(state.data.get("update"));
        if (u != null && version.equals(u.get("version"))) {
            state.change(d -> {
                StateFile.markInstalled(d, (Long) u.get("sequence"), (String) u.get("version"));
                d.put("report", params("release_id", u.get("release_id"), "state", "installed", "detail", ""));
                d.remove("update");
            });
        }
    }

    /** Security notices for this installation, oldest first. Show each one as plain text (never as HTML), then call {@link #noticeShown}. */
    public List<Notice> notices(String language) {
        Object found = openCall("notice.list", params("language", cut(language == null ? "en" : language, 16))).get("notices");
        List<Notice> out = new ArrayList<>();
        List<Object> list = Json.asList(found);
        for (Object item : list == null ? new ArrayList<>() : list) {
            Map<String, Object> n = Json.asMap(item);
            if (n == null || !Protocol.isText(n.get("id"), Protocol.ID)) {
                continue;
            }
            List<String> versions = new ArrayList<>();
            List<Object> given = Json.asList(n.get("versions"));
            if (given != null) {
                for (Object v : given) {
                    versions.add(plain(v));
                }
            }
            Object created = n.get("created_at");
            out.add(new Notice((String) n.get("id"), Json.isInt(created, 0, Protocol.MAX_TIME) ? (Long) created : 0, plain(n.get("severity")),
                    Boolean.TRUE.equals(n.get("exploited")), plain(n.get("subject")), plain(n.get("body")), Collections.unmodifiableList(versions),
                    plain(n.get("fixed_in")), plain(n.get("release_id"))));
        }
        return out;
    }

    /** The person has seen this notice. */
    public void noticeShown(Notice notice) {
        openCall("notice.shown", params("id", notice.id()));
        noticesWaiting = Math.max(0, noticesWaiting - 1);
    }

    // --- heartbeat --------------------------------------------------------------------------------------------

    private void startHeartbeat() {
        if (heartbeatInterval <= 0) {
            return;
        }
        Thread running = hbThread;
        if (running != null && running.isAlive()) {
            return;
        }
        CountDownLatch stop = new CountDownLatch(1); // one for each thread: a thread that is still ending keeps its own
        hbStop = stop;
        Thread thread = new Thread(() -> heartbeat(stop), "wardfix-heartbeat");
        thread.setDaemon(true); // never keeps the process alive
        hbThread = thread;
        thread.start();
    }

    private void stopHeartbeat() {
        hbStop.countDown();
        Thread t = hbThread;
        if (t != null && t != Thread.currentThread()) {
            try {
                t.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        hbThread = null;
    }

    private void heartbeat(CountDownLatch stop) {
        try {
            int failures = 0;
            long last = Clock.now();
            // A slightly random interval keeps thousands of programs from asking in the same second after an outage.
            while (!stop.await(Http.millis(heartbeatInterval * ThreadLocalRandom.current().nextDouble(0.9, 1.1)), TimeUnit.MILLISECONDS)) {
                if (Clock.now() - last > 2 * heartbeatInterval + 60) {
                    failures = 0; // the computer slept: give the network time to come back
                }
                String reason = beat();
                last = Clock.now();
                if (stop.getCount() == 0) {
                    return; // closed while the call was running
                }
                if (reason.equals("again")) {
                    failures++;
                    if (failures < 3) {
                        continue;
                    }
                    String why = offlineStatus().reason();
                    reason = why.equals("expired") ? "OFFLINE_EXPIRED" : why.equals("clock_turned_back") ? "CLOCK_TURNED_BACK" : "NETWORK";
                } else if (reason.isEmpty()) {
                    failures = 0;
                    continue;
                }
                invalid(reason);
                return;
            }
        } catch (Throwable e) {
            LOG.log(Level.ERROR, "heartbeat ended: " + e.getClass().getSimpleName()); // a mistake in here must not end the host program
        }
    }

    /** "" = fine, "again" = nobody answered and the pass does not help, anything else = access ended for this reason. */
    private String beat() {
        try {
            check();
            return "";
        } catch (NetworkError e) {
            return "again";
        } catch (AuthError e) {
            if (e.code().equals("RATE_LIMITED")) {
                return ""; // asked too often (many customers behind one address), not a verdict on the license
            }
            return NO_VERDICT.contains(e.code()) ? "again" : e.code();
        } catch (SDKError e) {
            return e.getClass().getSimpleName();
        } catch (RuntimeException e) {
            LOG.log(Level.ERROR, "heartbeat failed: " + e.getClass().getSimpleName());
            return "again";
        }
    }

    private void invalid(String reason) {
        destroy();
        hbThread = null; // this thread ends here; a sign-in inside onInvalid starts a new one
        try {
            onInvalid.accept(reason);
        } catch (RuntimeException e) {
            LOG.log(Level.ERROR, "onInvalid failed: " + e.getClass().getSimpleName());
        }
    }

    // --- for the conformance driver and the tests only ---------------------------------------------------------

    static Map<String, byte[]> keysOf(Map<String, Object> keys) {
        Map<String, byte[]> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : keys.entrySet()) {
            out.put(entry.getKey(), Crypto.b64uDecode(entry.getValue()));
        }
        return out;
    }

    static Path pathOf(String text) {
        return Paths.get(text);
    }
}
