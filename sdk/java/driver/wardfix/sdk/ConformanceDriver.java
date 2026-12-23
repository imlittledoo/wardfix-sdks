package wardfix.sdk;

import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The small program through which sdk/conformance/run.py drives this SDK (SPEC.md section 15). One JSON object per line in,
 * one per line out. Only for tests: it moves the SDK's clock and speaks about its insides, so it lives in the SDK's package.
 */
public final class ConformanceDriver {
    /** {@code download}, {@code verify_file} or {@code report} without an update from {@code check_update}. */
    static final class NoUpdate extends SDKError {
        private static final long serialVersionUID = 1L;

        NoUpdate() {
            super("no update");
        }
    }

    private WardfixClient client;
    private Update update;
    private Map<String, Notice> notices = new LinkedHashMap<>();
    private List<String> invalid = Collections.synchronizedList(new ArrayList<>());

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    private static String text(Map<String, Object> a, String name) {
        Object value = a.get(name);
        return value == null || value == Json.NULL ? null : (String) value;
    }

    private static double number(Map<String, Object> a, String name, double otherwise) {
        Object value = a.get(name);
        return value instanceof Number ? ((Number) value).doubleValue() : otherwise;
    }

    private static Object raw(Object value) {
        return value == Json.NULL ? null : value;
    }

    // --- vectors ----------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    static Map<String, Object> vector(String group, Map<String, Object> c) throws Exception {
        try {
            switch (group) {
                case "base64url":
                    try {
                        return map("hex", Crypto.hex(Crypto.b64uDecode(c.get("text"))));
                    } catch (IllegalArgumentException e) {
                        return map("error", "INVALID");
                    }
                case "device_id":
                    return map("hwid", Crypto.hex(Protocol.hwid(text(c, "app_id"), Crypto.hex(text(c, "raw_fingerprint_hex")))));
                case "version_order":
                    return map("older", Protocol.versionOlder(text(c, "a"), text(c, "b")));
                case "file_name":
                    return map("allowed", Protocol.safeFileName(c.get("name")));
                case "download_address": {
                    Protocol.Address address = Protocol.downloadAddress(text(c, "server_url"), c.get("url"));
                    return map("address", address.url, "own", address.own);
                }
                case "file": {
                    Path folder = Files.createTempDirectory("wardfix-vector-");
                    Path file = folder.resolve("file");
                    try {
                        Files.write(file, Crypto.b64uDecode(c.get("content_b64u")));
                        String problem = Protocol.fileProblem(file, (Long) c.get("size"), text(c, "sha256"));
                        return map("result", problem == null ? "ok" : problem);
                    } finally {
                        Files.deleteIfExists(file);
                        Files.deleteIfExists(folder);
                    }
                }
                case "handshake": {
                    Protocol.Handshake done = Protocol.finishHandshake(Crypto.utf8(text(c, "answer_utf8")),
                            WardfixClient.keysOf(Json.asMap(c.get("public_keys"))), text(c, "owner_id"), text(c, "app_id"), text(c, "version"),
                            Crypto.hex(text(c, "hwid")), Crypto.x25519Private(Crypto.hex(text(c, "client_private"))), Crypto.hex(text(c, "client_nonce")));
                    if (done.session == null) {
                        return map("ok", false, "code", done.body.containsKey("code") ? raw(done.body.get("code")) : "ERROR");
                    }
                    return map("ok", true, "k_c2s", Crypto.hex(done.session.kC2s), "k_s2c", Crypto.hex(done.session.kS2c), "session_id",
                            Crypto.hex(done.session.id), "server_time", raw(done.body.get("server_time")));
                }
                case "call_request":
                    return map("frame", Crypto.hex(Protocol.encodeRequest(Crypto.hex(text(c, "k_c2s")), Crypto.hex(text(c, "session_id")),
                            (Long) c.get("counter"), Crypto.utf8(text(c, "plaintext_utf8")))));
                case "call_answer": {
                    byte[] plain = Protocol.decodeResponse(Crypto.hex(text(c, "frame")), Crypto.hex(text(c, "k_s2c")),
                            Crypto.b64uDecode(c.get("public_key")), Crypto.hex(text(c, "session_id")), (Long) c.get("counter"));
                    return map("plaintext_utf8", new String(plain, StandardCharsets.UTF_8));
                }
                case "key_changes":
                    return map("key_id", Protocol.keyId(Protocol.followKeyChanges(text(c, "app_id"), Crypto.b64uDecode(c.get("built_in")),
                            c.get("changes")).key));
                case "release": {
                    Map<String, Object> answer = Json.asMap(c.get("answer"));
                    Protocol.KeyChain chain = Protocol.currentReleaseKey(text(c, "app_id"), Crypto.b64uDecode(c.get("built_in")), new ArrayList<>(),
                            answer.get("key_changes"));
                    Object release = answer.get("release");
                    if (release == null || release == Json.NULL) {
                        return map("result", "none");
                    }
                    return map("result", Protocol.checkRelease(release, chain.key, text(c, "app_id"), text(c, "platform"), text(c, "channel"),
                            text(c, "version"), (Long) c.get("highest_installed"), (Long) c.get("now"), text(c, "installed_version")).result);
                }
                case "offline_pass": {
                    Protocol.Opened opened = Protocol.openPass(c.get("answer"), WardfixClient.keysOf(Json.asMap(c.get("public_keys"))),
                            text(c, "app_id"), text(c, "hwid"));
                    if (opened.doc == null) {
                        return map("reason", opened.reason, "level", 0L);
                    }
                    Object seen = c.get("latest_seen");
                    Protocol.Judged judged = Protocol.judgePass(opened.doc, (Long) c.get("now"), seen instanceof Long ? (Long) seen : null);
                    return map("reason", judged.reason, "level", (long) judged.level);
                }
                default:
                    return map("error", "UNSUPPORTED");
            }
        } catch (UpdateError e) {
            return map("error", e.code());
        } catch (SDKError e) {
            return map("error", e.getClass().getSimpleName());
        }
    }

    // --- the live part ----------------------------------------------------------------------------------------

    private static Map<String, Object> user(User u) {
        return map("username", u.username(), "level", (long) u.level(), "offline", u.offline());
    }

    private Object run(String command, Map<String, Object> a) throws Exception {
        switch (command) {
            case "hello":
                return map("sdk", "java", "sdk_version", WardfixClient.SDK_VERSION, "language", "Java " + System.getProperty("java.version"),
                        "platform", Device.detectPlatform(), "missing", new ArrayList<>());
            case "vector":
                return vector(text(a, "group"), Json.asMap(a.get("case")));
            case "start": {
                close();
                Clock.offset = (long) number(a, "clock_offset", 0);
                update = null;
                invalid = Collections.synchronizedList(new ArrayList<>());
                List<String> reasons = invalid;
                Options options = new Options(text(a, "version")).stateDir(Paths.get(text(a, "state_dir")))
                        .fingerprint(Crypto.hex(text(a, "fingerprint_hex"))).platform(a.containsKey("platform") ? text(a, "platform") : "windows-x64")
                        .channel(text(a, "channel")).timeoutSeconds(number(a, "timeout", 5)).heartbeatSeconds(number(a, "heartbeat", 0))
                        .onInvalid(reasons::add).clientHash(null);
                client = new WardfixClient(Json.asMap(a.get("config")), options);
                return map("hwid", client.hwid());
            }
            case "clock":
                Clock.offset = (long) number(a, "offset", 0);
                return map();
            case "license":
                return user(client.license(text(a, "key")));
            case "login":
                return user(client.login(text(a, "username"), text(a, "password")));
            case "register":
                return user(client.register(text(a, "username"), text(a, "password"), text(a, "key")));
            case "check":
                return user(client.check());
            case "status": {
                OfflineStatus o = client.offlineStatus();
                List<String> reasons;
                synchronized (invalid) {
                    reasons = new ArrayList<>(invalid);
                }
                return map("authenticated", client.authenticated(), "offline", client.offline(), "notices_waiting", (long) client.noticesWaiting(),
                        "latest", client.latest(), "invalid", reasons, "state_ok", client.stateError().isEmpty(), "pass",
                        map("usable", o.usable(), "reason", o.reason(), "seconds_left", o.secondsLeft(), "level", (long) o.level()));
            }
            case "check_update": {
                update = null;
                Update u = client.checkUpdate(text(a, "key"));
                update = u;
                return map("update", u == null ? null : map("id", u.id, "version", u.version, "sequence", u.sequence, "security", u.security,
                        "file_name", u.fileName, "size", u.size, "sha256", u.sha256, "download_refused", u.downloadRefused));
            }
            case "download":
                if (update == null) {
                    throw new NoUpdate();
                }
                String folder = text(a, "folder");
                return map("path", client.downloadUpdate(update, folder == null ? null : Paths.get(folder), null).toString());
            case "verify_file":
                if (update == null) {
                    throw new NoUpdate();
                }
                client.verifyFile(Paths.get(text(a, "path")), update);
                return map();
            case "report":
                if (update == null) {
                    throw new NoUpdate();
                }
                return map("delivered", client.reportUpdate(update, text(a, "state"), a.containsKey("detail") ? text(a, "detail") : ""));
            case "list_notices": {
                List<Notice> found = client.notices(a.containsKey("language") ? text(a, "language") : "en");
                notices = new LinkedHashMap<>();
                List<Object> out = new ArrayList<>();
                for (Notice n : found) {
                    notices.put(n.id(), n);
                    out.add(map("id", n.id(), "created_at", n.createdAt(), "severity", n.severity(), "exploited", n.exploited(), "subject", n.subject(),
                            "body", n.body(), "versions", new ArrayList<Object>(n.versions()), "fixed_in", n.fixedIn(), "release_id", n.releaseId()));
                }
                return map("notices", out);
            }
            case "notice_shown":
                client.noticeShown(notices.get(text(a, "notice")));
                return map();
            case "forget":
                client.forget();
                return map();
            case "logout":
                client.logout();
                return map();
            case "close":
                close();
                return map();
            default:
                return null;
        }
    }

    private void close() {
        if (client != null) {
            client.close();
            client = null;
        }
    }

    Map<String, Object> answer(String line) {
        Map<String, Object> request = Json.asMap(Json.parse(line));
        Object id = request.remove("id");
        Object cmd = request.remove("cmd");
        List<String> known = List.of("hello", "vector", "start", "clock", "license", "login", "register", "check", "status", "check_update",
                "download", "verify_file", "report", "list_notices", "notice_shown", "forget", "logout", "close");
        if (!(cmd instanceof String) || !known.contains(cmd)) {
            return map("id", raw(id), "ok", false, "error", map("name", "UnknownCommand"));
        }
        try {
            return map("id", raw(id), "ok", true, "result", run((String) cmd, request));
        } catch (SDKError e) {
            Map<String, Object> error = map("name", e.getClass().getSimpleName());
            if (e instanceof AuthError && !((AuthError) e).code().isEmpty()) {
                error.put("code", ((AuthError) e).code());
            }
            if (e instanceof UpdateError && !((UpdateError) e).code().isEmpty()) {
                error.put("code", ((UpdateError) e).code());
            }
            if (e instanceof NetworkError && !((NetworkError) e).offline().isEmpty()) {
                error.put("offline", ((NetworkError) e).offline());
            }
            if (e instanceof RateLimitedError && ((RateLimitedError) e).retryAfter() != 0) {
                error.put("retry_after", ((RateLimitedError) e).retryAfter());
            }
            return map("id", raw(id), "ok", false, "error", error);
        } catch (Throwable e) { // the runner shall see that something else than an SDK error came out
            return map("id", raw(id), "ok", false, "error", map("name", "Unexpected " + e.getClass().getSimpleName()));
        }
    }

    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), false, StandardCharsets.UTF_8);
        ConformanceDriver driver = new ConformanceDriver();
        String line;
        while ((line = in.readLine()) != null) {
            if (!line.strip().isEmpty()) {
                out.print(Json.write(driver.answer(line)) + "\n");
                out.flush();
            }
        }
        driver.close();
        System.exit(0); // the end of the input ends the driver, also if a program thread were still running
    }
}
