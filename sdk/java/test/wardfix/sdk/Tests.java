package wardfix.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * The unit tests: a plain runner, no test library. Every public static void method whose name starts with "test" runs.
 *
 *   java -cp build/classes:build/test-classes wardfix.sdk.Tests [path/to/sdk/conformance/vectors.json]
 *
 * Without the path the vectors are looked for in sdk/conformance/ above the current folder.
 */
public final class Tests {
    private static String vectors;
    private static final List<Path> TEMP = new ArrayList<>();

    // --- a small kit ------------------------------------------------------------------------------------------

    static final class Failed extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Failed(String message) {
            super(message);
        }
    }

    static void check(boolean condition, String what) {
        if (!condition) {
            throw new Failed(what);
        }
    }

    static void equal(Object got, Object wanted, String what) {
        if (got == null ? wanted != null : !got.equals(wanted)) {
            throw new Failed(what + ": expected " + wanted + ", got " + got);
        }
    }

    interface Body {
        void run() throws Exception;
    }

    static <T extends Throwable> T throwsA(Class<T> kind, Body body, String what) {
        try {
            body.run();
        } catch (Throwable e) {
            if (kind.isInstance(e)) {
                return kind.cast(e);
            }
            throw new Failed(what + ": expected " + kind.getSimpleName() + ", got " + e);
        }
        throw new Failed(what + ": expected " + kind.getSimpleName() + ", nothing was thrown");
    }

    static Path temp() throws IOException {
        Path folder = Files.createTempDirectory("wardfix-test-");
        TEMP.add(folder);
        return folder;
    }

    static Map<String, Object> config(String serverUrl) {
        Map<String, Object> key = new LinkedHashMap<>();
        key.put("kid", "k1");
        key.put("key", Crypto.b64u(Crypto.random(32)));
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("server_url", serverUrl);
        config.put("owner_id", "o".repeat(26));
        config.put("app_id", "a".repeat(26));
        config.put("protocol", 1L);
        config.put("public_keys", List.of(key));
        config.put("release_public_key", Crypto.b64u(Crypto.random(32)));
        return config;
    }

    static Options options(Path state) {
        return new Options("1.0.0").stateDir(state).fingerprint(new byte[] {1, 2, 3}).platform("windows-x64").clientHash(null)
                .heartbeatSeconds(0).timeoutSeconds(1);
    }

    // --- vectors ----------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    public static void testEveryVector() throws Exception {
        Path file = Paths.get(vectors);
        check(Files.exists(file), "vectors.json not found at " + file + " (pass its path as the first argument)");
        Map<String, Object> groups = Json.asMap(Json.object(Files.readAllBytes(file)).get("groups"));
        int count = 0;
        List<String> bad = new ArrayList<>();
        for (Map.Entry<String, Object> group : groups.entrySet()) {
            for (Object item : Json.asList(group.getValue())) {
                Map<String, Object> c = Json.asMap(item);
                Object got = Json.parse(Json.write(ConformanceDriver.vector(group.getKey(), Json.asMap(c.get("in")))));
                count++;
                if (!got.equals(c.get("expect"))) {
                    bad.add(c.get("id") + ": expected " + Json.write(c.get("expect")) + ", got " + Json.write(got));
                }
            }
        }
        check(count > 200, "only " + count + " vectors");
        check(bad.isEmpty(), bad.size() + " vectors differ, the first: " + (bad.isEmpty() ? "" : bad.get(0)));
    }

    // --- JSON -------------------------------------------------------------------------------------------------

    public static void testJsonKeepsTheKindOfEachValue() {
        Map<String, Object> m = Json.object(Crypto.utf8("{\"a\": 5, \"b\": 5.0, \"c\": \"5\", \"d\": true, \"e\": null, \"f\": 9007199254740993}"));
        check(Json.isInt(m.get("a"), 5, 5), "5 is 5");
        check(!Json.isInt(m.get("b"), 5, 5), "5.0 is not 5");
        check(!Json.isInt(m.get("c"), 5, 5), "\"5\" is not 5");
        check(!Json.isInt(m.get("d"), 1, 1), "true is not 1");
        check(m.get("e") == Json.NULL, "null");
        check(!Json.isInt(m.get("f"), 0, (1L << 53) - 1), "above 2^53 - 1");
    }

    public static void testJsonRefusesWhatIsNotJson() {
        for (String bad : new String[] {"", "{", "{\"a\":1,}", "[1 2]", "01", "{\"a\":01}", "NaN", "{'a':1}", "\"a\nb\"", "[1]x", "\ufeff{}",
            "{\"a\":\"\\x\"}", "-", "1.", ".5", "1e"}) {
            throwsA(IllegalArgumentException.class, () -> Json.parse(bad), "parse " + bad);
        }
        throwsA(IllegalArgumentException.class, () -> Json.object(Crypto.utf8("[]")), "an array is no object");
        throwsA(IllegalArgumentException.class, () -> Json.parse(new byte[] {'"', (byte) 0xff, '"'}), "not UTF-8");
    }

    public static void testDeepNestingIsAnErrorAndNotTheEndOfTheProcess() {
        throwsA(IllegalArgumentException.class, () -> Json.parse("[".repeat(200_000)), "deep");
        throwsA(IllegalArgumentException.class, () -> Json.parse("{\"a\":".repeat(100_000)), "deep objects");
        Json.parse("[".repeat(100) + "]".repeat(100)); // a sane depth is fine
    }

    public static void testJsonWritesWhatItReads() {
        String text = "{\"a\":[1,2.5,\"x\\u00e9\\n\\\"\",true,false,null],\"b\":{}}";
        equal(Json.write(Json.parse(text)), text, "round trip");
        equal(Json.parse("\"\\ud83d\\ude00\""), "\ud83d\ude00", "a pair of escapes");
    }

    // --- base64url and versions -------------------------------------------------------------------------------

    public static void testBase64urlHasOneFormOnly() {
        equal(Crypto.hex(Crypto.b64uDecode("AQID")), "010203", "plain");
        for (String bad : new String[] {"AQ==", "AQI=", "AQ I", "AQ+/", "A", "AR", "AQJ"}) {
            throwsA(IllegalArgumentException.class, () -> Crypto.b64uDecode(bad), bad);
        }
        throwsA(IllegalArgumentException.class, () -> Crypto.b64uDecode(5L), "a number");
    }

    public static void testVersionOrder() {
        check(Protocol.versionOlder("1.2", "1.10"), "1.2 < 1.10");
        check(!Protocol.versionOlder("1.0.0", "1"), "1.0.0 == 1");
        check(!Protocol.versionOlder("1.0.0-beta", "1.0.0"), "1.0.0-beta is equally old");
        check(Protocol.versionOlder("99999999999999999999999999999998", "99999999999999999999999999999999"), "32 digits");
        equal(Protocol.newerVersion("", "1.0"), "1.0", "none");
        equal(Protocol.newerVersion("2.0", "1.0"), "2.0", "newer");
    }

    // --- settings ---------------------------------------------------------------------------------------------

    public static void testWrongSettingsAreRefusedBeforeAnythingIsSent() throws Exception {
        Path state = temp();
        new WardfixClient(config("http://127.0.0.1:9"), options(state)).close();
        new WardfixClient(config("https://license.example.com"), options(state)).close();
        for (String version : new String[] {"", "1.0 beta", "1.0/2", "x".repeat(33), "1.0é"}) {
            throwsA(SDKError.class, () -> new WardfixClient(config("http://127.0.0.1:9"), new Options(version).stateDir(state)
                    .fingerprint(new byte[1]).clientHash(null)), "version '" + version + "'");
        }
        for (String url : new String[] {"http://license.example.com", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "license"}) {
            throwsA(SDKError.class, () -> new WardfixClient(config(url), options(state)), url);
        }
        Map<String, Object> noKeys = config("https://x.example.com");
        noKeys.put("public_keys", List.of());
        throwsA(SDKError.class, () -> new WardfixClient(noKeys, options(state)), "no keys");
        Map<String, Object> badRelease = config("https://x.example.com");
        badRelease.put("release_public_key", "AQID");
        throwsA(SDKError.class, () -> new WardfixClient(badRelease, options(state)), "release key of 3 bytes");
        Map<String, Object> protocol = config("https://x.example.com");
        protocol.put("protocol", 2L);
        throwsA(SDKError.class, () -> new WardfixClient(protocol, options(state)), "protocol 2");
        throwsA(SDKError.class, () -> new WardfixClient(config("https://x.example.com"), options(state).channel("nightly")), "channel");
    }

    public static void testServerUrlFromADomain() {
        equal(WardfixClient.serverUrl("license.example.com/"), "https://license.example.com", "a bare name");
        equal(WardfixClient.serverUrl("localhost:8000"), "http://localhost:8000", "this computer");
        equal(WardfixClient.serverUrl("[::1]:8000"), "http://[::1]:8000", "this computer, IPv6");
    }

    // --- state on the disk ------------------------------------------------------------------------------------

    public static void testStateFileRoundTripAndItsRules() throws Exception {
        Path base = temp();
        String app = "a".repeat(26), hwid = "ab".repeat(32);
        StateFile state = new StateFile(base, app, hwid);
        state.change(d -> {
            d.put("installed_sequence", 7L);
            d.put("installed_version", "1.0.1");
            d.put("latest_seen", 1767000000L);
            d.put("installation", Map.of("id", "i", "token", "t"));
        });
        equal(state.error, "", "no error");
        Map<String, Object> disk = Json.object(Files.readAllBytes(base.resolve(app).resolve("state.json")));
        equal(disk.get("format"), "wardfix/state/v1", "format");
        equal(disk.get("hwid"), hwid, "hwid");
        StateFile again = new StateFile(base, app, hwid);
        equal(again.data.get("installed_sequence"), 7L, "read again");
        // never goes down, never becomes older, even when an older copy writes
        StateFile older = new StateFile(temp(), app, hwid);
        older.data.put("installed_sequence", 3L);
        again.change(d -> {
            d.put("installed_sequence", 3L);
            d.put("installed_version", "1.0.0");
        });
        StateFile third = new StateFile(base, app, hwid);
        third.change(d -> d.put("report", Map.of("release_id", "r", "state", "installed", "detail", "")));
        equal(new StateFile(base, app, hwid).data.get("report") != null, true, "report kept");
        // another computer: only the key changes are used
        Files.writeString(base.resolve(app).resolve("state.json"), "{\"format\":\"wardfix/state/v1\",\"app_id\":\"" + app
                + "\",\"hwid\":\"" + "cd".repeat(32) + "\",\"installation\":{\"id\":\"i\",\"token\":\"t\"},"
                + "\"key_changes\":[{\"statement\":\"s\",\"signature\":\"g\"}]}");
        StateFile copied = new StateFile(base, app, hwid);
        check(!copied.data.containsKey("installation"), "token of another computer");
        check(copied.data.containsKey("key_changes"), "key changes prove themselves");
        // damaged files read as empty
        for (String bad : new String[] {"", "{", "[]", "{\"format\":\"wardfix/state/v9\"}", "[".repeat(100_000)}) {
            Files.writeString(base.resolve(app).resolve("state.json"), bad);
            equal(new StateFile(base, app, hwid).data, Map.of(), "damaged: " + bad.substring(0, Math.min(10, bad.length())));
        }
        Files.write(base.resolve(app).resolve("state.json"), new byte[1024 * 1024 + 1]);
        equal(new StateFile(base, app, hwid).data, Map.of(), "too large");
    }

    public static void testStateSurvivesTheMarkOfTwoCopies() throws Exception {
        Path base = temp();
        String app = "a".repeat(26), hwid = "ab".repeat(32);
        StateFile first = new StateFile(base, app, hwid), second = new StateFile(base, app, hwid);
        first.change(d -> StateFile.markInstalled(d, 9L, "2.0.0"));
        second.change(d -> d.put("latest_seen", 5L)); // knows nothing of 9 in memory, but reads the disk again
        Map<String, Object> disk = new StateFile(base, app, hwid).data;
        equal(disk.get("installed_sequence"), 9L, "the number of the other copy stays");
        equal(disk.get("installed_version"), "2.0.0", "the version of the other copy stays");
        equal(disk.get("latest_seen"), 5L, "own field");
    }

    public static void testAFolderThatCannotBeWrittenIsNoError() throws Exception {
        Path file = temp().resolve("a-file");
        Files.writeString(file, "a file where the folder should be");
        StateFile state = new StateFile(file, "a".repeat(26), "ab".repeat(32));
        state.change(d -> d.put("latest_seen", 5L));
        equal(state.data.get("latest_seen"), 5L, "kept in memory");
        check(!state.error.isEmpty(), "the error is told");
    }

    public static void testLocksWorkBetweenThreadsOfOneProcess() throws Exception {
        Path file = temp().resolve("wardfix-download.lock");
        try (StateFile.Lock first = StateFile.Lock.take(file, 0)) {
            check(first.held, "the first one gets it");
            Thread other = new Thread(() -> {
                try (StateFile.Lock second = StateFile.Lock.take(file, 0)) {
                    check(!second.held, "a second thread of this process must not get it");
                } catch (IOException e) {
                    throw new Failed("lock: " + e);
                }
            });
            Throwable[] seen = new Throwable[1];
            other.setUncaughtExceptionHandler((t, e) -> seen[0] = e);
            other.start();
            other.join();
            check(seen[0] == null, String.valueOf(seen[0]));
            try (StateFile.Lock same = StateFile.Lock.take(file, 0)) {
                check(!same.held, "nor the same thread a second time");
            }
        }
        try (StateFile.Lock after = StateFile.Lock.take(file, 0)) {
            check(after.held, "given back");
        }
    }

    // --- network ----------------------------------------------------------------------------------------------

    /** A server that answers every connection with `answer` (or nothing) and then waits. */
    static ServerSocket rawServer(byte[] answer, long holdMillis) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"));
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    InputStream in = socket.getInputStream();
                    byte[] buffer = new byte[65536];
                    int n = in.read(buffer); // the request; small enough for one read here
                    if (n < 0) {
                        continue;
                    }
                    OutputStream out = socket.getOutputStream();
                    if (answer != null) {
                        out.write(answer);
                        out.flush();
                    }
                    Thread.sleep(holdMillis);
                } catch (Exception e) {
                    // next one
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    static Http http() {
        return new Http(null, null, 1);
    }

    public static void testAnAnswerShorterThanItsLengthIsANetworkError() throws Exception {
        try (ServerSocket server = rawServer("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".getBytes(StandardCharsets.US_ASCII), 0)) {
            throwsA(NetworkError.class, () -> http().post("http://127.0.0.1:" + server.getLocalPort() + "/api/v1/rpc", new byte[1], "x", 1000, 1, 3),
                    "cut short");
        }
        try (ServerSocket server = rawServer("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nright".getBytes(StandardCharsets.US_ASCII), 0)) {
            Http.Reply reply = http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 1000, 1, 3);
            equal(new String(reply.body, StandardCharsets.US_ASCII), "right", "a whole answer");
        }
    }

    public static void testATooLargeAnswerIsCutOff() throws Exception {
        byte[] head = "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] all = new byte[head.length + 5000];
        System.arraycopy(head, 0, all, 0, head.length);
        try (ServerSocket server = rawServer(all, 0)) {
            throwsA(NetworkError.class, () -> http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 4000, 1, 3), "too large");
        }
    }

    public static void testARedirectIsNotFollowed() throws Exception {
        try (ServerSocket server = rawServer("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\nContent-Length: 0\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII), 0)) {
            Http.Reply reply = http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 1000, 1, 3);
            equal(reply.status, 302, "the status is passed on, and the caller makes a NetworkError of it");
        }
    }

    public static void testASilentServerDoesNotHoldTheProgramUp() throws Exception {
        try (ServerSocket server = rawServer(null, 20_000)) {
            long started = System.nanoTime();
            throwsA(NetworkError.class, () -> http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 1000, 0.5, 1.5),
                    "silent");
            long took = (System.nanoTime() - started) / 1_000_000;
            check(took < 4000, "took " + took + " ms");
        }
        byte[] trickle = "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        try (ServerSocket server = new ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"))) {
            Thread thread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.getInputStream().read(new byte[65536]);
                    OutputStream out = socket.getOutputStream();
                    out.write(trickle);
                    for (int i = 0; i < 100; i++) {
                        out.write('x'); // one byte now and then
                        out.flush();
                        Thread.sleep(200);
                    }
                } catch (Exception e) {
                    // the client gave up
                }
            });
            thread.setDaemon(true);
            thread.start();
            long started = System.nanoTime();
            throwsA(NetworkError.class, () -> http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 2_000_000, 0.5, 1.5),
                    "trickle");
            long took = (System.nanoTime() - started) / 1_000_000;
            check(took < 4000, "trickle took " + took + " ms");
        }
    }

    public static void testErrorsDoNotTellTheAddress() throws Exception {
        int port;
        try (ServerSocket free = new ServerSocket(0)) {
            port = free.getLocalPort();
        }
        String secret = "tok3n-of-a-customer";
        NetworkError e = throwsA(NetworkError.class, () -> http().post("http://127.0.0.1:" + port + "/api/v1/download/" + secret, new byte[1], "x",
                10, 1, 3), "nobody there");
        check(!String.valueOf(e.getMessage()).contains(secret) && !e.toString().contains(secret), "the address is in: " + e);
        check(e.getCause() == null, "no cause that could carry it");
    }

    public static void testTheBackgroundThreadsDoNotKeepTheProcessAlive() throws Exception {
        try (ServerSocket server = rawServer(null, 5_000)) {
            Thread[] seen = new Thread[1];
            Thread watcher = new Thread(() -> {
                try {
                    http().post("http://127.0.0.1:" + server.getLocalPort() + "/x", new byte[1], "x", 10, 0.5, 1);
                } catch (NetworkError e) {
                    // expected
                }
            });
            watcher.start();
            Thread.sleep(200);
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                if (t.getName().equals(Http.THREAD) || t.getName().startsWith("wardfix-http-")) {
                    seen[0] = t;
                    check(t.isDaemon(), t.getName() + " is not a daemon thread");
                }
            }
            watcher.join();
            check(seen[0] != null, "no request thread seen");
        }
    }

    public static void testCloseWaitsOnlyAFewSeconds() throws Exception {
        WardfixClient client = new WardfixClient(config("http://127.0.0.1:9"), options(temp()));
        long started = System.nanoTime();
        client.close();
        check((System.nanoTime() - started) / 1_000_000 < 3000, "close took too long");
        check(!client.authenticated(), "nobody signed in");
        equal(client.offlineStatus().reason(), "no_pass", "no pass");
    }

    public static void testNobodyThereIsANetworkErrorWithTheReasonOfThePass() throws Exception {
        int port;
        try (ServerSocket free = new ServerSocket(0)) {
            port = free.getLocalPort();
        }
        try (WardfixClient client = new WardfixClient(config("http://127.0.0.1:" + port), options(temp()))) {
            NetworkError e = throwsA(NetworkError.class, () -> client.license("SECRET-KEY-1234"), "license");
            equal(e.offline(), "no_pass", "why the pass did not help");
            check(!e.toString().contains("SECRET"), "the key is in the error");
            throwsA(NetworkError.class, client::checkUpdate, "check_update");
        }
    }

    public static void testAnUpdateDoesNotShowItsLink() {
        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("version", "1.0.1");
        manifest.put("sequence", 7L);
        manifest.put("channel", "stable");
        manifest.put("security", true);
        manifest.put("file_name", "setup.exe");
        manifest.put("size", 5L);
        manifest.put("sha256", "0".repeat(64));
        manifest.put("expires_at", 5L);
        Map<String, Object> offer = new LinkedHashMap<>();
        offer.put("download", Map.of("url", "/api/v1/download/SECRETLINK"));
        Update update = new Update("r", manifest, "", null, "", offer);
        check(!update.toString().contains("SECRETLINK"), update.toString());
        for (Method m : Update.class.getMethods()) {
            check(!m.getName().toLowerCase().contains("offer"), "the offer is public: " + m);
        }
    }

    public static void testDriverInsidesAreNotPublic() {
        for (Class<?> c : new Class<?>[] {Protocol.class, Crypto.class, Clock.class, StateFile.class, Http.class, Device.class}) {
            check(!Modifier.isPublic(c.getModifiers()), c.getSimpleName() + " is public");
        }
    }

    // --- runner -----------------------------------------------------------------------------------------------

    public static void main(String[] args) throws Exception {
        vectors = args.length > 0 ? args[0] : find();
        List<Method> tests = new ArrayList<>();
        for (Method m : Tests.class.getDeclaredMethods()) {
            if (m.getName().startsWith("test") && Modifier.isStatic(m.getModifiers()) && Modifier.isPublic(m.getModifiers())) {
                tests.add(m);
            }
        }
        tests.sort(Comparator.comparing(Method::getName));
        int passed = 0;
        for (Method m : tests) {
            long started = System.nanoTime();
            try {
                m.invoke(null);
                passed++;
                System.out.printf("ok    %s (%d ms)%n", m.getName(), (System.nanoTime() - started) / 1_000_000);
            } catch (java.lang.reflect.InvocationTargetException e) {
                System.out.printf("FAIL  %s: %s%n", m.getName(), e.getCause());
            }
        }
        for (Path folder : TEMP) {
            try (Stream<Path> walk = Files.walk(folder)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            } catch (IOException e) {
                // left in the temporary folder of the system
            }
        }
        System.out.printf("%d of %d passed%n", passed, tests.size());
        System.exit(passed == tests.size() ? 0 : 1);
    }

    private static String find() {
        Path here = Paths.get("").toAbsolutePath();
        for (Path p = here; p != null; p = p.getParent()) {
            Path candidate = p.resolve("sdk").resolve("conformance").resolve("vectors.json");
            if (Files.exists(candidate)) {
                return candidate.toString();
            }
            candidate = p.resolve("conformance").resolve("vectors.json");
            if (Files.exists(candidate)) {
                return candidate.toString();
            }
        }
        return "sdk/conformance/vectors.json";
    }
}
