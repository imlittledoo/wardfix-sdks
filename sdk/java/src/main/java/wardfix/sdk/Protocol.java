package wardfix.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The pure functions of the protocol: handshake, frames of a call, signed documents, names and addresses. Each one is
 * checked by a group of vectors (SPEC.md section 14). Nothing here touches the network or a clock.
 */
final class Protocol {
    private Protocol() {
    }

    static final String PROTO = "wardfix/v1";
    static final Pattern ID = Pattern.compile("[a-z2-7]{26}");
    static final Pattern VERSION = Pattern.compile("[0-9A-Za-z.+\\-]{1,32}");
    static final Pattern PLATFORM = Pattern.compile("[0-9A-Za-z._\\-]{1,32}");
    static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    static final int MAX_SIGNED = 4096;
    static final int MAX_PASS = 65536;
    static final int MAX_KEY_CHANGES = 100;
    static final long MAX_SEQUENCE = 2_000_000_000L;
    static final long MAX_SIZE = (1L << 53) - 1;
    static final long MAX_TIME = 1L << 40;
    static final long CLOCK_TOLERANCE = 300;
    static final List<String> LOCAL = Arrays.asList("localhost", "127.0.0.1", "::1");

    static boolean isText(Object value, Pattern pattern) {
        return value instanceof String && pattern.matcher((String) value).matches();
    }

    // --- device and handshake -------------------------------------------------------------------------------------

    static byte[] hwid(String appId, byte[] rawFingerprint) {
        return Crypto.sha256(Crypto.lp(PROTO + "/hwid"), Crypto.lp(appId), Crypto.lp(rawFingerprint));
    }

    static byte[] signedMessage(String kind, byte[] body) {
        return Crypto.concat(Crypto.lp(PROTO + "/" + kind), Crypto.lp(body));
    }

    static String keyId(byte[] publicKey) {
        return Crypto.b64u(Crypto.sha256(publicKey)).substring(0, 16);
    }

    /** The keys of a session. */
    static final class Session {
        final byte[] id;
        final byte[] kC2s;
        final byte[] kS2c;
        final byte[] pub;
        long counter;
        long opened = System.nanoTime();
        boolean signedIn;

        Session(byte[] id, byte[] kC2s, byte[] kS2c, byte[] pub) {
            this.id = id;
            this.kC2s = kC2s;
            this.kS2c = kS2c;
            this.pub = pub;
        }

        @Override
        public String toString() {
            return "Session"; // never the keys
        }
    }

    /** What a handshake answer gave: a session, or a refusal the server signed (session null). */
    static final class Handshake {
        final Session session;
        final Map<String, Object> body;

        Handshake(Session session, Map<String, Object> body) {
            this.session = session;
            this.body = body;
        }
    }

    /** SPEC.md section 6. The body is read only after its signature was checked. IntegrityError for everything not genuine. */
    static Handshake finishHandshake(byte[] content, Map<String, byte[]> publicKeys, String ownerId, String appId, String version,
                                     byte[] hwid, PrivateKey privateKey, byte[] clientNonce) {
        Object kid;
        byte[] body, sig;
        try {
            Map<String, Object> envelope = Json.object(content);
            if (!envelope.containsKey("kid")) {
                throw new IllegalArgumentException();
            }
            kid = envelope.get("kid");
            body = Crypto.b64uDecode(envelope.get("body"));
            sig = Crypto.b64uDecode(envelope.get("sig"));
            if (!Json.isInt(envelope.get("v"), 1, 1)) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            throw new IntegrityError("malformed init response");
        }
        byte[] pub = kid instanceof String ? publicKeys.get(kid) : null;
        if (pub == null) {
            throw new IntegrityError("init response signed with an unknown key");
        }
        if (!Crypto.verify(pub, sig, Crypto.concat(Crypto.lp(PROTO + "/init-resp"), Crypto.lp(clientNonce), Crypto.lp(body)))) {
            throw new IntegrityError("invalid init signature");
        }
        Map<String, Object> data;
        byte[] sessionId, serverPub, serverNonce;
        try {
            data = Json.object(body);
            if (!Boolean.TRUE.equals(data.get("ok"))) {
                return new Handshake(null, data);
            }
            sessionId = Crypto.b64uDecode(data.get("session_id"));
            serverPub = Crypto.b64uDecode(data.get("server_pub"));
            serverNonce = Crypto.b64uDecode(data.get("server_nonce"));
            if (sessionId.length != 32 || serverPub.length != 32 || serverNonce.length != 32 || Json.asMap(data.get("app")) == null) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            throw new IntegrityError("malformed init body");
        }
        byte[] shared = Crypto.x25519(privateKey, serverPub);
        if (shared == null) {
            throw new IntegrityError("invalid server key");
        }
        byte[] clientPub = Crypto.x25519PublicOf(privateKey);
        byte[] th = Crypto.sha256(Crypto.lp(PROTO + "/init"), Crypto.lp(ownerId), Crypto.lp(appId), Crypto.lp(version), Crypto.lp(hwid),
                Crypto.lp(clientPub), Crypto.lp(clientNonce), Crypto.lp(serverPub), Crypto.lp(serverNonce), Crypto.lp(sessionId));
        byte[] okm = Crypto.hkdf(shared, Crypto.concat(clientNonce, serverNonce), Crypto.concat(Crypto.utf8(PROTO + "/keys"), th), 64);
        return new Handshake(new Session(sessionId, Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64), pub), data);
    }

    // --- calls ----------------------------------------------------------------------------------------------------

    private static byte[] nonce(long counter) {
        return Crypto.concat(new byte[4], Crypto.u64(counter));
    }

    static byte[] encodeRequest(byte[] kC2s, byte[] sessionId, long counter, byte[] plaintext) {
        byte[] head = Crypto.concat(new byte[] {1}, sessionId, Crypto.u64(counter));
        return Crypto.concat(head, Crypto.seal(kC2s, nonce(counter), plaintext, head));
    }

    /** Checks counter and signature, then decrypts. IntegrityError on any failure. */
    static byte[] decodeResponse(byte[] frame, byte[] kS2c, byte[] publicKey, byte[] sessionId, long counter) {
        if (frame.length < 1 + 8 + 16 + 64 || frame[0] != 1) {
            throw new IntegrityError("malformed response frame");
        }
        if (Crypto.readU64(frame, 1) != counter) {
            throw new IntegrityError("response counter mismatch");
        }
        byte[] c = Arrays.copyOfRange(frame, 1, 9);
        byte[] ct = Arrays.copyOfRange(frame, 9, frame.length - 64);
        byte[] sig = Arrays.copyOfRange(frame, frame.length - 64, frame.length);
        if (!Crypto.verify(publicKey, sig, Crypto.concat(Crypto.lp(PROTO + "/rpc-resp"), sessionId, c, ct))) {
            throw new IntegrityError("invalid response signature");
        }
        byte[] plain = Crypto.open(kS2c, nonce(counter), ct, Crypto.concat(new byte[] {2}, sessionId, c));
        if (plain == null) {
            throw new IntegrityError("response decryption failed");
        }
        return plain;
    }

    // --- names and versions ---------------------------------------------------------------------------------------

    private static final Pattern BAD_IN_NAME = Pattern.compile(
            "[/\\\\:*?\"<>|\\x00-\\x1f\\x7f-\\x9f\\u00ad\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff]");
    private static final Pattern DEVICE_NAME = Pattern.compile("(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\\..*)?",
            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);

    /** A plain name: no folder, no drive, no invisible or reversing character, nothing Windows reserves. */
    static boolean safeFileName(Object value) {
        if (!(value instanceof String)) {
            return false;
        }
        String name = (String) value;
        if (name.isEmpty() || BAD_IN_NAME.matcher(name).find()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= name.length() || !Character.isLowSurrogate(name.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        char first = name.charAt(0), last = name.charAt(name.length() - 1);
        return Crypto.utf8(name).length <= 255 && first != ' ' && first != '.' && last != ' ' && last != '.'
                && !DEVICE_NAME.matcher(name).matches();
    }

    /** The numbers before the first "-" or "+". A part that does not start with a digit counts as 0. */
    static List<BigInteger> versionNumbers(String version) {
        int cut = version.length();
        for (int i = 0; i < version.length(); i++) {
            if (version.charAt(i) == '-' || version.charAt(i) == '+') {
                cut = i;
                break;
            }
        }
        List<BigInteger> numbers = new ArrayList<>();
        for (String part : version.substring(0, cut).split("\\.", -1)) {
            int end = 0;
            while (end < part.length() && part.charAt(end) >= '0' && part.charAt(end) <= '9') {
                end++;
            }
            numbers.add(end == 0 ? BigInteger.ZERO : new BigInteger(part.substring(0, end)));
        }
        while (numbers.size() > 1 && numbers.get(numbers.size() - 1).signum() == 0) {
            numbers.remove(numbers.size() - 1);
        }
        return numbers;
    }

    /** Is a older than b? */
    static boolean versionOlder(String a, String b) {
        List<BigInteger> x = versionNumbers(a), y = versionNumbers(b);
        for (int i = 0; i < Math.min(x.size(), y.size()); i++) {
            int order = x.get(i).compareTo(y.get(i));
            if (order != 0) {
                return order < 0;
            }
        }
        return x.size() < y.size();
    }

    /** The newer of two versions; "" stands for none. */
    static String newerVersion(String a, String b) {
        if (a == null || a.isEmpty()) {
            return b == null ? "" : b;
        }
        if (b == null || b.isEmpty()) {
            return a;
        }
        return versionOlder(a, b) ? b : a;
    }

    // --- release keys and releases (SPEC.md section 10) -----------------------------------------------------------

    static final class Signed {
        final byte[] body;
        final byte[] signature;

        Signed(byte[] body, byte[] signature) {
            this.body = body;
            this.signature = signature;
        }
    }

    static Signed signedPair(Object body, Object signature, int limit) {
        byte[] raw = Crypto.b64uDecode(body), sig = Crypto.b64uDecode(signature);
        if (raw.length < 1 || raw.length > limit || sig.length != 64) {
            throw new IllegalArgumentException("wrong length");
        }
        return new Signed(raw, sig);
    }

    /** The key that counts, and the statements that lead to it. */
    static final class KeyChain {
        final byte[] key;
        final List<Map<String, Object>> used;

        KeyChain(byte[] key, List<Map<String, Object>> used) {
            this.key = key;
            this.used = used;
        }
    }

    static KeyChain followKeyChanges(String appId, byte[] builtIn, Object changes) {
        List<Object> list = Json.asList(changes);
        if (list == null || list.size() > MAX_KEY_CHANGES) {
            throw new UpdateError("BAD_KEY_CHANGE");
        }
        byte[] current = builtIn;
        List<byte[]> seen = new ArrayList<>();
        seen.add(builtIn);
        List<Map<String, Object>> used = new ArrayList<>();
        for (Object item : list) {
            Map<String, Object> change = Json.asMap(item);
            boolean genuine;
            byte[] next = null;
            try {
                if (change == null || !change.containsKey("statement") || !change.containsKey("signature")) {
                    throw new IllegalArgumentException();
                }
                Signed pair = signedPair(change.get("statement"), change.get("signature"), MAX_SIGNED);
                Map<String, Object> data = Json.object(pair.body);
                if (!keyId(current).equals(data.get("old_key_id"))) {
                    continue; // a change from before this program was built, or of a key it never had
                }
                if (!data.containsKey("new_public_key") || !data.containsKey("type") || !data.containsKey("app_id")
                        || !data.containsKey("new_key_id")) {
                    throw new IllegalArgumentException();
                }
                next = Crypto.b64uDecode(data.get("new_public_key"));
                genuine = Crypto.verify(current, pair.signature, signedMessage("release-key", pair.body))
                        && "wardfix/release-key/v1".equals(data.get("type")) && appId.equals(data.get("app_id"))
                        && next.length == 32 && keyId(next).equals(data.get("new_key_id")) && !contains(seen, next);
            } catch (IllegalArgumentException e) {
                genuine = false;
            }
            if (!genuine) {
                throw new UpdateError("BAD_KEY_CHANGE");
            }
            current = next;
            seen.add(next);
            Map<String, Object> keep = new LinkedHashMap<>();
            keep.put("statement", change.get("statement"));
            keep.put("signature", change.get("signature"));
            used.add(keep);
        }
        return new KeyChain(current, used);
    }

    private static boolean contains(List<byte[]> list, byte[] value) {
        for (byte[] item : list) {
            if (Arrays.equals(item, value)) {
                return true;
            }
        }
        return false;
    }

    /** Stored statements go first: once a program followed a change, no answer can lead it back to the old key. */
    static KeyChain currentReleaseKey(String appId, byte[] builtIn, List<Map<String, Object>> known, Object received) {
        if (builtIn == null || builtIn.length == 0) {
            throw new UpdateError("NO_RELEASE_KEY");
        }
        byte[] current;
        try {
            current = followKeyChanges(appId, builtIn, new ArrayList<Object>(known)).key;
        } catch (UpdateError e) {
            current = builtIn;
            known = new ArrayList<>(); // the file on the disk was damaged; the server sends the statements again
        }
        KeyChain chain = followKeyChanges(appId, current, received);
        List<Map<String, Object>> all = new ArrayList<>(known);
        all.addAll(chain.used);
        if (all.size() > MAX_KEY_CHANGES) {
            all = new ArrayList<>(all.subList(all.size() - MAX_KEY_CHANGES, all.size()));
        }
        return new KeyChain(chain.key, all);
    }

    /** "update" or "current", with the manifest. */
    static final class Verdict {
        final String result;
        final Map<String, Object> manifest;

        Verdict(String result, Map<String, Object> manifest) {
            this.result = result;
            this.manifest = manifest;
        }
    }

    private static boolean soundManifest(Map<String, Object> m) {
        String[] names = {"type", "app_id", "key_id", "version", "sequence", "channel", "platform", "file_name", "size", "sha256",
            "security", "created_at", "expires_at"};
        for (String name : names) {
            if (!m.containsKey(name)) {
                return false;
            }
        }
        return "wardfix/release/v1".equals(m.get("type")) && m.get("app_id") instanceof String && m.get("key_id") instanceof String
                && isText(m.get("version"), VERSION) && Json.isInt(m.get("sequence"), 1, MAX_SEQUENCE)
                && ("stable".equals(m.get("channel")) || "beta".equals(m.get("channel"))) && m.get("platform") instanceof String
                && m.get("file_name") instanceof String && Json.isInt(m.get("size"), 1, MAX_SIZE) && isText(m.get("sha256"), SHA256)
                && m.get("security") instanceof Boolean && Json.isInt(m.get("created_at"), 1, MAX_TIME)
                && Json.isInt(m.get("expires_at"), 1, MAX_TIME);
    }

    /** Step B of SPEC.md section 10: the first problem counts. */
    static Verdict checkRelease(Object offerValue, byte[] releaseKey, String appId, String platform, String channel, String version,
                                long highestInstalled, long now, String installedVersion) {
        Map<String, Object> offer = Json.asMap(offerValue);
        if (offer == null) {
            throw new UpdateError("BAD_RELEASE");
        }
        Signed pair;
        try {
            pair = signedPair(offer.get("manifest"), offer.get("signature"), MAX_SIGNED);
        } catch (IllegalArgumentException e) {
            throw new UpdateError("BAD_RELEASE");
        }
        String current = keyId(releaseKey);
        if (!current.equals(offer.get("key_id"))) {
            throw new UpdateError("WRONG_KEY");
        }
        if (!Crypto.verify(releaseKey, pair.signature, signedMessage("release", pair.body))) {
            throw new UpdateError("BAD_SIGNATURE");
        }
        Map<String, Object> m;
        try {
            m = Json.object(pair.body);
        } catch (IllegalArgumentException e) {
            throw new UpdateError("BAD_RELEASE");
        }
        if (!soundManifest(m)) {
            throw new UpdateError("BAD_RELEASE");
        }
        String mVersion = (String) m.get("version");
        if (!current.equals(m.get("key_id"))) {
            throw new UpdateError("WRONG_KEY");
        }
        if (!appId.equals(m.get("app_id"))) {
            throw new UpdateError("WRONG_PRODUCT");
        }
        if (!platform.equals(m.get("platform")) && !"any".equals(m.get("platform"))) {
            throw new UpdateError("WRONG_PLATFORM");
        }
        if ("beta".equals(m.get("channel")) && !"beta".equals(channel)) {
            throw new UpdateError("WRONG_CHANNEL");
        }
        if (!mVersion.equals(offer.get("version"))) {
            throw new UpdateError("WRONG_VERSION");
        }
        if (!safeFileName(m.get("file_name"))) {
            throw new UpdateError("BAD_FILE_NAME");
        }
        // Also when this version is installed already: an old answer may be hiding a newer release.
        if ((Long) m.get("expires_at") <= now) {
            throw new UpdateError("EXPIRED_MANIFEST");
        }
        if (mVersion.equals(version)) {
            return new Verdict("current", m);
        }
        // The version decides, against this program and against the newest version this computer ever installed. The signed
        // number decides only between equally old versions, and only when the number installed is known.
        String floor = installedVersion != null && !installedVersion.isEmpty() && versionOlder(version, installedVersion)
                ? installedVersion : version;
        long sequence = (Long) m.get("sequence");
        if (versionOlder(mVersion, floor)
                || (!versionOlder(floor, mVersion) && (highestInstalled < 1 || sequence < highestInstalled))) {
            throw new UpdateError("OLDER_VERSION");
        }
        return new Verdict("update", m);
    }

    // --- download addresses (SPEC.md section 11) ------------------------------------------------------------------

    private static final Pattern OWN = Pattern.compile("/api/v1/download/[A-Za-z0-9._\\-]{1,300}");
    private static final Pattern PRINTABLE = Pattern.compile("[!-~]+");

    /** The parts of an address the way Python's urllib.parse.urlsplit finds them. Null fields: not there. */
    static final class Url {
        String scheme = "";
        String netloc = "";
        String hostname;
        Integer port;
    }

    static boolean isLocal(String host) {
        return host != null && LOCAL.contains(host);
    }

    /** IllegalArgumentException where urlsplit or its port would raise. */
    static Url split(String url) {
        Url out = new Url();
        String rest = url;
        int colon = rest.indexOf(':');
        if (colon > 0 && isAsciiLetter(rest.charAt(0))) {
            boolean scheme = true;
            for (int i = 0; i < colon; i++) {
                char c = rest.charAt(i);
                if (!(isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) {
                    scheme = false;
                    break;
                }
            }
            if (scheme) {
                out.scheme = rest.substring(0, colon).toLowerCase(java.util.Locale.ROOT);
                rest = rest.substring(colon + 1);
            }
        }
        if (rest.startsWith("//")) {
            int end = rest.length();
            for (int i = 2; i < rest.length(); i++) {
                char c = rest.charAt(i);
                if (c == '/' || c == '?' || c == '#') {
                    end = i;
                    break;
                }
            }
            out.netloc = rest.substring(2, end);
            if (out.netloc.contains("[") != out.netloc.contains("]")) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
        }
        String hostinfo = out.netloc.substring(out.netloc.lastIndexOf('@') + 1);
        String host, port;
        int open = hostinfo.indexOf('[');
        if (open >= 0) {
            String bracketed = hostinfo.substring(open + 1);
            int close = bracketed.indexOf(']');
            host = close >= 0 ? bracketed.substring(0, close) : bracketed;
            String after = close >= 0 ? bracketed.substring(close + 1) : "";
            int c = after.indexOf(':');
            port = c >= 0 ? after.substring(c + 1) : "";
            if (out.netloc.contains("[") && !validBracketed(host)) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
        } else {
            int c = hostinfo.indexOf(':');
            host = c >= 0 ? hostinfo.substring(0, c) : hostinfo;
            port = c >= 0 ? hostinfo.substring(c + 1) : "";
        }
        out.hostname = host.isEmpty() ? null : host.toLowerCase(java.util.Locale.ROOT);
        if (!port.isEmpty()) {
            for (int i = 0; i < port.length(); i++) {
                if (port.charAt(i) < '0' || port.charAt(i) > '9') {
                    throw new IllegalArgumentException("Port could not be cast to integer value");
                }
            }
            BigInteger number = new BigInteger(port);
            if (number.compareTo(BigInteger.valueOf(65535)) > 0) {
                throw new IllegalArgumentException("Port out of range 0-65535");
            }
            out.port = number.intValue();
        }
        return out;
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /** An IPv6 address, or an IPvFuture "v1.x" form, as RFC 3986 has them inside brackets. */
    private static boolean validBracketed(String host) {
        if (host.startsWith("v") || host.startsWith("V")) {
            return Pattern.matches("[vV][0-9A-Fa-f]+\\.[A-Za-z0-9\\-._~!$&'()*+,;=:]+", host);
        }
        String address = host;
        int zone = address.indexOf('%');
        if (zone >= 0) {
            if (zone == address.length() - 1) {
                return false;
            }
            address = address.substring(0, zone);
        }
        if (address.contains(".")) {
            int last = address.lastIndexOf(':') + 1;
            if (!Pattern.matches("(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}",
                    address.substring(last)) || last == 0) {
                return false;
            }
            address = address.substring(0, last) + "0:0";
        }
        int doubled = address.indexOf("::");
        if (doubled >= 0 && address.indexOf("::", doubled + 1) >= 0) {
            return false;
        }
        if (doubled < 0) {
            return groups(address, 8, 8);
        }
        String left = address.substring(0, doubled), right = address.substring(doubled + 2);
        int count = 0;
        for (String side : new String[] {left, right}) {
            if (side.isEmpty()) {
                continue;
            }
            int n = side.split(":", -1).length;
            if (!groups(side, n, n)) {
                return false;
            }
            count += n;
        }
        return count <= 7;
    }

    private static boolean groups(String text, int least, int most) {
        String[] groups = text.split(":", -1);
        if (groups.length < least || groups.length > most) {
            return false;
        }
        for (String g : groups) {
            if (!Pattern.matches("[0-9A-Fa-f]{1,4}", g)) {
                return false;
            }
        }
        return true;
    }

    /** The full address, and whether it is on the license server. */
    static final class Address {
        final String url;
        final boolean own;

        Address(String url, boolean own) {
            this.url = url;
            this.own = own;
        }
    }

    static Address downloadAddress(String serverUrl, Object url) {
        if (url instanceof String && OWN.matcher((String) url).matches()) {
            return new Address(serverUrl + url, true);
        }
        return new Address(externalAddress(serverUrl, url), false);
    }

    /** https:// anywhere. http:// only on this computer, and only while the license server is on this computer too. */
    static String externalAddress(String serverUrl, Object value) {
        try {
            if (!(value instanceof String)) {
                throw new IllegalArgumentException();
            }
            String url = (String) value;
            if (url.length() > 4096 || !PRINTABLE.matcher(url).matches() || url.contains("\\")) {
                throw new IllegalArgumentException();
            }
            Url parts = split(url), server = split(serverUrl);
            boolean local = parts.scheme.equals("http") && server.scheme.equals("http") && isLocal(parts.hostname)
                    && isLocal(server.hostname);
            if (!(parts.scheme.equals("https") || local) || parts.hostname == null || parts.netloc.contains("@")
                    || (parts.port != null && parts.port == 0)) {
                throw new IllegalArgumentException();
            }
            return url;
        } catch (IllegalArgumentException e) {
            throw new UpdateError("BAD_LINK");
        }
    }

    // --- offline pass (SPEC.md section 9) -------------------------------------------------------------------------

    /** "valid" with the document, or the reason with a null document. No dates yet. */
    static final class Opened {
        final String reason;
        final Map<String, Object> doc;

        Opened(String reason, Map<String, Object> doc) {
            this.reason = reason;
            this.doc = doc;
        }
    }

    static Opened openPass(Object answerValue, Map<String, byte[]> publicKeys, String appId, String hwid) {
        Map<String, Object> answer = Json.asMap(answerValue);
        if (answer == null) {
            return new Opened("no_pass", null);
        }
        Signed pair;
        try {
            pair = signedPair(answer.get("pass"), answer.get("sig"), MAX_PASS);
        } catch (IllegalArgumentException e) {
            return new Opened("malformed", null);
        }
        Object kid = answer.get("kid");
        if (!(kid instanceof String) || !publicKeys.containsKey(kid)) {
            return new Opened("unknown_key", null);
        }
        if (!Crypto.verify(publicKeys.get(kid), pair.signature, signedMessage("offline", pair.body))) {
            return new Opened("bad_signature", null);
        }
        Map<String, Object> doc;
        try {
            doc = Json.object(pair.body);
        } catch (IllegalArgumentException e) {
            return new Opened("malformed", null);
        }
        if (!soundPass(doc)) {
            return new Opened("malformed", null);
        }
        if (!appId.equals(doc.get("app_id"))) {
            return new Opened("wrong_product", null);
        }
        if (!hwid.equals(doc.get("hwid"))) {
            return new Opened("wrong_device", null);
        }
        return new Opened("valid", doc);
    }

    private static boolean soundPass(Map<String, Object> doc) {
        for (String name : new String[] {"type", "app_id", "hwid", "user", "tiers", "issued_at", "valid_until"}) {
            if (!doc.containsKey(name)) {
                return false;
            }
        }
        List<Object> tiers = Json.asList(doc.get("tiers"));
        if (!"wardfix/offline/v1".equals(doc.get("type")) || !(doc.get("app_id") instanceof String) || !(doc.get("hwid") instanceof String)
                || !(doc.get("user") instanceof String) || tiers == null || !Json.isInt(doc.get("issued_at"), 1, MAX_TIME)
                || !Json.isInt(doc.get("valid_until"), 1, MAX_TIME)) {
            return false;
        }
        for (Object item : tiers) {
            Map<String, Object> t = Json.asMap(item);
            if (t == null || !t.containsKey("name") || !t.containsKey("level") || !t.containsKey("expires_at")) {
                return false;
            }
            Object expires = t.get("expires_at");
            if (!(t.get("name") instanceof String) || !Json.isInt(t.get("level"), Integer.MIN_VALUE, Integer.MAX_VALUE)
                    || !(expires == Json.NULL || Json.isInt(expires, 0, MAX_TIME))) {
                return false;
            }
        }
        return true;
    }

    /** The reason and access level of an opened pass at this moment. Below "valid" the level is 0. */
    static final class Judged {
        final String reason;
        final int level;

        Judged(String reason, int level) {
            this.reason = reason;
            this.level = level;
        }
    }

    static Judged judgePass(Map<String, Object> doc, long now, Long latestSeen) {
        long issued = (Long) doc.get("issued_at"), until = (Long) doc.get("valid_until");
        if (now < Math.max(issued, latestSeen == null ? 0 : latestSeen) - CLOCK_TOLERANCE) {
            return new Judged("clock_turned_back", 0);
        }
        if (now >= until) {
            return new Judged("expired", 0);
        }
        int level = 0;
        boolean any = false;
        for (Object item : Json.asList(doc.get("tiers"))) {
            Map<String, Object> t = Json.asMap(item);
            Object expires = t.get("expires_at");
            if (expires == Json.NULL || (Long) expires > now) {
                int l = (int) (long) (Long) t.get("level");
                level = any ? Math.max(level, l) : l;
                any = true;
            }
        }
        return new Judged("valid", level);
    }

    // --- files ----------------------------------------------------------------------------------------------------

    /** Null when the file on the disk is the signed one. Reads it from the disk. */
    static String fileProblem(Path path, long size, String sha256) {
        MessageDigest digest = Crypto.sha256();
        long have = 0;
        try (InputStream in = Files.newInputStream(path)) {
            byte[] block = new byte[1 << 20];
            int n;
            while ((n = in.read(block)) > 0) {
                have += n;
                if (have > size) {
                    break;
                }
                digest.update(block, 0, n);
            }
        } catch (IOException | RuntimeException e) {
            return "WRONG_SIZE";
        }
        if (have != size) {
            return "WRONG_SIZE";
        }
        return Crypto.hex(digest.digest()).equals(sha256) ? null : "WRONG_HASH";
    }
}
