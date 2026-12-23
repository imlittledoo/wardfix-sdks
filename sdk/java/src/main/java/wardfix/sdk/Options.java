package wardfix.sdk;

import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * What the program adds to the settings of the dashboard (SPEC.md section 3). Only {@code version} is needed:
 * <pre>new Options("1.0.0").heartbeatSeconds(60).onInvalid(reason -&gt; ...)</pre>
 */
public final class Options {
    String version;
    String platform;
    String channel;
    boolean stateDirAuto = true;
    Path stateDir;
    double timeoutSeconds = 10;
    double heartbeatSeconds = 60;
    Consumer<String> onInvalid;
    byte[] fingerprint;
    boolean clientHashAuto = true;
    String clientHash;
    String proxy = "system";
    Path caFile;

    /** @param version the version of your program, e.g. "1.0.0": letters, digits, dots, plus and minus, at most 32 */
    public Options(String version) {
        this.version = version;
    }

    /** Which file an update must have, e.g. "windows-x64". Found out by itself if you leave it out. */
    public Options platform(String platform) {
        this.platform = platform;
        return this;
    }

    /** "stable" or "beta". Taken from the settings if you leave it out. */
    public Options channel(String channel) {
        this.channel = channel;
        return this;
    }

    /**
     * The folder for the state file. Null keeps everything in memory: then nothing works offline after a restart. Default:
     * WARDFIX_STATE_DIR, or the usual folder of the system (SPEC.md section 13).
     */
    public Options stateDir(Path folder) {
        this.stateDirAuto = false;
        this.stateDir = folder;
        return this;
    }

    /** The time limit of one wait for the network; a whole call may take three times as long. Default 10. */
    public Options timeoutSeconds(double seconds) {
        if (!(seconds > 0)) {
            throw new SDKError("the time limit must be more than 0 seconds");
        }
        this.timeoutSeconds = seconds;
        return this;
    }

    /** How often a background thread checks the license after a sign-in. 0: never. Default 60. */
    public Options heartbeatSeconds(double seconds) {
        this.heartbeatSeconds = seconds;
        return this;
    }

    /**
     * Called once, on the heartbeat thread, when access is withdrawn while the program runs; the reason is a code such as
     * "OFFLINE_EXPIRED", "NETWORK" or one of the server. Without a handler the process ends with status 1.
     */
    public Options onInvalid(Consumer<String> handler) {
        this.onInvalid = handler;
        return this;
    }

    /** Your own device fingerprint instead of the one of SPEC.md section 4. */
    public Options fingerprint(byte[] raw) {
        this.fingerprint = raw == null ? null : raw.clone();
        return this;
    }

    /** Hex SHA-256 of your program file, sent at sign-in; null sends none. Default: the jar the program was started from. */
    public Options clientHash(String hex) {
        this.clientHashAuto = false;
        this.clientHash = hex;
        return this;
    }

    /** "system" (default) uses Java's default proxy selector, null or "none" connects directly, an address names a proxy. */
    public Options proxy(String proxy) {
        this.proxy = proxy;
        return this;
    }

    /** Extra certificates (PEM) to trust, for a company network. The certificates of the system are trusted already. */
    public Options caFile(Path file) {
        this.caFile = file;
        return this;
    }
}
