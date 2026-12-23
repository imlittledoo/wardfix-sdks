package wardfix.sdk;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What this computer is: its fingerprint (SPEC.md section 4), the name of its system, the folder for the state. */
final class Device {
    private Device() {
    }

    private static String system() {
        String name = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (name.startsWith("windows")) {
            return "windows";
        }
        if (name.startsWith("mac") || name.contains("darwin")) {
            return "macos";
        }
        if (name.contains("linux")) {
            return "linux";
        }
        return "";
    }

    /** The system this process runs as: a 32-bit Java on 64-bit Windows reports x86, and that is the file it needs. */
    static String detectPlatform() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String kind;
        switch (arch) {
            case "amd64":
            case "x86_64":
                kind = "x64";
                break;
            case "aarch64":
            case "arm64":
                kind = "arm64";
                break;
            case "x86":
            case "i386":
            case "i486":
            case "i586":
            case "i686":
                kind = "x86";
                break;
            default:
                kind = "";
        }
        String name = system() + "-" + kind;
        List<String> known = List.of("windows-x64", "windows-x86", "windows-arm64", "linux-x64", "linux-arm64", "macos-x64", "macos-arm64");
        return known.contains(name) ? name : "other";
    }

    /** The output of a program of the system, or "" after 5 seconds or any problem. */
    private static String run(String... command) {
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectInput(ProcessBuilder.Redirect.PIPE).start();
            process.getOutputStream().close();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream in = process.getInputStream()) {
                    in.transferTo(out);
                } catch (Exception e) {
                    // leave it out
                }
            }, "wardfix-fingerprint");
            reader.setDaemon(true);
            reader.start();
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return "";
            }
            reader.join(1000);
            synchronized (out) {
                return out.toString(StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            return "";
        }
    }

    /** One entry of the registry. Java has no way of its own to read it; reg.exe is part of Windows. */
    private static String registry(String key, String name) {
        String reg = Paths.get(System.getenv().getOrDefault("SystemRoot", "C:\\Windows"), "System32", "reg.exe").toString();
        for (int attempt = 0; attempt < 2; attempt++) { // twice: a computer that was too busy once must not become another device
            String text = run(reg, "query", key, "/v", name, "/reg:64");
            Matcher m = Pattern.compile("^\\s+" + Pattern.quote(name) + "\\s+REG_SZ\\s+(.*)$", Pattern.MULTILINE | Pattern.CASE_INSENSITIVE)
                    .matcher(text);
            if (m.find()) {
                return m.group(1).trim();
            }
        }
        return "";
    }

    static List<String> windowsParts() {
        List<String> parts = new ArrayList<>();
        String guid = registry("HKLM\\SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
        if (!guid.isEmpty()) { // without it the cpu parts are left out as well: programs in use build the ID that way
            parts.add("guid:" + guid);
            String cpu = "HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
            for (String name : new String[] {"Identifier", "ProcessorNameString"}) {
                String value = registry(cpu, name);
                if (!value.isEmpty()) {
                    parts.add("cpu:" + name + ":" + value);
                }
            }
        }
        try {
            String drive = System.getenv().getOrDefault("SystemDrive", "C:") + "\\";
            Object serial = Files.getFileStore(Paths.get(drive)).getAttribute("volume:vsn");
            if (serial instanceof Integer) {
                parts.add("vol:" + String.format("%08x", ((Integer) serial) & 0xffffffffL));
            }
        } catch (Exception e) {
            // leave it out
        }
        return parts;
    }

    static List<String> linuxParts() {
        List<String> parts = new ArrayList<>();
        for (String file : new String[] {"/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"}) {
            try {
                byte[] raw = Files.readAllBytes(Paths.get(file));
                StringBuilder text = new StringBuilder();
                for (byte b : raw) {
                    if (b >= 0) {
                        text.append((char) b); // ASCII only, as the other SDKs read it
                    }
                }
                String value = text.toString().strip();
                if (!value.isEmpty()) {
                    parts.add(file + ":" + value);
                }
            } catch (Exception e) {
                // leave it out
            }
        }
        return parts;
    }

    static List<String> macParts() {
        Matcher m = Pattern.compile("\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"").matcher(run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"));
        return m.find() ? List.of("mac:" + m.group(1).trim()) : Collections.emptyList();
    }

    static byte[] rawFingerprint() {
        String system = system();
        List<String> parts = system.equals("windows") ? windowsParts() : system.equals("macos") ? macParts() : linuxParts();
        if (parts.isEmpty()) {
            parts = List.of("node:" + macAddress());
        }
        return String.join("|", parts).getBytes(StandardCharsets.UTF_8);
    }

    private static String macAddress() {
        try {
            for (NetworkInterface card : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                byte[] mac = card.isLoopback() ? null : card.getHardwareAddress();
                if (mac != null && mac.length == 6) {
                    return Crypto.hex(mac);
                }
            }
        } catch (Exception e) {
            // nothing
        }
        return "000000000000";
    }

    /** SHA-256 (hex) of the program's jar, when it was started as one; otherwise null. */
    static String programHash() {
        String path = System.getProperty("java.class.path", "");
        if (path.isEmpty() || path.contains(File.pathSeparator) || !path.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            return null;
        }
        try (InputStream in = Files.newInputStream(Paths.get(path))) {
            MessageDigest digest = Crypto.sha256();
            byte[] block = new byte[1 << 20];
            int n;
            while ((n = in.read(block)) > 0) {
                digest.update(block, 0, n);
            }
            return Crypto.hex(digest.digest());
        } catch (Exception e) {
            return null;
        }
    }

    /** The usual place of each system for data that belongs to one user on one computer; null when there is none. */
    static Path defaultStateFolder() {
        String override = System.getenv().getOrDefault("WARDFIX_STATE_DIR", "").strip();
        if (!override.isEmpty()) {
            return Paths.get(override);
        }
        String homeText = System.getProperty("user.home", "");
        Path home = homeText.isEmpty() || !Paths.get(homeText).isAbsolute() ? null : Paths.get(homeText);
        String system = system();
        if (system.equals("windows")) {
            String local = System.getenv().getOrDefault("LOCALAPPDATA", "");
            Path base = !local.isEmpty() ? Paths.get(local) : home == null ? null : home.resolve("AppData").resolve("Local");
            return base != null && base.isAbsolute() ? base.resolve("Wardfix") : null;
        }
        if (system.equals("macos")) {
            return home == null ? null : home.resolve("Library").resolve("Application Support").resolve("Wardfix");
        }
        String xdg = System.getenv().getOrDefault("XDG_STATE_HOME", "");
        if (!xdg.isEmpty() && Paths.get(xdg).isAbsolute()) {
            return Paths.get(xdg).resolve("wardfix");
        }
        return home == null ? null : home.resolve(".local").resolve("state").resolve("wardfix");
    }
}
