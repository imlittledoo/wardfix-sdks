package wardfix.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * The state file of SPEC.md section 13: one small JSON file per product, user and computer. A problem with the disk never
 * stops the program: then the values live in memory until it ends, and {@link #error} says why.
 */
final class StateFile {
    static final String FORMAT = "wardfix/state/v1";
    private static final int LARGEST = 1024 * 1024;
    private static final boolean POSIX = java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    final Path folder;
    volatile String error = "";
    private final String appId;
    private final String hwid;
    private final Object mutex = new Object();
    volatile Map<String, Object> data;

    StateFile(Path base, String appId, String hwid) {
        this.folder = base != null && Pattern.matches("[A-Za-z0-9_\\-]{1,64}", appId) ? base.resolve(appId) : null;
        this.appId = appId;
        this.hwid = hwid;
        Map<String, Object> read = read();
        this.data = read == null ? new LinkedHashMap<>() : read;
    }

    Path path() {
        return folder == null ? null : folder.resolve("state.json");
    }

    // --- locks ------------------------------------------------------------------------------------------------

    /**
     * A lock between processes (FileChannel.lock: LockFileEx or fcntl, given back by the system when the process dies) and,
     * because Java's file locks do not work between threads of one process, a lock inside the process as well (SPEC.md 19).
     */
    static final class Lock implements AutoCloseable {
        private static final Map<String, Semaphore> INSIDE = new ConcurrentHashMap<>();
        private Semaphore inside;
        private FileChannel channel;
        private FileLock lock;
        boolean held;

        /** Tries for `waitMillis`; `held` says whether it worked. IOException only when the lock file cannot be opened. */
        static Lock take(Path file, long waitMillis) throws IOException {
            Lock out = new Lock();
            long giveUp = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
            Semaphore inside = INSIDE.computeIfAbsent(file.toAbsolutePath().normalize().toString().toLowerCase(java.util.Locale.ROOT),
                    k -> new Semaphore(1));
            try {
                if (!inside.tryAcquire(waitMillis, TimeUnit.MILLISECONDS)) {
                    return out;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return out;
            }
            out.inside = inside;
            try {
                Set<StandardOpenOption> options = new HashSet<>(Arrays.asList(StandardOpenOption.CREATE, StandardOpenOption.READ,
                        StandardOpenOption.WRITE));
                out.channel = POSIX ? FileChannel.open(file, options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                        : FileChannel.open(file, options);
                while (true) {
                    try {
                        out.lock = out.channel.tryLock(0, 1, false);
                    } catch (OverlappingFileLockException e) {
                        out.lock = null;
                    }
                    if (out.lock != null) {
                        out.held = true;
                        return out;
                    }
                    if (System.nanoTime() >= giveUp) {
                        return out;
                    }
                    Thread.sleep(50);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return out;
            } catch (IOException | RuntimeException e) {
                out.close();
                throw e instanceof IOException ? (IOException) e : new IOException(e.getClass().getSimpleName());
            } finally {
                if (!out.held && out.inside != null) {
                    out.closeQuietly();
                }
            }
        }

        private void closeQuietly() {
            try {
                close();
            } catch (Exception e) {
                // given back by the system at the latest when the process ends
            }
        }

        @Override
        public void close() {
            try {
                if (lock != null) {
                    lock.release();
                }
            } catch (IOException e) {
                // the channel gives it back below
            }
            lock = null;
            try {
                if (channel != null) {
                    channel.close();
                }
            } catch (IOException e) {
                // nothing more to do
            }
            channel = null;
            if (inside != null) {
                inside.release();
                inside = null;
            }
        }
    }

    // --- reading ----------------------------------------------------------------------------------------------

    private static Map<String, Object> strings(Object value, String[] names, int limit) {
        Map<String, Object> map = Json.asMap(value);
        if (map == null) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (String name : names) {
            Object v = map.get(name);
            if (!(v instanceof String) || ((String) v).length() > limit) {
                return null;
            }
            out.put(name, v);
        }
        return out;
    }

    static Map<String, Object> strings(Object value, int limit, String... names) {
        return strings(value, names, limit);
    }

    /** Only what has the right shape. The file belongs to the user, so it can contain anything. */
    Map<String, Object> clean(Map<String, Object> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!FORMAT.equals(raw.get("format")) || !appId.equals(raw.get("app_id"))) {
            return out;
        }
        List<Object> changes = Json.asList(raw.get("key_changes"));
        if (changes != null && changes.size() <= Protocol.MAX_KEY_CHANGES && !changes.isEmpty()) {
            List<Object> kept = new ArrayList<>();
            for (Object change : changes) {
                Map<String, Object> c = strings(change, new String[] {"statement", "signature"}, 6000);
                if (c == null) {
                    kept = null;
                    break;
                }
                kept.add(c);
            }
            if (kept != null) {
                out.put("key_changes", kept);
            }
        }
        if (!hwid.equals(raw.get("hwid"))) {
            return out; // copied from another computer: only what proves itself is of use here
        }
        Object[][] groups = {{"installation", new String[] {"id", "token"}, 120},
            {"offline_pass", new String[] {"pass", "sig", "kid"}, 100_000}, {"report", new String[] {"release_id", "state", "detail"}, 200}};
        for (Object[] group : groups) {
            Map<String, Object> value = strings(raw.get((String) group[0]), (String[]) group[1], (Integer) group[2]);
            if (value != null) {
                out.put((String) group[0], value);
            }
        }
        Map<String, Object> update = Json.asMap(raw.get("update"));
        if (update != null && Json.isInt(update.get("sequence"), 1, Protocol.MAX_SEQUENCE)) {
            Map<String, Object> value = strings(update, new String[] {"release_id", "version"}, 64);
            if (value != null) {
                value.put("sequence", update.get("sequence"));
                out.put("update", value);
            }
        }
        if (Json.isInt(raw.get("latest_seen"), 1, Protocol.MAX_TIME)) {
            out.put("latest_seen", raw.get("latest_seen"));
        }
        if (Json.isInt(raw.get("installed_sequence"), 1, Protocol.MAX_SEQUENCE)) {
            out.put("installed_sequence", raw.get("installed_sequence"));
        }
        if (Protocol.isText(raw.get("installed_version"), Protocol.VERSION)) {
            out.put("installed_version", raw.get("installed_version"));
        }
        return out;
    }

    /** Null when there is nothing (or nothing usable) on the disk. */
    private Map<String, Object> read() {
        if (folder == null) {
            return null;
        }
        byte[] raw;
        try {
            raw = patiently(() -> {
                try (InputStream in = Files.newInputStream(path())) {
                    return in.readNBytes(LARGEST + 1);
                }
            });
        } catch (NoSuchFileException e) {
            return null;
        } catch (IOException e) {
            error = e.getClass().getSimpleName();
            return null;
        }
        if (raw.length > LARGEST) {
            return null;
        }
        try {
            return clean(Json.object(raw));
        } catch (IllegalArgumentException e) {
            return null; // damaged: start again
        }
    }

    // --- writing ----------------------------------------------------------------------------------------------

    interface IoAction<T> {
        T run() throws IOException;
    }

    /** On Windows a virus scanner or a second copy of the program can hold a file for a moment: try for about a second. */
    static <T> T patiently(IoAction<T> action) throws IOException {
        long[] pauses = {20, 50, 100, 200, 400, 0};
        for (long pause : pauses) {
            try {
                return action.run();
            } catch (AccessDeniedException e) {
                if (pause == 0) {
                    throw e;
                }
            } catch (FileSystemException e) {
                if (pause == 0 || e instanceof NoSuchFileException || !isWindows()) {
                    throw e;
                }
            }
            try {
                Thread.sleep(pause);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        throw new IOException("unreachable");
    }

    static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows");
    }

    static void createFolder(Path folder) throws IOException {
        if (Files.isDirectory(folder)) {
            return;
        }
        if (POSIX) {
            Files.createDirectories(folder, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } else {
            Files.createDirectories(folder);
        }
    }

    static FileAttribute<?>[] privateFile() {
        return POSIX ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
    }

    /** Complete or not at all: a new file under another name, flushed to the disk, then put in place. */
    private void write(Map<String, Object> values) throws IOException {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("format", FORMAT);
        all.put("app_id", appId);
        all.put("hwid", hwid);
        all.putAll(values);
        byte[] text = Crypto.utf8(Json.write(all));
        Path part = folder.resolve("state.json." + ProcessHandle.current().pid() + "-" + Crypto.hex(Crypto.random(4)) + ".tmp");
        try {
            try (SeekableByteChannel channel = Files.newByteChannel(part, new HashSet<>(Arrays.asList(StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)), privateFile())) {
                ByteBuffer buffer = ByteBuffer.wrap(text);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                ((FileChannel) channel).force(true);
            }
            patiently(() -> Files.move(part, path(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE));
        } catch (IOException | RuntimeException e) {
            delete(part);
            throw e;
        }
    }

    static void delete(Path path) {
        try {
            patiently(() -> Files.deleteIfExists(path));
        } catch (IOException | RuntimeException e) {
            // left behind
        }
    }

    /** Read again, edit, write: a second copy of the program may have written in the meantime. */
    @SuppressWarnings("try") // the lock is held for the whole block; after 2 s the block runs without it
    void change(Consumer<Map<String, Object>> edit) {
        synchronized (mutex) {
            Map<String, Object> memory = data;
            Map<String, Object> result;
            if (folder == null) {
                result = new LinkedHashMap<>(memory);
                edit.accept(result);
                data = result;
                return;
            }
            try {
                createFolder(folder);
                try (Lock lock = Lock.take(folder.resolve("state.lock"), 2000)) {
                    Map<String, Object> disk = read();
                    result = new LinkedHashMap<>(disk == null ? memory : disk);
                    long highest = Math.max(sequence(memory), sequence(result));
                    if (highest > 0) {
                        result.put("installed_sequence", highest); // never goes down
                    }
                    String newest = Protocol.newerVersion(text(memory.get("installed_version")), text(result.get("installed_version")));
                    if (!newest.isEmpty()) {
                        result.put("installed_version", newest); // neither does this
                    }
                    edit.accept(result);
                    if (!result.equals(disk)) {
                        write(result);
                    }
                }
                error = "";
            } catch (IOException | RuntimeException e) {
                error = e.getClass().getSimpleName();
                result = new LinkedHashMap<>(memory);
                edit.accept(result);
            }
            data = result;
        }
    }

    static long sequence(Map<String, Object> d) {
        Object value = d.get("installed_sequence");
        return value instanceof Long ? (Long) value : 0;
    }

    static String text(Object value) {
        return value instanceof String ? (String) value : "";
    }

    /** Neither the number nor the version installed ever goes down. */
    static void markInstalled(Map<String, Object> d, long sequence, String version) {
        d.put("installed_sequence", Math.max(sequence, sequence(d)));
        if (Protocol.isText(version, Protocol.VERSION)) {
            d.put("installed_version", Protocol.newerVersion(text(d.get("installed_version")), version));
        }
    }
}
