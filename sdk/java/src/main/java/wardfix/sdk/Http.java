package wardfix.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * HTTP for SPEC.md section 5, on java.net.http.HttpClient. The client has no limit for reading an answer and none for a
 * whole call, so every exchange runs in a daemon thread of its own and the caller waits for each piece with a limit
 * (SPEC.md section 19). A thread that was given up is interrupted, which closes what it opened. Errors of the library are
 * passed on only by their type: their text can contain the address, and the address of a download is a private link.
 */
final class Http {
    static final String THREAD = "wardfix-request";
    private static final Object END = new Object();
    private static final AtomicInteger COUNT = new AtomicInteger();

    private final HttpClient client;
    private final ExecutorService executor;

    Http(String proxy, Path caFile, double connectSeconds) {
        executor = Executors.newCachedThreadPool(task -> {
            Thread thread = new Thread(task, "wardfix-http-" + COUNT.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        });
        HttpClient.Builder builder = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofMillis(millis(connectSeconds)))
                .proxy(new LocalBypass(selector(proxy))).executor(executor); // no cookie handler: no cookies are kept
        try {
            builder.sslContext(sslContext(caFile));
        } catch (Exception e) {
            executor.shutdownNow();
            throw new SDKError("ca_file is not a readable file with certificates");
        }
        client = builder.build();
    }

    static long millis(double seconds) {
        return Math.max(1, (long) Math.ceil(seconds * 1000));
    }

    void close() {
        executor.shutdown();
    }

    // --- proxy ------------------------------------------------------------------------------------------------

    private static ProxySelector selector(String proxy) {
        if (proxy == null || proxy.isEmpty() || proxy.equals("none")) {
            return null;
        }
        if (proxy.equals("system")) {
            return ProxySelector.getDefault();
        }
        Protocol.Url url;
        try {
            url = Protocol.split(proxy.contains("://") ? proxy : "http://" + proxy);
        } catch (IllegalArgumentException e) {
            throw new SDKError("proxy must be an address such as http://proxy.example.com:3128");
        }
        if (url.hostname == null || !(url.scheme.equals("http") || url.scheme.equals("https"))) {
            throw new SDKError("proxy must be an address such as http://proxy.example.com:3128");
        }
        return ProxySelector.of(InetSocketAddress.createUnresolved(url.hostname, url.port == null ? 80 : url.port));
    }

    /** localhost, 127.0.0.1 and ::1 are never reached through a proxy. */
    private static final class LocalBypass extends ProxySelector {
        private final ProxySelector inner;

        LocalBypass(ProxySelector inner) {
            this.inner = inner;
        }

        @Override
        public List<Proxy> select(URI uri) {
            String host = uri.getHost() == null ? "" : uri.getHost().replace("[", "").replace("]", "");
            if (inner == null || Protocol.isLocal(host.toLowerCase(java.util.Locale.ROOT))) {
                return List.of(Proxy.NO_PROXY);
            }
            List<Proxy> chosen = inner.select(uri);
            return chosen == null || chosen.isEmpty() ? List.of(Proxy.NO_PROXY) : chosen;
        }

        @Override
        public void connectFailed(URI uri, SocketAddress address, IOException e) {
            if (inner != null) {
                inner.connectFailed(uri, address, e);
            }
        }
    }

    // --- certificates -----------------------------------------------------------------------------------------

    /** The certificates of the JDK, those of the system (Windows, macOS) and those of the file the program names. */
    private static SSLContext sslContext(Path caFile) throws Exception {
        List<X509ExtendedTrustManager> managers = new ArrayList<>();
        managers.addAll(managersOf(null));
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        String systemStore = os.startsWith("windows") ? "Windows-ROOT" : os.startsWith("mac") ? "KeychainStore" : null;
        if (systemStore != null) {
            try {
                KeyStore store = KeyStore.getInstance(systemStore);
                store.load(null, null);
                managers.addAll(managersOf(store));
            } catch (Exception e) {
                // the JDK's own certificates remain
            }
        }
        if (caFile != null) {
            KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            int n = 0;
            try (InputStream in = Files.newInputStream(caFile)) {
                for (Certificate certificate : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                    store.setCertificateEntry("extra-" + n++, certificate);
                }
            }
            if (n == 0) {
                throw new IOException("no certificates");
            }
            managers.addAll(managersOf(store));
        }
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {new AnyOf(managers)}, null);
        return context;
    }

    private static List<X509ExtendedTrustManager> managersOf(KeyStore store) throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        List<X509ExtendedTrustManager> out = new ArrayList<>();
        for (TrustManager manager : factory.getTrustManagers()) {
            if (manager instanceof X509ExtendedTrustManager) {
                out.add((X509ExtendedTrustManager) manager);
            }
        }
        return out;
    }

    /** Trusts a chain that one of the stores trusts. Each store checks the host name itself. */
    private static final class AnyOf extends X509ExtendedTrustManager {
        private final List<X509ExtendedTrustManager> managers;

        AnyOf(List<X509ExtendedTrustManager> managers) {
            this.managers = managers;
        }

        private interface Check {
            void run(X509ExtendedTrustManager manager) throws CertificateException;
        }

        private void any(Check check) throws CertificateException {
            CertificateException first = null;
            for (X509ExtendedTrustManager manager : managers) {
                try {
                    check.run(manager);
                    return;
                } catch (CertificateException e) {
                    first = first == null ? e : first;
                }
            }
            throw first != null ? first : new CertificateException("no trusted certificates");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            any(m -> m.checkServerTrusted(chain, authType, engine));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            any(m -> m.checkServerTrusted(chain, authType, socket));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            any(m -> m.checkServerTrusted(chain, authType));
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("not a server");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("not a server");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("not a server");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            List<X509Certificate> all = new ArrayList<>();
            for (X509TrustManager manager : managers) {
                all.addAll(Arrays.asList(manager.getAcceptedIssuers()));
            }
            return all.toArray(new X509Certificate[0]);
        }
    }

    // --- exchanges --------------------------------------------------------------------------------------------

    /** An answer that is still arriving. Read it with {@link #next}; close it in every case. */
    static final class Stream implements AutoCloseable {
        final int status;
        final HttpHeaders headers;
        private final BlockingQueue<Object> queue;
        private final Thread worker;
        private boolean ended;

        private Stream(int status, HttpHeaders headers, BlockingQueue<Object> queue, Thread worker) {
            this.status = status;
            this.headers = headers;
            this.queue = queue;
            this.worker = worker;
        }

        String header(String name) {
            return headers.firstValue(name).orElse("");
        }

        /** The next piece, at most 64 KiB; null at the end. NetworkError after `waitMillis` without data. */
        byte[] next(long waitMillis) {
            if (ended) {
                return null;
            }
            Object item;
            try {
                item = queue.poll(Math.max(1, waitMillis), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                close();
                throw new NetworkError("Interrupted");
            }
            if (item == null) {
                close();
                throw new NetworkError("Timeout");
            }
            if (item == END) {
                ended = true;
                return null;
            }
            if (item instanceof Failure) {
                ended = true;
                throw new NetworkError(((Failure) item).name);
            }
            return (byte[]) item;
        }

        @Override
        public void close() {
            worker.interrupt();
        }
    }

    private static final class Failure {
        final String name;

        Failure(String name) {
            this.name = name;
        }
    }

    private static final class Head {
        final HttpResponse<InputStream> response;

        Head(HttpResponse<InputStream> response) {
            this.response = response;
        }
    }

    static URI uri(String url) {
        StringBuilder safe = new StringBuilder();
        for (char c : url.toCharArray()) {
            if ("\"<>\\^`{|} ".indexOf(c) >= 0) {
                safe.append(String.format("%%%02X", (int) c));
            } else {
                safe.append(c);
            }
        }
        try {
            return new URI(safe.toString());
        } catch (Exception e) {
            throw new NetworkError("the address cannot be used");
        }
    }

    /** Sends one request and waits at most `headMillis` for the status and headers. */
    Stream open(String method, String url, Map<String, String> headers, byte[] body, long totalMillis, long headMillis) {
        HttpRequest.Builder request;
        try {
            request = HttpRequest.newBuilder(uri(url)).timeout(Duration.ofMillis(Math.min(totalMillis, headMillis))).header("Accept-Encoding", "identity");
            for (Map.Entry<String, String> header : headers.entrySet()) {
                request.header(header.getKey(), header.getValue());
            }
            request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        } catch (IllegalArgumentException e) {
            throw new NetworkError("the address cannot be used");
        }
        HttpRequest built = request.build();
        BlockingQueue<Object> queue = new ArrayBlockingQueue<>(16);
        Thread worker = new Thread(() -> exchange(built, queue), THREAD);
        worker.setDaemon(true);
        worker.start();
        Object first;
        try {
            first = queue.poll(headMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            worker.interrupt();
            Thread.currentThread().interrupt();
            throw new NetworkError("Interrupted");
        }
        if (first == null) {
            worker.interrupt();
            throw new NetworkError("Timeout");
        }
        if (first instanceof Failure) {
            throw new NetworkError(((Failure) first).name);
        }
        HttpResponse<InputStream> response = ((Head) first).response;
        return new Stream(response.statusCode(), response.headers(), queue, worker);
    }

    private void exchange(HttpRequest request, BlockingQueue<Object> queue) {
        InputStream in = null;
        try {
            HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            in = response.body();
            queue.put(new Head(response));
            while (true) {
                byte[] block = new byte[64 * 1024];
                int n = in.read(block);
                if (n < 0) {
                    queue.put(END);
                    return;
                }
                if (n > 0) {
                    queue.put(n == block.length ? block : Arrays.copyOf(block, n));
                }
            }
        } catch (InterruptedException e) {
            // given up by the caller
        } catch (Throwable e) {
            if (!Thread.currentThread().isInterrupted()) {
                queue.offer(new Failure(e.getClass().getSimpleName()));
            }
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException e) {
                    // nothing more to do
                }
            }
        }
    }

    /** Status and body of an ordinary answer. */
    static final class Reply {
        final int status;
        final byte[] body;

        Reply(int status, byte[] body) {
            this.status = status;
            this.body = body;
        }
    }

    /** One POST: `waitSeconds` for each piece, `totalSeconds` for all of it, at most `limit` bytes. */
    Reply post(String url, byte[] body, String contentType, long limit, double waitSeconds, double totalSeconds) {
        long total = millis(totalSeconds), wait = millis(waitSeconds);
        long giveUp = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(total);
        try (Stream stream = open("POST", url, Map.of("Content-Type", contentType), body, total, total)) {
            Long expected = length(stream.header("Content-Length"));
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            while (true) {
                long left = TimeUnit.NANOSECONDS.toMillis(giveUp - System.nanoTime());
                if (left <= 0) {
                    throw new NetworkError("Timeout");
                }
                byte[] block = stream.next(Math.min(wait, left));
                if (block == null) {
                    break;
                }
                if (out.size() + (long) block.length > limit) {
                    throw new NetworkError("the answer is too large");
                }
                out.write(block, 0, block.length);
            }
            if (expected != null && out.size() < expected) {
                throw new NetworkError("the answer was cut short");
            }
            return new Reply(stream.status, out.toByteArray());
        }
    }

    static Long length(String text) {
        return text.matches("[0-9]{1,18}") ? Long.valueOf(text) : null;
    }
}
