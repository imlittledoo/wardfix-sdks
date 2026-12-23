package wardfix.sdk;

import java.util.Map;

/**
 * A newer version whose signature was checked. {@code notes} and {@code publishedAt} are not covered by that signature;
 * {@code notes} is plain text. {@code downloadRefused} is "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED".
 */
public final class Update {
    public final String id;
    public final String version;
    public final long sequence;
    public final String channel;
    public final boolean security;
    public final String fileName;
    public final long size;
    public final String sha256;
    public final long expiresAt;
    public final String notes;
    public final Long publishedAt;
    public final String downloadRefused;
    /** The answer of the server, with the download link, which is private. */
    volatile Map<String, Object> offer;

    Update(String id, Map<String, Object> manifest, String notes, Long publishedAt, String downloadRefused, Map<String, Object> offer) {
        this.id = id;
        this.version = (String) manifest.get("version");
        this.sequence = (Long) manifest.get("sequence");
        this.channel = (String) manifest.get("channel");
        this.security = (Boolean) manifest.get("security");
        this.fileName = (String) manifest.get("file_name");
        this.size = (Long) manifest.get("size");
        this.sha256 = (String) manifest.get("sha256");
        this.expiresAt = (Long) manifest.get("expires_at");
        this.notes = notes;
        this.publishedAt = publishedAt;
        this.downloadRefused = downloadRefused;
        this.offer = offer;
    }

    public boolean canDownload() {
        return downloadRefused.isEmpty();
    }

    @Override
    public String toString() {
        return "Update[version=" + version + ", sequence=" + sequence + ", security=" + security + ", file=" + fileName + ", size=" + size
                + (downloadRefused.isEmpty() ? "" : ", refused=" + downloadRefused) + "]";
    }
}
