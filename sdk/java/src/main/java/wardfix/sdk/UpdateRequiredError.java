package wardfix.sdk;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * This version is no longer let in. {@link #downloadUrl()} is what the server says: it is not signed by the company, and a
 * program that shows or opens it trusts the server.
 */
public class UpdateRequiredError extends AuthError {
    private static final long serialVersionUID = 1L;
    private final String downloadUrl;

    public UpdateRequiredError(String message, String downloadUrl) {
        super("UPDATE_REQUIRED", message, data(downloadUrl));
        this.downloadUrl = downloadUrl;
    }

    private static Map<String, Object> data(String downloadUrl) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("download_url", downloadUrl);
        return data;
    }

    public String downloadUrl() {
        return downloadUrl;
    }
}
