package wardfix.sdk;

import java.util.LinkedHashMap;
import java.util.Map;

/** Codes RATE_LIMITED and BLOCKED. {@link #retryAfter()} is in seconds. */
public class RateLimitedError extends AuthError {
    private static final long serialVersionUID = 1L;
    private final long retryAfter;

    public RateLimitedError(String message, long retryAfter, String code) {
        super(code, message, data(retryAfter));
        this.retryAfter = retryAfter;
    }

    private static Map<String, Object> data(long retryAfter) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("retry_after", retryAfter);
        return data;
    }

    public long retryAfter() {
        return retryAfter;
    }
}
