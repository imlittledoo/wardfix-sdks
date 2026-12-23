package wardfix.sdk;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The real server refused. {@link #code()} is one of the server's codes (codes this SDK does not know are passed on),
 * {@link #serverMessage()} the text of the company, to show, {@link #data()} what else the server said.
 */
public class AuthError extends SDKError {
    private static final long serialVersionUID = 1L;
    private final String code;
    private final String serverMessage;
    private transient Map<String, Object> data;
    transient boolean handled;

    public AuthError(String code, String message, Map<String, Object> data) {
        super(message == null || message.isEmpty() ? code : code + ": " + message);
        this.code = code;
        this.serverMessage = message == null ? "" : message;
        this.data = data == null ? new LinkedHashMap<>() : new LinkedHashMap<>(data);
    }

    public String code() {
        return code;
    }

    public String serverMessage() {
        return serverMessage;
    }

    public Map<String, Object> data() {
        return Collections.unmodifiableMap(data);
    }

    Map<String, Object> rawData() {
        return data;
    }

    void setData(Map<String, Object> data) {
        this.data = data;
    }
}
