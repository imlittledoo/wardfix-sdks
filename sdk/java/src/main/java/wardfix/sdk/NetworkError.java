package wardfix.sdk;

/**
 * Nobody answered, or not in the form of HTTP that was expected. When a sign-in or {@code check} fails with this,
 * {@link #offline()} says why the offline pass did not help ("no_pass", "expired", "clock_turned_back", "other_user", ...);
 * it is empty for every other call.
 */
public class NetworkError extends SDKError {
    private static final long serialVersionUID = 1L;
    String offline = "";

    public NetworkError(String message) {
        super(message);
    }

    public String offline() {
        return offline;
    }
}
