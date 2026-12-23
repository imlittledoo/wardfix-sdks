package wardfix.sdk;

/** The session is over (HTTP 401 or 409) and could not be renewed. */
public class SessionExpiredError extends SDKError {
    private static final long serialVersionUID = 1L;

    public SessionExpiredError(String message) {
        super(message);
    }
}
