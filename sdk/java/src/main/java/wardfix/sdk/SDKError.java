package wardfix.sdk;

/**
 * The base of every error of this SDK, and the error for wrong settings. Unchecked, like the errors of the JDK's own
 * libraries. No message, cause or {@code toString()} of any of them contains a license key, password, installation token,
 * session key, pass or download link.
 */
public class SDKError extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public SDKError(String message) {
        super(message, null, false, true);
    }
}
