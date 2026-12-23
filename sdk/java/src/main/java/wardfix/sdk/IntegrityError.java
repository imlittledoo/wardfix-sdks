package wardfix.sdk;

/** The answer is not genuine: forged, changed, replayed or out of order. Never repeat by yourself, never go on as if it were fine. */
public class IntegrityError extends SDKError {
    private static final long serialVersionUID = 1L;

    public IntegrityError(String message) {
        super(message);
    }
}
