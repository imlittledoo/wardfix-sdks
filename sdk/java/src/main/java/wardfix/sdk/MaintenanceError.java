package wardfix.sdk;

/** The company set the product to maintenance. */
public class MaintenanceError extends AuthError {
    private static final long serialVersionUID = 1L;

    public MaintenanceError(String message) {
        super("MAINTENANCE", message, null);
    }
}
