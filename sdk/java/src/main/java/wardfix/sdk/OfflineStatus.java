package wardfix.sdk;

/**
 * How long this program could go on without a connection, starting now. {@code reason}: "valid", "no_pass", "expired",
 * "clock_turned_back", "malformed", ... For "clock_turned_back" tell the customer to check the date of this computer.
 */
public record OfflineStatus(boolean usable, String reason, Long until, long secondsLeft, int level) {
}
