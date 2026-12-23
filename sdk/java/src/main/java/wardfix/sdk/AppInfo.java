package wardfix.sdk;

/**
 * What the server says about the product in the handshake. {@code status} is "active", "maintenance" or "disabled";
 * {@code message} is the company's note to show. {@code downloadUrl}, {@code minVersion} and {@code message} come from the
 * server without a signature of the company: a program that shows or opens {@code downloadUrl} trusts the server.
 */
public record AppInfo(String name, String status, String latestVersion, String minVersion, String downloadUrl, String message) {
}
