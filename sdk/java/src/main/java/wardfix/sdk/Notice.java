package wardfix.sdk;

import java.util.List;

/**
 * A message from the company about a security flaw. {@code subject} and {@code body} are plain text without control and
 * direction characters: never show them as HTML.
 */
public record Notice(String id, long createdAt, String severity, boolean exploited, String subject, String body, List<String> versions,
                     String fixedIn, String releaseId) {
}
