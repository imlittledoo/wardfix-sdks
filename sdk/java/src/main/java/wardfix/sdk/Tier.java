package wardfix.sdk;

/** One tier of a customer. {@code expiresAt} is a Unix time, or null for never. Only active tiers give access. */
public record Tier(String name, int level, Long expiresAt, boolean active) {
}
