package wardfix.sdk;

import java.util.List;

/**
 * The customer who is signed in. {@code offline} is true when this was read from the offline pass because the server could
 * not be reached; {@code createdAt} and {@code lastLogin} are null then.
 */
public record User(String username, int level, List<Tier> tiers, Long createdAt, Long lastLogin, boolean offline) {
    /** The customer's tier with this name, or null. */
    public Tier tier(String name) {
        for (Tier tier : tiers) {
            if (tier.name().equals(name)) {
                return tier;
            }
        }
        return null;
    }

    /** True when the access level reaches {@code wanted}: the same check the server makes. */
    public boolean hasLevel(int wanted) {
        return level >= wanted;
    }
}
