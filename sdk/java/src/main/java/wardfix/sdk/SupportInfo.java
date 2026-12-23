package wardfix.sdk;

/** Until when the company supports this program. {@code endsAt} is null when it set no date. */
public record SupportInfo(Long endsAt, boolean ended) {
}
