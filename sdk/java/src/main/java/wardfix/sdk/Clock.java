package wardfix.sdk;

/** The computer's clock. Everything that depends on the date asks here, so that the conformance driver can move it. */
final class Clock {
    private Clock() {
    }

    static volatile long offset;

    static long now() {
        return Math.floorDiv(System.currentTimeMillis(), 1000L) + offset;
    }
}
