package android.os;

import java.time.Clock;

/**
 * The unit test stand-in for the {@code android.os.SystemClock} that Gradle's mockable android.jar supplies, so a JVM
 * test can put the elapsed clock at a chosen point. Every method keeps the mockable stub's own answer (0, false, or
 * nothing) unless a test sets an elapsed override on its own thread: tests that set none, and threads that never set
 * one, see exactly what the stub returns, so the rest of the JVM suite is untouched.
 *
 * <p>Only {@link #elapsedRealtime()} and {@link #elapsedRealtimeNanos()} follow the override; the uptime and thread
 * clocks stay at the stub's 0.
 */
public final class SystemClock {
    private static final ThreadLocal<Long> ELAPSED = new ThreadLocal<>();

    /** Places this thread's elapsed clock at {@code ms} milliseconds; clear it in a finally. */
    public static void overrideElapsedRealtime(long ms) {
        ELAPSED.set(ms);
    }

    /** Puts this thread's elapsed clock back to the stub's 0. */
    public static void clearElapsedRealtime() {
        ELAPSED.remove();
    }

    public static long elapsedRealtime() {
        Long ms = ELAPSED.get();
        return ms != null ? ms : 0L;
    }

    public static long elapsedRealtimeNanos() {
        Long ms = ELAPSED.get();
        return ms != null ? ms * 1_000_000L : 0L;
    }

    public static long uptimeMillis() {
        return 0L;
    }

    public static long uptimeNanos() {
        return 0L;
    }

    public static long currentThreadTimeMillis() {
        return 0L;
    }

    public static boolean setCurrentTimeMillis(long millis) {
        return false;
    }

    public static void sleep(long ms) {
    }

    public static Clock currentGnssTimeClock() {
        return null;
    }

    public static Clock currentNetworkTimeClock() {
        return null;
    }
}
