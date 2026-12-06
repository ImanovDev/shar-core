package dev.imanov.sharcore;

/**
 * Android JNI bridge for the SharCore Rust proxy/VPN engine ({@code libsharcore.so}).
 *
 * <p>All engine lifecycle, health, routing, traffic stats, and probe operations go through
 * {@link #invoke(String)} using the {@code apiVersion = 3} JSON envelope.
 */
public final class SharCore {
    static {
        try {
            System.loadLibrary("c++_shared");
        } catch (UnsatisfiedLinkError ignored) {
            // Optional when libc++ is linked statically.
        }
        System.loadLibrary("sharcore");
    }

    private SharCore() {}

    /** Force loading {@code libsharcore.so} eagerly if not already initialized. */
    public static void ensureLoaded() {
        // Static initializer performs loading.
    }

    /**
     * Execute a SharCore {@code apiVersion = 3} JSON method and return the UTF-8 JSON response
     * envelope ({@code {"success":bool,"data":...,"error":"..."}}).
     */
    public static String invoke(String requestJson) {
        String response = nativeInvoke(requestJson);
        if (response == null) {
            return "{\"success\":false,\"data\":null,\"error\":\"jni returned null response\"}";
        }
        return response;
    }

    /**
     * Register the global outbound socket protector (typically {@code vpnService::protect}).
     * Pass {@code null} or call {@link #clearProtector()} when the VPN service stops.
     */
    public static void registerProtector(SocketProtector protector) {
        if (protector == null) {
            nativeClearProtector();
        } else {
            nativeRegisterProtector(protector);
        }
    }

    /** Clear any previously registered {@link SocketProtector}. */
    public static void clearProtector() {
        nativeClearProtector();
    }

    /**
     * Set one or more comma-separated physical bootstrap DNS servers (for example
     * {@code "1.1.1.1:53,8.8.8.8:53"}) used over protected sockets to resolve proxy server
     * hostnames without looping into Android {@code dnsproxyd}.
     */
    public static void setDns(String endpoint) {
        if (endpoint == null || endpoint.trim().isEmpty()) {
            nativeResetDns();
        } else {
            nativeSetDns(endpoint);
        }
    }

    /** Clear custom physical bootstrap DNS servers configured via {@link #setDns(String)}. */
    public static void resetDns() {
        nativeResetDns();
    }

    private static native String nativeInvoke(String requestJson);

    private static native void nativeRegisterProtector(SocketProtector protector);

    private static native void nativeClearProtector();

    private static native void nativeSetDns(String endpoint);

    private static native void nativeResetDns();
}
