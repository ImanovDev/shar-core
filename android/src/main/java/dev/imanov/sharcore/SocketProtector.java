package dev.imanov.sharcore;

/**
 * Callback invoked by SharCore before connecting or binding outbound OS sockets
 * so Android {@code android.net.VpnService#protect(int)} can exempt them from routing
 * back into the active TUN interface.
 */
@FunctionalInterface
public interface SocketProtector {
    /**
     * Protect {@code fd} from routing through the active VPN interface.
     *
     * @param fd raw POSIX socket file descriptor
     * @return {@code true} if the socket was protected; {@code false} to abort the dial
     */
    boolean protectFd(int fd);
}
