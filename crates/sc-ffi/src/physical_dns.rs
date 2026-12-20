//! Physical network interface validation and Apple `<dns_sd.h>` (`DNSServiceGetAddrInfo`)
//! interface-scoped DNS resolver (`PhysicalInterfaceDnsResolver`).

use sc_types::DnsResolver;

/// Maximum unique IP addresses returned by a single physical interface DNS lookup.
pub const MAX_PHYSICAL_DNS_IPS: usize = 16;

/// Returns `true` if `iface` matches a virtual/tunnel network interface prefix
/// (`utun*`, `tun*`, `tap*`, `ppp*`, `ipsec*`, `wg*`, ASCII case-insensitive).
pub fn is_virtual_tunnel_interface(iface: &str) -> bool {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    ["utun", "tun", "tap", "ppp", "ipsec", "wg"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Validate that a requested probe interface name is non-empty, contains no NUL bytes,
/// and is NOT a virtual tunnel interface (`utun*`, `tun*`, `tap*`, `ppp*`, `ipsec*`, `wg*`).
pub fn validate_non_tunnel_interface(raw_iface: &str) -> std::result::Result<String, String> {
    let trimmed = raw_iface.trim();
    if trimmed.is_empty() {
        return Err("probe interface name is empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("probe interface name contains interior NUL byte".to_string());
    }
    if is_virtual_tunnel_interface(trimmed) {
        return Err(format!(
            "refusing to probe over virtual tunnel interface '{trimmed}'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Build an interface-scoped [`DnsResolver`] for physical network probes.
///
/// On Apple platforms, uses `<dns_sd.h>` `DNSServiceGetAddrInfo` bound to `if_nametoindex(iface)`.
/// On non-Apple platforms, validates the physical interface name and uses [`sc_types::SystemDnsResolver`].
pub fn build_probe_dns_resolver(
    interface: Option<&str>,
) -> std::result::Result<std::sync::Arc<dyn DnsResolver>, String> {
    let Some(raw) = interface.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(std::sync::Arc::new(sc_types::SystemDnsResolver));
    };
    let clean = validate_non_tunnel_interface(raw)?;
    #[cfg(target_vendor = "apple")]
    {
        let resolver = PhysicalInterfaceDnsResolver::new(&clean).map_err(|e| e.to_string())?;
        Ok(std::sync::Arc::new(resolver))
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = clean;
        Ok(std::sync::Arc::new(sc_types::SystemDnsResolver))
    }
}

#[cfg(target_vendor = "apple")]
mod apple_dnssd {
    use super::*;
    use async_trait::async_trait;
    use sc_types::{HostOverride, Result, ScError};
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::{Duration, Instant};

    type DNSServiceRef = *mut c_void;
    type DNSServiceFlags = u32;
    type DNSServiceProtocol = u32;
    type DNSServiceErrorType = i32;

    const K_DNS_SERVICE_FLAGS_MORE_COMING: DNSServiceFlags = 0x1;
    const K_DNS_SERVICE_FLAGS_ADD: DNSServiceFlags = 0x2;
    const K_DNS_SERVICE_FLAGS_RETURN_INTERMEDIATES: DNSServiceFlags = 0x1000;
    const K_DNS_SERVICE_FLAGS_TIMEOUT: DNSServiceFlags = 0x10000;

    const K_DNS_SERVICE_PROTOCOL_IPV4: DNSServiceProtocol = 0x01;
    const K_DNS_SERVICE_PROTOCOL_IPV6: DNSServiceProtocol = 0x02;

    const K_DNS_SERVICE_ERR_NO_ERROR: DNSServiceErrorType = 0;
    const K_DNS_SERVICE_ERR_NO_SUCH_NAME: DNSServiceErrorType = -65538;
    const K_DNS_SERVICE_ERR_NO_SUCH_RECORD: DNSServiceErrorType = -65554;

    const DEFAULT_PHYSICAL_DNS_TIMEOUT: Duration = Duration::from_secs(4);
    const SECOND_FAMILY_GRACE: Duration = Duration::from_millis(50);

    type DNSServiceGetAddrInfoReply = unsafe extern "C" fn(
        sd_ref: DNSServiceRef,
        flags: DNSServiceFlags,
        interface_index: u32,
        error_code: DNSServiceErrorType,
        hostname: *const c_char,
        address: *const libc::sockaddr,
        ttl: u32,
        context: *mut c_void,
    );

    #[link(name = "System")]
    unsafe extern "C" {
        fn DNSServiceGetAddrInfo(
            sd_ref: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            protocol: DNSServiceProtocol,
            hostname: *const c_char,
            callback: Option<DNSServiceGetAddrInfoReply>,
            context: *mut c_void,
        ) -> DNSServiceErrorType;

        fn DNSServiceRefSockFD(sd_ref: DNSServiceRef) -> c_int;
        fn DNSServiceProcessResult(sd_ref: DNSServiceRef) -> DNSServiceErrorType;
        fn DNSServiceRefDeallocate(sd_ref: DNSServiceRef);
    }

    struct DnsServiceGuard(DNSServiceRef);

    impl Drop for DnsServiceGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DNSServiceRefDeallocate(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    #[derive(Default)]
    struct AddrInfoCallbackCtx {
        addrs: Vec<IpAddr>,
        more_coming: bool,
        got_v4: bool,
        got_v6: bool,
        no_such_record: u8,
        nxdomain: bool,
        fatal_err: Option<DNSServiceErrorType>,
        last_error: Option<DNSServiceErrorType>,
    }

    unsafe extern "C" fn addrinfo_reply_cb(
        _sd_ref: DNSServiceRef,
        flags: DNSServiceFlags,
        _interface_index: u32,
        error_code: DNSServiceErrorType,
        _hostname: *const c_char,
        address: *const libc::sockaddr,
        _ttl: u32,
        context: *mut c_void,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if context.is_null() {
                return;
            }
            let ctx = unsafe { &mut *context.cast::<AddrInfoCallbackCtx>() };
            ctx.more_coming = (flags & K_DNS_SERVICE_FLAGS_MORE_COMING) != 0;

            if error_code != K_DNS_SERVICE_ERR_NO_ERROR {
                ctx.last_error = Some(error_code);
                match error_code {
                    K_DNS_SERVICE_ERR_NO_SUCH_RECORD => {
                        ctx.no_such_record = ctx.no_such_record.saturating_add(1);
                    }
                    K_DNS_SERVICE_ERR_NO_SUCH_NAME => {
                        ctx.nxdomain = true;
                    }
                    other => {
                        ctx.fatal_err.get_or_insert(other);
                    }
                }
                return;
            }

            if (flags & K_DNS_SERVICE_FLAGS_ADD) == 0 || address.is_null() {
                return;
            }

            let family = unsafe { i32::from(std::ptr::addr_of!((*address).sa_family).read_unaligned()) };
            let maybe_ip = match family {
                libc::AF_INET => {
                    let sin = unsafe { std::ptr::read_unaligned(address.cast::<libc::sockaddr_in>()) };
                    ctx.got_v4 = true;
                    Some(IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes())))
                }
                libc::AF_INET6 => {
                    let sin6 = unsafe { std::ptr::read_unaligned(address.cast::<libc::sockaddr_in6>()) };
                    ctx.got_v6 = true;
                    Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                }
                _ => None,
            };

            if let Some(ip) = maybe_ip
                && !ip.is_unspecified()
                && ctx.addrs.len() < MAX_PHYSICAL_DNS_IPS
                && !ctx.addrs.contains(&ip)
            {
                ctx.addrs.push(ip);
            }
        }));
    }

    fn query_dnssd_addrinfo(
        if_index: u32,
        iface_name: &str,
        c_host: &CString,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>> {
        let mut sd_ref: DNSServiceRef = std::ptr::null_mut();
        let mut ctx = AddrInfoCallbackCtx::default();

        let flags = K_DNS_SERVICE_FLAGS_RETURN_INTERMEDIATES | K_DNS_SERVICE_FLAGS_TIMEOUT;
        let proto = K_DNS_SERVICE_PROTOCOL_IPV4 | K_DNS_SERVICE_PROTOCOL_IPV6;

        let rc = unsafe {
            DNSServiceGetAddrInfo(
                &raw mut sd_ref,
                flags,
                if_index,
                proto,
                c_host.as_ptr(),
                Some(addrinfo_reply_cb),
                (&raw mut ctx).cast(),
            )
        };
        if rc != K_DNS_SERVICE_ERR_NO_ERROR || sd_ref.is_null() {
            return Err(ScError::Dns(format!(
                "DNSServiceGetAddrInfo failed on interface '{iface_name}' (ifindex={if_index}): code {rc}"
            )));
        }

        let sd_guard = DnsServiceGuard(sd_ref);
        let sock_fd = unsafe { DNSServiceRefSockFD(sd_ref) };
        if sock_fd < 0 {
            drop(sd_guard);
            return Err(ScError::Dns(format!(
                "DNSServiceRefSockFD returned invalid fd {sock_fd} on '{iface_name}'"
            )));
        }

        let deadline = Instant::now() + timeout;
        let mut grace_deadline: Option<Instant> = None;

        loop {
            let effective_dl = match grace_deadline {
                Some(g) => deadline.min(g),
                None => deadline,
            };
            let now = Instant::now();
            if now >= effective_dl {
                break;
            }
            let wait_ms = effective_dl
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, i32::MAX as u128) as c_int;

            let mut pfd = libc::pollfd {
                fd: sock_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
            if prc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if prc == 0 {
                break;
            }

            if (pfd.revents & libc::POLLNVAL) != 0 {
                ctx.fatal_err.get_or_insert(-1);
                break;
            }

            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let proc_rc = unsafe { DNSServiceProcessResult(sd_ref) };
                if proc_rc != K_DNS_SERVICE_ERR_NO_ERROR {
                    ctx.fatal_err.get_or_insert(proc_rc);
                    break;
                }
            }

            if ctx.addrs.len() >= MAX_PHYSICAL_DNS_IPS {
                break;
            }

            if !ctx.more_coming {
                if ctx.fatal_err.is_some() || ctx.nxdomain {
                    break;
                }
                let both_settled = (ctx.got_v4 && ctx.got_v6)
                    || (ctx.got_v4 && ctx.no_such_record >= 1)
                    || (ctx.got_v6 && ctx.no_such_record >= 1)
                    || ctx.no_such_record >= 2;
                if both_settled {
                    break;
                }
                if !ctx.addrs.is_empty() && grace_deadline.is_none() {
                    grace_deadline = Some(Instant::now() + SECOND_FAMILY_GRACE);
                }
            }
        }

        // Explicitly deallocate `DNSServiceRef` before `ctx` drops from the stack frame.
        drop(sd_guard);

        if !ctx.addrs.is_empty() {
            return Ok(ctx.addrs);
        }

        if Instant::now() >= deadline && ctx.last_error.is_none() {
            return Err(ScError::Timeout);
        }

        Err(ScError::Dns(format!(
            "no addresses resolved for '{}' on physical interface '{iface_name}' (error={:?})",
            c_host.to_string_lossy(),
            ctx.last_error
        )))
    }

    /// Apple `<dns_sd.h>` DNS resolver pinned to a verified physical network interface
    /// (`if_nametoindex`) so physical probe lookups never traverse an active `utun` tunnel.
    #[derive(Clone, Debug)]
    pub struct PhysicalInterfaceDnsResolver {
        interface: String,
        c_interface: CString,
        timeout: Duration,
    }

    impl PhysicalInterfaceDnsResolver {
        pub fn new(interface: &str) -> Result<Self> {
            let clean = validate_non_tunnel_interface(interface).map_err(ScError::Config)?;
            let c_interface = CString::new(clean.clone())
                .map_err(|_| ScError::Config(format!("invalid interface name '{clean}'")))?;
            let if_index = unsafe { libc::if_nametoindex(c_interface.as_ptr()) };
            if if_index == 0 {
                return Err(ScError::Config(format!(
                    "physical interface '{clean}' not found (if_nametoindex == 0)"
                )));
            }
            Ok(Self {
                interface: clean,
                c_interface,
                timeout: DEFAULT_PHYSICAL_DNS_TIMEOUT,
            })
        }

        pub fn with_timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout.max(Duration::from_millis(50));
            self
        }

        pub fn interface(&self) -> &str {
            &self.interface
        }
    }

    #[async_trait]
    impl DnsResolver for PhysicalInterfaceDnsResolver {
        async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
            let trimmed = host.trim();
            let unbracketed = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(trimmed);
            if unbracketed.is_empty() {
                return Err(ScError::Dns("empty hostname".into()));
            }
            if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }

            let normalized = unbracketed.trim_end_matches('.');
            if normalized.is_empty() {
                return Err(ScError::Dns("empty hostname".into()));
            }
            if normalized.len() > 253 {
                return Err(ScError::Dns(format!(
                    "hostname exceeds 253 bytes: '{normalized}'"
                )));
            }

            let lower = normalized.to_ascii_lowercase();
            if lower == "onion" || lower.ends_with(".onion") {
                return Err(ScError::Dns(format!(
                    "refusing to resolve .onion domain '{host}' on physical interface '{}'",
                    self.interface
                )));
            }
            if lower == "localhost" || lower.ends_with(".localhost") {
                return Ok(vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ]);
            }

            let if_index = unsafe { libc::if_nametoindex(self.c_interface.as_ptr()) };
            if if_index == 0 {
                return Err(ScError::Dns(format!(
                    "physical interface '{}' is unavailable (if_nametoindex == 0)",
                    self.interface
                )));
            }

            let c_host = CString::new(normalized)
                .map_err(|_| ScError::Dns(format!("invalid hostname '{host}'")))?;
            let iface_name = self.interface.clone();
            let timeout = self.timeout;

            static PHYSICAL_DNS_SEM: std::sync::OnceLock<tokio::sync::Semaphore> =
                std::sync::OnceLock::new();
            let sem = PHYSICAL_DNS_SEM.get_or_init(|| tokio::sync::Semaphore::new(8));
            let _permit = tokio::time::timeout(timeout, sem.acquire())
                .await
                .map_err(|_| ScError::Timeout)?
                .map_err(|_| ScError::Dns("physical dns semaphore closed".into()))?;

            tokio::task::spawn_blocking(move || {
                query_dnssd_addrinfo(if_index, &iface_name, &c_host, timeout)
            })
            .await
            .map_err(|e| ScError::Dns(format!("physical dns worker task failed: {e}")))?
        }

        fn lookup_host_override(&self, _domain: &str) -> Option<HostOverride> {
            None
        }
    }
}

#[cfg(target_vendor = "apple")]
pub use apple_dnssd::PhysicalInterfaceDnsResolver;
