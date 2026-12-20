//! Raw Layer-3 packet bridge C FFI (`sc_engine_start_with_packets`, `sc_engine_stop`,
//! `sc_packet_send`, `sc_packet_recv`, `sc_packet_output_dropped`, `sc_packet_close`,
//! `sc_packet_free`).

use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use sc_tun::{DEFAULT_MAX_PACKET_SIZE, PacketEndpoint, PacketStatus};

use crate::instance::{build_core_components, start_managed_instance_with_packets};

pub const SC_PACKET_OK: i32 = PacketStatus::Ok as i32;
pub const SC_PACKET_EMPTY: i32 = PacketStatus::Empty as i32;
pub const SC_PACKET_FULL: i32 = PacketStatus::Full as i32;
pub const SC_PACKET_CLOSED: i32 = PacketStatus::Closed as i32;
pub const SC_PACKET_INVALID: i32 = PacketStatus::Invalid as i32;
pub const SC_PACKET_TOO_LARGE: i32 = PacketStatus::TooLarge as i32;
pub const SC_PACKET_BUFFER_TOO_SMALL: i32 = PacketStatus::BufferTooSmall as i32;

const MAX_TUN_TAG_BYTES: usize = 1024;

/// Opaque C handle owning a strong reference to an in-memory [`PacketEndpoint`].
///
/// Stopping the engine closes the underlying packet queues (`SC_PACKET_CLOSED`), while
/// the `ScPacketEndpoint *` allocation itself remains valid until freed by [`sc_packet_free`].
pub struct ScPacketEndpoint {
    inner: Arc<PacketEndpoint>,
}

fn write_out_error(out_error: *mut *mut c_char, msg: impl Into<String>) {
    if out_error.is_null() {
        return;
    }
    let sanitized = msg.into().replace('\0', " ");
    let cstr = CString::new(sanitized)
        .unwrap_or_else(|_| CString::from(c"internal error encoding failure message"));
    unsafe {
        *out_error = cstr.into_raw();
    }
}

fn read_bounded_optional_cstr<'a>(
    ptr: *const c_char,
    max_len: usize,
    label: &str,
) -> std::result::Result<&'a str, String> {
    if ptr.is_null() {
        return Ok("");
    }
    let len = unsafe { libc::strnlen(ptr, max_len.saturating_add(1)) };
    if len > max_len {
        return Err(format!("{label} exceeds {max_len} bytes"));
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_| format!("invalid utf-8 in {label}"))
}

fn stop_singleton_managed_instance() {
    let Ok(g) = super::globals() else {
        return;
    };
    let mut guard = g.core_mu.lock();
    *g.active_instance.write() = None;
    g.health.on_instance_stop();
    if let Some(inst) = guard.take() {
        if let Some(ref ep) = inst.packet_endpoint {
            ep.close();
        }
        g.runtime.block_on(inst.shutdown());
    }
    drop(guard);
    super::relieve_malloc_pressure();
}

/// Start the singleton managed engine instance with an in-memory raw Layer-3 [`ScPacketEndpoint`]
/// attached to the matching `tun` inbound (`tun_tag`, or the sole `tun` inbound when `tun_tag` is
/// null or empty).
///
/// On failure returns `false` and, if `out_error` is non-null, writes a NUL-terminated error
/// string that must be freed via [`crate::sc_engine_free_str`].
///
/// # Safety
/// - `config_json` must point to `config_len` readable UTF-8 bytes when `config_len > 0`.
/// - `tun_tag` must be either null or a valid NUL-terminated UTF-8 C string.
/// - `out_endpoint` must be a valid writable pointer to `*mut ScPacketEndpoint`.
/// - `out_error` must be either null or a valid writable pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_engine_start_with_packets(
    config_json: *const c_char,
    config_len: usize,
    tun_tag: *const c_char,
    max_packets: usize,
    max_bytes: usize,
    out_endpoint: *mut *mut ScPacketEndpoint,
    out_error: *mut *mut c_char,
) -> bool {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if !out_endpoint.is_null() {
            unsafe {
                *out_endpoint = std::ptr::null_mut();
            }
        }
        if !out_error.is_null() {
            unsafe {
                *out_error = std::ptr::null_mut();
            }
        }

        if out_endpoint.is_null() {
            write_out_error(out_error, "out_endpoint is null");
            return false;
        }
        if config_json.is_null() {
            write_out_error(out_error, "config_json is null");
            return false;
        }
        if config_len == 0 {
            write_out_error(out_error, "config_json is empty");
            return false;
        }
        if config_len > super::MAX_INVOKE_JSON_BYTES || config_len > isize::MAX as usize {
            write_out_error(out_error, "config_json exceeds the 16 MiB size limit");
            return false;
        }
        if max_packets == 0 || max_bytes == 0 || max_bytes > isize::MAX as usize {
            write_out_error(
                out_error,
                "max_packets and max_bytes must be greater than zero and <= isize::MAX",
            );
            return false;
        }
        if sc_types::is_in_host_callback() {
            write_out_error(
                out_error,
                "cannot call sc_engine_start_with_packets from inside a host callback",
            );
            return false;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            write_out_error(
                out_error,
                "cannot call sc_engine_start_with_packets from inside a Tokio runtime",
            );
            return false;
        }

        let cfg_bytes = unsafe { std::slice::from_raw_parts(config_json.cast::<u8>(), config_len) };
        let Ok(cfg_str) = std::str::from_utf8(cfg_bytes) else {
            write_out_error(out_error, "invalid utf-8 in config_json");
            return false;
        };

        let wanted_tag = match read_bounded_optional_cstr(tun_tag, MAX_TUN_TAG_BYTES, "tun_tag") {
            Ok(t) => t,
            Err(e) => {
                write_out_error(out_error, e);
                return false;
            }
        };

        let endpoint = match PacketEndpoint::new(max_packets, max_bytes, DEFAULT_MAX_PACKET_SIZE) {
            Ok(ep) => ep,
            Err(e) => {
                write_out_error(out_error, e.to_string());
                return false;
            }
        };

        let g = match super::globals() {
            Ok(g) => g,
            Err(e) => {
                write_out_error(out_error, e);
                return false;
            }
        };

        let mut guard = g.core_mu.lock();
        if guard.is_some() {
            write_out_error(out_error, "xray is already running");
            return false;
        }

        let prepared = {
            let _enter = g.runtime.enter();
            match build_core_components(cfg_str) {
                Ok(p) => p,
                Err(e) => {
                    write_out_error(out_error, e);
                    return false;
                }
            }
        };

        let ordered_for_health = prepared.ordered_outbounds.clone();
        match g.runtime.block_on(start_managed_instance_with_packets(
            prepared,
            wanted_tag,
            Arc::clone(&endpoint),
        )) {
            Ok(inst) => {
                *g.active_instance.write() = Some(Arc::clone(&inst.shared));
                *guard = Some(inst);
                g.health.on_instance_start(ordered_for_health);
                drop(guard);
                super::relieve_malloc_pressure();

                let raw_handle = Box::into_raw(Box::new(ScPacketEndpoint { inner: endpoint }));
                unsafe {
                    *out_endpoint = raw_handle;
                }
                true
            }
            Err(e) => {
                endpoint.close();
                *g.active_instance.write() = None;
                drop(guard);
                write_out_error(out_error, e);
                false
            }
        }
    }));

    match outcome {
        Ok(started) => started,
        Err(_) => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                write_out_error(out_error, "internal panic in sharcore");
            }));
            false
        }
    }
}

/// Stop the singleton managed engine instance if running (closing any attached `PacketEndpoint`
/// queues). Safe no-op if no instance is currently running.
#[unsafe(no_mangle)]
pub extern "C" fn sc_engine_stop() {
    let _ = catch_unwind(|| {
        if sc_types::is_in_host_callback() {
            return;
        }
        if let Ok(cur) = tokio::runtime::Handle::try_current() {
            if let Ok(g) = super::globals()
                && cur.id() == g.runtime.handle().id()
            {
                return;
            }
            let _ = std::thread::spawn(stop_singleton_managed_instance).join();
        } else {
            stop_singleton_managed_instance();
        }
    });
}

/// Enqueue a raw Layer-3 IPv4 or IPv6 packet from the host into the TUN stack without blocking.
///
/// # Safety
/// - `endpoint` must be null or a live pointer returned by [`sc_engine_start_with_packets`] that
///   has not yet been passed to [`sc_packet_free`].
/// - `packet` must be null or point to `len` readable bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_packet_send(
    endpoint: *const ScPacketEndpoint,
    packet: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if endpoint.is_null() || packet.is_null() || len == 0 || len > isize::MAX as usize {
            return SC_PACKET_INVALID;
        }
        let ep = unsafe { &*endpoint };
        let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
        ep.inner.send_packet(bytes) as i32
    }))
    .unwrap_or(SC_PACKET_INVALID)
}

/// Dequeue a raw Layer-3 IPv4 or IPv6 packet emitted by the TUN stack into `buffer`.
///
/// If the front packet exceeds `capacity`, leaves it queued at the front, writes its required
/// byte length to `*out_len`, and returns [`SC_PACKET_BUFFER_TOO_SMALL`] (`6`).
///
/// # Safety
/// - `endpoint` must be null or a live pointer returned by [`sc_engine_start_with_packets`] that
///   has not yet been passed to [`sc_packet_free`].
/// - `buffer` must be null or point to `capacity` writable bytes.
/// - `out_len` must be null or a valid writable pointer to `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_packet_recv(
    endpoint: *const ScPacketEndpoint,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
    timeout_ms: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if !out_len.is_null() {
            unsafe {
                *out_len = 0;
            }
        }
        if endpoint.is_null()
            || (buffer.is_null() && capacity > 0)
            || out_len.is_null()
            || capacity > isize::MAX as usize
        {
            return SC_PACKET_INVALID;
        }
        let ep = unsafe { &*endpoint };
        let dst = if capacity == 0 {
            &mut [][..]
        } else {
            unsafe { std::slice::from_raw_parts_mut(buffer, capacity) }
        };
        let timeout = if timeout_ms == 0 {
            None
        } else {
            Some(Duration::from_millis(u64::from(timeout_ms)))
        };
        let (status, n) = ep.inner.recv_packet(dst, timeout);
        unsafe {
            *out_len = n;
        }
        status as i32
    }))
    .unwrap_or(SC_PACKET_INVALID)
}

/// Return the cumulative count of stack -> host egress IP packets tail-dropped due to queue limits.
///
/// # Safety
/// `endpoint` must be null or a live pointer returned by [`sc_engine_start_with_packets`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_packet_output_dropped(endpoint: *const ScPacketEndpoint) -> u64 {
    catch_unwind(AssertUnwindSafe(|| {
        if endpoint.is_null() {
            return 0;
        }
        let ep = unsafe { &*endpoint };
        ep.inner.output_dropped()
    }))
    .unwrap_or(0)
}

/// Idempotently close the packet queues on `endpoint` and wake all blocked receivers without
/// freeing the handle allocation.
///
/// # Safety
/// `endpoint` must be null or a live pointer returned by [`sc_engine_start_with_packets`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_packet_close(endpoint: *const ScPacketEndpoint) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !endpoint.is_null() {
            let ep = unsafe { &*endpoint };
            ep.inner.close();
        }
    }));
}

/// Close and free an [`ScPacketEndpoint`] handle previously returned by
/// [`sc_engine_start_with_packets`].
///
/// # Safety
/// `endpoint` must be either null or a pointer returned by [`sc_engine_start_with_packets`] that
/// has not yet been freed and is no longer accessed concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_packet_free(endpoint: *mut ScPacketEndpoint) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !endpoint.is_null() {
            let boxed = unsafe { Box::from_raw(endpoint) };
            boxed.inner.close();
            drop(boxed);
        }
    }));
}
