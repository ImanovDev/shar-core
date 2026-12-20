//! Neutral C FFI entrypoint (`sc_engine_invoke` / `sc_engine_free_str`) implementing the full
//! `Invoke` apiVersion=3 JSON contract (`specs/01-ffi-invoke.md`).

pub mod health;
pub mod instance;
pub mod packets_ffi;
pub mod physical_dns;
pub mod probes;
#[cfg(target_os = "android")]
pub mod android_jni;

pub use packets_ffi::*;

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::net::TcpListener;
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::health::{GlobalHealthHub, HealthRequest};
use crate::instance::{
    ManagedInstance, SharedInstanceState, build_core_components, collect_blocked_stats,
    collect_traffic_stats, start_managed_instance,
};
use crate::probes::{
    PingBatchRequest, PingStreamIdRequest, PingStreamRegistry, PingStreamStartRequest,
    active_probe_sockets, run_ping_batch, validate_ping_batch,
};

pub const API_VERSION: i64 = 3;
pub const ENGINE_COMPAT_VERSION: &str = "26.11.9";
pub const MAX_INVOKE_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DNS_ENDPOINT_BYTES: usize = 4096;

const FALLBACK_ERR_CSTR: &CStr =
    c"{\"success\":false,\"data\":null,\"error\":\"failed to encode response\"}";
const PANIC_ERR_CSTR: &CStr =
    c"{\"success\":false,\"data\":null,\"error\":\"internal panic in sharcore\"}";

struct EngineGlobals {
    runtime: tokio::runtime::Runtime,
    core_mu: Arc<Mutex<Option<ManagedInstance>>>,
    active_instance: RwLock<Option<Arc<SharedInstanceState>>>,
    health: Arc<GlobalHealthHub>,
    ping_streams: Arc<PingStreamRegistry>,
}

fn globals() -> std::result::Result<&'static EngineGlobals, &'static str> {
    static GLOBALS: OnceLock<std::result::Result<EngineGlobals, String>> = OnceLock::new();
    let res = GLOBALS.get_or_init(|| {
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let worker_threads = 2;
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let worker_threads = 4;

        #[cfg(debug_assertions)]
        let stack_size = 2 * 1024 * 1024;
        #[cfg(not(debug_assertions))]
        let stack_size = 1024 * 1024;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_stack_size(stack_size)
            .max_blocking_threads(24)
            .thread_keep_alive(std::time::Duration::from_secs(5))
            .thread_name("sc-net-worker")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to initialize tokio runtime: {e}"))?;

        Ok(EngineGlobals {
            runtime,
            core_mu: Arc::new(Mutex::new(None)),
            active_instance: RwLock::new(None),
            health: Arc::new(GlobalHealthHub::new()),
            ping_streams: Arc::new(PingStreamRegistry::new()),
        })
    });
    res.as_ref().map_err(String::as_str)
}

#[inline]
fn relieve_malloc_pressure() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }

    #[cfg(target_os = "android")]
    {
        const M_PURGE: libc::c_int = -101;
        const M_PURGE_ALL: libc::c_int = -102;
        type MalloptFn = unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int;
        unsafe {
            let sym = libc::dlsym(libc::RTLD_DEFAULT, c"mallopt".as_ptr());
            if !sym.is_null() {
                let mallopt: MalloptFn = std::mem::transmute(sym);
                if mallopt(M_PURGE_ALL, 0) == 0 {
                    let _ = mallopt(M_PURGE, 0);
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: libc::size_t) -> libc::c_int;
        }
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

/// Wrapper around `serde_json::Value` whose `Drop` drains nested arrays/objects iteratively
/// so arbitrarily deep parsed JSON trees never overflow small mobile thread stacks.
struct IterativeValue(Value);

impl Drop for IterativeValue {
    fn drop(&mut self) {
        let val = std::mem::replace(&mut self.0, Value::Null);
        sc_types::drop_value_iterative(val);
    }
}

struct InvokeEnvelope {
    api_version: i64,
    method: String,
    payload: IterativeValue,
}

#[derive(Serialize)]
struct ResponseEnvelope {
    success: bool,
    data: Value,
    error: String,
}

/// Streaming `std::io::Write` sink capped at `limit` bytes so oversized JSON responses abort
/// immediately at `limit + 1` bytes instead of allocating the full string first.
pub struct LimitedWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl LimitedWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(256.min(limit)),
            limit,
            exceeded: false,
        }
    }

    pub fn exceeded(&self) -> bool {
        self.exceeded
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

impl std::io::Write for LimitedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "invoke response exceeds size limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CountGeoDataPayload {
    #[serde(default)]
    dat_dir: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    geo_type: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XrayJsonPayload {
    #[serde(default)]
    xray_json: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetFreePortsPayload {
    #[serde(default)]
    count: i64,
    #[serde(default)]
    exclude_ports: Vec<i64>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShedConnsPayload {
    #[serde(default)]
    idle_ms: i64,
    #[serde(default)]
    keep: i64,
    #[serde(default)]
    orphans: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrafficStatsPayload {
    #[serde(default)]
    reset: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BalancerStatusPayload {
    #[serde(default)]
    tags: Vec<String>,
}

fn ok_response(data: Value) -> String {
    encode_envelope(ResponseEnvelope {
        success: true,
        data,
        error: String::new(),
    })
}

fn err_response(msg: impl Into<String>) -> String {
    let m = msg.into();
    encode_envelope(ResponseEnvelope {
        success: false,
        data: Value::Null,
        error: if m.is_empty() {
            "unknown error".into()
        } else {
            m
        },
    })
}

fn encode_envelope(mut env: ResponseEnvelope) -> String {
    let mut writer = LimitedWriter::new(MAX_INVOKE_JSON_BYTES);
    let write_res = serde_json::to_writer(&mut writer, &env);
    let data = std::mem::replace(&mut env.data, Value::Null);
    sc_types::drop_value_iterative(data);
    match write_res {
        Ok(()) => String::from_utf8(writer.into_bytes()).unwrap_or_else(|_| {
            r#"{"success":false,"data":null,"error":"failed to encode response"}"#.to_string()
        }),
        Err(_) if writer.exceeded() => {
            r#"{"success":false,"data":null,"error":"invoke response exceeds the 16 MiB size limit"}"#
                .to_string()
        }
        Err(_) => {
            r#"{"success":false,"data":null,"error":"failed to encode response"}"#.to_string()
        }
    }
}

fn parse_invoke_envelope(req_str: &str) -> std::result::Result<InvokeEnvelope, String> {
    sc_types::config::check_json_nesting_depth(req_str, sc_types::config::MAX_JSON_NESTING_DEPTH)
        .map_err(|e| format!("invalid invoke json: {e}"))?;
    let mut de = serde_json::Deserializer::from_str(req_str);
    let mut root = IterativeValue(
        Value::deserialize(serde_stacker::Deserializer::new(&mut de))
            .map_err(|e| format!("invalid invoke json: {e}"))?,
    );
    de.end()
        .map_err(|e| format!("invalid invoke json: {e}"))?;

    let Value::Object(ref mut map) = root.0 else {
        return Err("invalid invoke json: expected JSON object".into());
    };

    let api_version = match map.remove("apiVersion") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| "invalid invoke json: invalid apiVersion".to_string())?,
        Some(other) => {
            sc_types::drop_value_iterative(other);
            return Err("invalid invoke json: invalid apiVersion".into());
        }
    };

    let method = match map.remove("method") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s,
        Some(other) => {
            sc_types::drop_value_iterative(other);
            return Err("invalid invoke json: invalid method".into());
        }
    };

    let payload = IterativeValue(map.remove("payload").unwrap_or(Value::Null));

    Ok(InvokeEnvelope {
        api_version,
        method,
        payload,
    })
}

fn decode_payload<T: for<'de> Deserialize<'de> + Default>(
    raw: &IterativeValue,
) -> std::result::Result<T, String> {
    if raw.0.is_null() {
        return Ok(T::default());
    }
    T::deserialize(serde_stacker::Deserializer::new(&raw.0))
        .map_err(|e| format!("invalid payload: {e}"))
}

fn decode_required_payload<T: for<'de> Deserialize<'de>>(
    raw: &IterativeValue,
    label: &str,
) -> std::result::Result<T, String> {
    T::deserialize(serde_stacker::Deserializer::new(&raw.0))
        .map_err(|e| format!("invalid {label} payload: {e}"))
}

fn into_raw_cstring(resp: String) -> *mut c_char {
    match CString::new(resp) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::from(FALLBACK_ERR_CSTR).into_raw(),
    }
}

/// Invoke a SharCore JSON method (`apiVersion = 3`) and return a heap-allocated NUL-terminated
/// UTF-8 JSON response string that must be freed via [`sc_engine_free_str`].
///
/// # Safety
/// `request_json` must be either null or a valid pointer to a NUL-terminated C string that
/// remains valid for reads for at least `min(strlen(request_json) + 1, MAX_INVOKE_JSON_BYTES + 1)`
/// bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_engine_invoke(request_json: *const c_char) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let resp = if request_json.is_null() {
            err_response("request is null")
        } else {
            let len = unsafe {
                libc::strnlen(
                    request_json as *const libc::c_char,
                    MAX_INVOKE_JSON_BYTES + 1,
                )
            };
            if len > MAX_INVOKE_JSON_BYTES {
                err_response("invoke request exceeds the 16 MiB size limit")
            } else {
                let bytes = unsafe { std::slice::from_raw_parts(request_json as *const u8, len) };
                match std::str::from_utf8(bytes) {
                    Ok(s) => dispatch_json(s),
                    Err(_) => err_response("invalid utf-8 in invoke request"),
                }
            }
        };
        into_raw_cstring(resp)
    }));

    match outcome {
        Ok(ptr) => ptr,
        Err(_) => catch_unwind(|| into_raw_cstring(err_response("internal panic in sharcore")))
            .unwrap_or_else(|_| CString::from(PANIC_ERR_CSTR).into_raw()),
    }
}

/// Free a response string previously returned by [`sc_engine_invoke`].
///
/// # Safety
/// `ptr` must be either null or a pointer returned by [`sc_engine_invoke`] that has not yet
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_engine_free_str(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            unsafe {
                let _ = CString::from_raw(ptr);
            }
        }
    }));
}

/// Optional C callback type for socket protection (e.g. Android `VpnService.protect(fd)`).
pub type CProtectorFn = unsafe extern "C" fn(fd: libc::c_int, ctx: *mut libc::c_void) -> bool;

struct SendSyncCtx(*mut libc::c_void);
unsafe impl Send for SendSyncCtx {}
unsafe impl Sync for SendSyncCtx {}

/// Register or clear a C socket protector callback (`cb == None` clears the protector).
///
/// # Safety
/// If `cb` is `Some`, `ctx` must remain valid and thread-safe for concurrent invocations until
/// `sc_engine_register_protector(None, ...)` is called.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_engine_register_protector(
    cb: Option<CProtectorFn>,
    ctx: *mut libc::c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if sc_types::is_in_host_callback() {
            return;
        }
        match cb {
            Some(func) => {
                let wrapped = SendSyncCtx(ctx);
                sc_types::set_socket_protector(Some(Arc::new(move |fd: i32| {
                    let c = &wrapped;
                    unsafe { func(fd, c.0) }
                })));
            }
            None => sc_types::set_socket_protector(None),
        }
    }));
}

/// Configure one or more physical bootstrap DNS servers (e.g. `"8.8.8.8:53"`).
///
/// # Safety
/// `endpoint` must be either null (clears DNS) or a valid pointer to a NUL-terminated UTF-8
/// C string readable up to `MAX_DNS_ENDPOINT_BYTES + 1` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_engine_set_dns(endpoint: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if sc_types::is_in_host_callback() {
            return;
        }
        if endpoint.is_null() {
            sc_types::reset_bootstrap_dns();
        } else {
            let len = unsafe {
                libc::strnlen(
                    endpoint as *const libc::c_char,
                    MAX_DNS_ENDPOINT_BYTES + 1,
                )
            };
            if len <= MAX_DNS_ENDPOINT_BYTES {
                let bytes = unsafe { std::slice::from_raw_parts(endpoint as *const u8, len) };
                if let Ok(s) = std::str::from_utf8(bytes) {
                    sc_types::set_bootstrap_dns(Some(s));
                }
            }
        }
    }));
}

/// Clear any custom physical bootstrap DNS servers previously set via [`sc_engine_set_dns`].
#[unsafe(no_mangle)]
pub extern "C" fn sc_engine_reset_dns() {
    let _ = catch_unwind(|| {
        if sc_types::is_in_host_callback() {
            return;
        }
        sc_types::reset_bootstrap_dns();
    });
}

pub fn dispatch_json(req_str: &str) -> String {
    if req_str.len() > MAX_INVOKE_JSON_BYTES {
        return err_response("invoke request exceeds the 16 MiB size limit");
    }

    let env = match parse_invoke_envelope(req_str) {
        Ok(v) => v,
        Err(e) => return err_response(e),
    };

    if env.api_version != API_VERSION {
        return err_response("unsupported apiVersion");
    }

    if sc_types::is_in_host_callback()
        && matches!(
            env.method.as_str(),
            "runXray"
                | "stopXray"
                | "testXray"
                | "getXrayState"
                | "shedConns"
                | "pingBatch"
                | "pingBatchStart"
                | "pingStreamStart"
                | "pingStreamCancel"
                | "healthWait"
        )
    {
        return err_response("cannot invoke engine control method from inside a host callback");
    }

    let g = match globals() {
        Ok(g) => g,
        Err(e) => return err_response(e),
    };

    match env.method.as_str() {
        "xrayVersion" => ok_response(json!({ "version": ENGINE_COMPAT_VERSION })),

        "releaseMemory" => {
            relieve_malloc_pressure();
            ok_response(json!({}))
        }

        "countGeoData" => {
            let payload: CountGeoDataPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            if payload.dat_dir.trim().is_empty() {
                return err_response("missing datDir");
            }
            match sc_router::geodata::count_geo_data_file(
                std::path::Path::new(payload.dat_dir.trim()),
                &payload.name,
                &payload.geo_type,
            ) {
                Ok(()) => ok_response(json!({})),
                Err(e) => err_response(e.to_string()),
            }
        }

        "getXrayState" => {
            let guard = g.core_mu.lock();
            ok_response(json!({ "running": guard.is_some() }))
        }

        "runXray" => {
            if tokio::runtime::Handle::try_current().is_ok() {
                return err_response(
                    "cannot invoke blocking engine method from an async runtime thread",
                );
            }
            let payload: XrayJsonPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            drop(env.payload);
            let mut guard = g.core_mu.lock();
            if guard.is_some() {
                return err_response("xray is already running");
            }
            let prepared = {
                let _enter = g.runtime.enter();
                match build_core_components(&payload.xray_json) {
                    Ok(p) => p,
                    Err(e) => return err_response(e),
                }
            };
            drop(payload);
            let ordered_for_health = prepared.ordered_outbounds.clone();
            match g.runtime.block_on(start_managed_instance(prepared)) {
                Ok(inst) => {
                    *g.active_instance.write() = Some(Arc::clone(&inst.shared));
                    *guard = Some(inst);
                    // Signal passive health ONLY AFTER all inbound listeners/utun loops have bound.
                    g.health.on_instance_start(ordered_for_health);
                    drop(guard);
                    relieve_malloc_pressure();
                    ok_response(json!({}))
                }
                Err(e) => {
                    *g.active_instance.write() = None;
                    drop(guard);
                    err_response(e)
                }
            }
        }

        "stopXray" => {
            if let Ok(cur) = tokio::runtime::Handle::try_current()
                && cur.id() == g.runtime.handle().id()
            {
                return err_response(
                    "cannot invoke blocking engine method from an async runtime thread",
                );
            }
            let mut guard = g.core_mu.lock();
            *g.active_instance.write() = None;
            g.health.on_instance_stop();
            if let Some(inst) = guard.take() {
                if tokio::runtime::Handle::try_current().is_ok() {
                    let _ = std::thread::Builder::new()
                        .name("sc-stop-bridge".into())
                        .spawn(move || g.runtime.block_on(inst.shutdown()))
                        .and_then(|h| {
                            h.join()
                                .map_err(|_| std::io::Error::other("stopXray bridge panicked"))
                        });
                } else {
                    g.runtime.block_on(inst.shutdown());
                }
                drop(guard);
                relieve_malloc_pressure();
            } else {
                drop(guard);
            }
            ok_response(json!({}))
        }

        "testXray" => {
            if tokio::runtime::Handle::try_current().is_ok() {
                return err_response(
                    "cannot invoke blocking engine method from an async runtime thread",
                );
            }
            let payload: XrayJsonPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            drop(env.payload);
            let guard = g.core_mu.lock();
            if guard.is_some() {
                return err_response(
                    "testXray requires an isolated process without a managed Xray instance",
                );
            }
            let _enter = g.runtime.enter();
            match build_core_components(&payload.xray_json) {
                Ok(prepared) => {
                    prepared.shutdown_unused();
                    ok_response(json!({}))
                }
                Err(e) => err_response(e),
            }
        }

        "getFreePorts" => {
            let payload: GetFreePortsPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            let mut excluded = HashSet::new();
            for p in payload.exclude_ports {
                if !(1..=65535).contains(&p) {
                    return err_response(format!("excluded port must be between 1 and 65535: {p}"));
                }
                excluded.insert(p as u16);
            }
            let avail = 65535_i64 - excluded.len() as i64;
            if payload.count < 0 || payload.count > avail {
                return err_response(format!(
                    "requested port count exceeds the available range: {}",
                    payload.count
                ));
            }
            if payload.count == 0 {
                return ok_response(json!({}));
            }
            let mut held_listeners = Vec::new();
            let mut ports = Vec::with_capacity(payload.count as usize);
            while ports.len() < payload.count as usize {
                let listener = match TcpListener::bind("127.0.0.1:0") {
                    Ok(l) => l,
                    Err(e) => return err_response(format!("failed to allocate port: {e}")),
                };
                let port = match listener.local_addr() {
                    Ok(a) => a.port(),
                    Err(e) => return err_response(format!("failed to inspect port: {e}")),
                };
                held_listeners.push(listener);
                if !excluded.contains(&port) && !ports.contains(&port) {
                    ports.push(port);
                }
            }
            drop(held_listeners);
            ok_response(json!({ "ports": ports }))
        }

        "queryStats" => {
            let Some(guard) = g.core_mu.try_lock() else {
                return err_response("xray core is busy");
            };
            let Some(ref inst) = *guard else {
                return err_response("xray is not running");
            };
            let outbounds = collect_traffic_stats(inst);
            ok_response(json!({ "outbounds": outbounds }))
        }

        "queryBlocked" => {
            let Some(guard) = g.core_mu.try_lock() else {
                return err_response("xray core is busy");
            };
            let Some(ref inst) = *guard else {
                return err_response("xray is not running");
            };
            let outbounds = collect_blocked_stats(inst);
            ok_response(json!({ "outbounds": outbounds }))
        }

        "trafficStats" => {
            let payload: TrafficStatsPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            if let Some(shared) = g.active_instance.read().clone() {
                let map = shared.collect_traffic_map(payload.reset);
                ok_response(json!({ "running": true, "outbounds": map }))
            } else {
                ok_response(json!({ "running": false, "outbounds": Value::Null }))
            }
        }

        "balancerStatus" => {
            let payload: BalancerStatusPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            let Some(shared) = g.active_instance.read().clone() else {
                return err_response("xray is not running");
            };
            let (balancers, observations) = shared.collect_balancer_status(&payload.tags);
            ok_response(json!({
                "balancers": balancers,
                "observations": observations,
            }))
        }

        "pingBatchStart" => {
            let req: PingBatchRequest =
                match decode_required_payload(&env.payload, "pingBatchStart") {
                    Ok(r) => r,
                    Err(e) => return err_response(e),
                };
            match g.ping_streams.start_batch(g.runtime.handle(), req) {
                Ok(()) => ok_response(json!({})),
                Err(e) => err_response(e),
            }
        }

        "pingBatchPoll" => {
            let req: PingStreamIdRequest = match decode_payload(&env.payload) {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            match g.ping_streams.poll_batch(&req.id) {
                Ok(snap) => match serde_json::to_value(snap) {
                    Ok(v) => ok_response(v),
                    Err(e) => err_response(e.to_string()),
                },
                Err(e) => err_response(e),
            }
        }

        "pingBatch" => {
            if tokio::runtime::Handle::try_current().is_ok() {
                return err_response(
                    "cannot invoke blocking engine method from an async runtime thread",
                );
            }
            let req: PingBatchRequest = match decode_required_payload(&env.payload, "pingBatch") {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            let url = match validate_ping_batch(&req) {
                Ok(u) => u,
                Err(e) => return err_response(e),
            };
            // Do NOT hold `core_mu` during HTTP probes so `queryStats`, `queryBlocked`,
            // `runXray`, and `stopXray` never block on `pingBatch`.
            let results = g.runtime.block_on(run_ping_batch(req, url));
            ok_response(json!({ "results": results }))
        }

        "pingStreamStart" => {
            let req: PingStreamStartRequest =
                match decode_required_payload(&env.payload, "pingStreamStart") {
                    Ok(r) => r,
                    Err(e) => return err_response(e),
                };
            match g.ping_streams.start(g.runtime.handle(), req) {
                Ok(id) => ok_response(json!({ "id": id })),
                Err(e) => err_response(e),
            }
        }

        "pingStreamPoll" => {
            let req: PingStreamIdRequest = match decode_payload(&env.payload) {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            match g.ping_streams.poll(&req.id) {
                Ok(snap) => match serde_json::to_value(snap) {
                    Ok(v) => ok_response(v),
                    Err(e) => err_response(e.to_string()),
                },
                Err(e) => err_response(e),
            }
        }

        "pingStreamCancel" => {
            let req: PingStreamIdRequest = match decode_payload(&env.payload) {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            g.ping_streams.cancel(&req.id);
            ok_response(json!({}))
        }

        "healthSnapshot" => {
            let req: HealthRequest = match decode_payload(&env.payload) {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            let report = g.health.snapshot(req.normalized());
            match serde_json::to_value(report) {
                Ok(v) => ok_response(v),
                Err(e) => err_response(e.to_string()),
            }
        }

        "healthWait" => {
            let req: HealthRequest = match decode_payload(&env.payload) {
                Ok(r) => r,
                Err(e) => return err_response(e),
            };
            let report = g.health.wait(&req);
            match serde_json::to_value(report) {
                Ok(v) => ok_response(v),
                Err(e) => err_response(e.to_string()),
            }
        }

        "runtimeStats" => {
            let footprint = current_resident_bytes();
            let shared_opt = g.active_instance.read().clone();
            let (running, conns, dials_in_flight, flows, udp_open) = if let Some(shared) =
                shared_opt
            {
                let obs = &shared.ordered_outbounds;
                let c: usize = obs
                    .iter()
                    .map(|o| o.telemetry().open_conns.load(Ordering::Relaxed) as usize)
                    .sum();
                let dials: usize = obs.iter().map(|o| o.telemetry().dials_in_flight()).sum();
                let tcp_flows: usize = obs.iter().map(|o| o.telemetry().active_flow_count()).sum();
                let udp_flows = shared.active_udp_flows();
                (
                    true,
                    c as i64,
                    dials as i64,
                    (tcp_flows + udp_flows) as i64,
                    udp_flows,
                )
            } else {
                (false, -1_i64, -1_i64, -1_i64, 0usize)
            };

            #[cfg(any(target_os = "ios", target_os = "android"))]
            let worker_count = 2_i64;
            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            let worker_count = 4_i64;
            #[cfg(debug_assertions)]
            let per_worker_stack = 2_u64 * 1024 * 1024;
            #[cfg(not(debug_assertions))]
            let per_worker_stack = 1024_u64 * 1024;
            let stack_bytes = (worker_count as u64) * per_worker_stack;

            ok_response(json!({
                "heapAlloc": footprint,
                "heapInuse": footprint,
                "heapIdle": 0,
                "heapReleased": 0,
                "heapSys": footprint,
                "heapObjects": 0,
                "stackInuse": stack_bytes,
                "stackSys": stack_bytes,
                "gcSys": 0,
                "otherSys": 0,
                "sys": footprint.saturating_add(stack_bytes),
                "nextGC": 0,
                "numGC": 0,
                "numGoroutine": worker_count,
                "memoryLimit": 31_457_280_i64,
                "running": running,
                "conns": conns,
                "dialsInFlight": dials_in_flight,
                "flows": flows,
                "udpSockets": 0,
                "unattributed": 0,
                "udpOpen": udp_open,
                "strayOpen": 0,
                "probeSockets": active_probe_sockets(),
            }))
        }

        "shedConns" => {
            let payload: ShedConnsPayload = match decode_payload(&env.payload) {
                Ok(p) => p,
                Err(e) => return err_response(e),
            };
            let Some(shared) = g.active_instance.read().clone() else {
                return ok_response(json!({
                    "running": false,
                    "closed": 0,
                    "open": -1,
                    "connsClosed": 0,
                    "connsOpen": -1,
                    "orphansClosed": 0,
                    "udpClosed": 0,
                }));
            };

            let idle_ms = if payload.idle_ms > 0 {
                payload.idle_ms as u64
            } else {
                0
            };
            let keep = if payload.keep > 0 {
                payload.keep as usize
            } else {
                0
            };
            let is_network_change = payload.idle_ms <= 0 && payload.keep <= 0 && payload.orphans;

            // 1) Shed idle / excess client streams across outbounds.
            let mut total_closed = 0usize;
            let mut total_open = 0usize;
            let mut keep_budget = keep;

            for ob in &shared.ordered_outbounds {
                if keep > 0 {
                    if keep_budget > 0 {
                        let (closed, open) = ob.telemetry().shed_idle_flows(idle_ms, keep_budget);
                        total_closed += closed;
                        total_open += open;
                        keep_budget = keep_budget.saturating_sub(open);
                    } else {
                        if idle_ms > 0 {
                            let (closed_idle, _) = ob.telemetry().shed_idle_flows(idle_ms, 0);
                            total_closed += closed_idle;
                        }
                        total_closed += ob.telemetry().close_all_flows();
                    }
                } else {
                    let (closed, open) = ob.telemetry().shed_idle_flows(idle_ms, 0);
                    total_closed += closed;
                    total_open += open;
                }
            }

            // 2) Shed pooled transport connections (XHTTP xmux / Hysteria2 QUIC) WITHOUT duplicating `total_closed`.
            let mut conns_closed = 0usize;
            let mut orphans_closed = 0usize;
            for ob in &shared.ordered_outbounds {
                if idle_ms > 0 || keep > 0 {
                    conns_closed += ob.shed_pooled(false);
                }
                if payload.orphans {
                    orphans_closed += ob.shed_pooled(true);
                }
                if is_network_change {
                    ob.on_network_change();
                }
            }

            // 3) Shed idle / orphan UDP flows across inbounds (`utun` and `socks`).
            let udp_closed = shared.shed_udp_flows(idle_ms, payload.orphans);

            // 4) Reset pooled DoH / DNS connections when shedding orphans (including Wi-Fi <-> LTE handoff).
            if payload.orphans {
                shared.dns_resolver.reset_pools();
            }

            let conns_open: usize = shared
                .ordered_outbounds
                .iter()
                .map(|o| o.telemetry().open_conns.load(Ordering::Relaxed) as usize)
                .sum();

            let freed = total_closed + conns_closed + orphans_closed + udp_closed;
            if freed > 0 || payload.orphans {
                relieve_malloc_pressure();
            }

            ok_response(json!({
                "running": true,
                "closed": total_closed,
                "open": total_open,
                "connsClosed": conns_closed,
                "connsOpen": conns_open,
                "orphansClosed": orphans_closed,
                "udpClosed": udp_closed,
            }))
        }

        _ => err_response("unknown method"),
    }
}

#[cfg(target_vendor = "apple")]
fn current_resident_bytes() -> u64 {
    #[repr(C)]
    struct MachTaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: [u32; 2],
        system_time: [u32; 2],
        policy: i32,
        suspend_count: i32,
    }
    const MACH_TASK_BASIC_INFO: u32 = 20;
    unsafe extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut MachTaskBasicInfo,
            task_info_outCnt: *mut u32,
        ) -> i32;
    }
    unsafe {
        let mut info: MachTaskBasicInfo = std::mem::zeroed();
        let mut count =
            (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;
        if task_info(
            mach_task_self(),
            MACH_TASK_BASIC_INFO,
            &mut info,
            &mut count,
        ) == 0
        {
            info.resident_size
        } else {
            0
        }
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn current_resident_bytes() -> u64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
        && let Some(rss_pages_str) = statm.split_whitespace().nth(1)
        && let Ok(rss_pages) = rss_pages_str.parse::<u64>()
    {
        let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_sz > 0 {
            return rss_pages.saturating_mul(page_sz as u64);
        }
    }
    0
}

#[cfg(not(any(target_vendor = "apple", target_os = "android", target_os = "linux")))]
fn current_resident_bytes() -> u64 {
    0
}
