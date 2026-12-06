//! Android JNI entrypoint for `dev.imanov.sharcore.SharCore` (`libsharcore.so`).
//!
//! Exposes:
//! - `SharCore.nativeInvoke(String) -> String`
//! - `SharCore.nativeRegisterProtector(SocketProtector)` (`boolean protectFd(int fd)`)
//! - `SharCore.nativeClearProtector()`
//! - `SharCore.nativeSetDns(String)`
//! - `SharCore.nativeResetDns()`

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use jni::JNIEnv;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::jstring;
use jni::JavaVM;

use crate::{dispatch_json, err_response};

fn fallback_error_jstring(env: &mut JNIEnv<'_>, msg: &str) -> jstring {
    let payload = err_response(msg);
    match env.new_string(payload) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_imanov_sharcore_SharCore_nativeInvoke<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
) -> jstring {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if request_json.is_null() {
            return fallback_error_jstring(&mut env, "request is null");
        }
        let req_str: String = match env.get_string(&request_json) {
            Ok(js) => js.into(),
            Err(e) => return fallback_error_jstring(&mut env, &format!("jni string decode error: {e}")),
        };
        let resp = dispatch_json(&req_str);
        match env.new_string(resp) {
            Ok(js) => js.into_raw(),
            Err(e) => fallback_error_jstring(&mut env, &format!("jni string encode error: {e}")),
        }
    }));

    match outcome {
        Ok(s) => s,
        Err(_) => fallback_error_jstring(&mut env, "internal panic in sharcore jni"),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_imanov_sharcore_SharCore_nativeRegisterProtector<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    protector: JObject<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if protector.is_null() {
            sc_types::set_socket_protector(None);
            return;
        }
        let Ok(vm): Result<JavaVM, _> = env.get_java_vm() else {
            return;
        };
        let Ok(global_ref): Result<GlobalRef, _> = env.new_global_ref(protector) else {
            return;
        };

        sc_types::set_socket_protector(Some(Arc::new(move |fd: i32| -> bool {
            let Ok(mut thread_env) = vm.attach_current_thread_as_daemon() else {
                return false;
            };
            let call_res = thread_env.call_method(
                global_ref.as_obj(),
                "protectFd",
                "(I)Z",
                &[JValue::Int(fd)],
            );
            match call_res {
                Ok(v) => v.z().unwrap_or(false),
                Err(_) => {
                    let _ = thread_env.exception_clear();
                    false
                }
            }
        })));
    }));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_imanov_sharcore_SharCore_nativeClearProtector<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(|| {
        sc_types::set_socket_protector(None);
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_imanov_sharcore_SharCore_nativeSetDns<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    endpoint: JString<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if endpoint.is_null() {
            sc_types::reset_bootstrap_dns();
            return;
        }
        if let Ok(js) = env.get_string(&endpoint) {
            let s: String = js.into();
            sc_types::set_bootstrap_dns(Some(&s));
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_imanov_sharcore_SharCore_nativeResetDns<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(|| {
        sc_types::reset_bootstrap_dns();
    });
}
