#![allow(unsafe_code)]

use std::ffi::CStr;
use std::os::raw::c_char;

use crate::ss;

static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_proto_version() -> *const c_char {
    VERSION.as_ptr().cast::<c_char>()
}

/// Validate a Shadowsocks 2022 method name.
///
/// # Safety
/// `method` must be either null or a valid, null-terminated C string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_proto_ss2022_validate_method(method: *const c_char) -> i32 {
    if method.is_null() {
        return -1;
    }
    let Ok(name) = unsafe { CStr::from_ptr(method) }.to_str() else {
        return -1;
    };
    if ss::method(name).is_ok() { 0 } else { -1 }
}
