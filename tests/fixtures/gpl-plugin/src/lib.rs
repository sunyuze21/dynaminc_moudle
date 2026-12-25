//! 集成测试用的 GPL 插件。
//!
//! 数据指针按 `*mut u8` 解释：
//! - `0`：全部通过
//! - `1`：`check_slow` 睡 300ms
//! - `2`：`check_reject` 返回 Fail，code = 7，data = "filter-fail"
//! - `4`：`check_a` 返回 Fail，code = 3，data = "a-fail"，后面的 hook 继续执行
//! - `5`：`check_second` 返回 Fail，code = 5，data = "second-fail"
//! - `6`：`check_a` 返回 Fatal，code = 99，data = "a-fatal"，后面的 hook 不再执行
//! - `7`：`check_a` 通过，`check_b` 返回 Fatal，code = 77，data = "b-fatal"
//!
//! 每个 hook 还会检查收到的位置参数，不对就返回 Fatal，用来确认宿主确实把当前
//! 位置传给了插件。

use std::ffi::{CStr, c_char, c_void};
use std::time::Duration;

// 故意打乱字段顺序，验证宏的字段顺序无关性。
dynamic_module::module_info! {
    version = env!("CARGO_PKG_VERSION"),
    description = "integration fixture",
    license = "GPL",
    id = "fixture.gpl",
    author = "Fixture",
}

const PASS: i32 = 0;
const FAIL: i32 = 1;
const FATAL: i32 = 2;

fn code(data: *mut c_void) -> u8 {
    if data.is_null() {
        0
    } else {
        // SAFETY: 测试与插件约定数据指针指向 u8。
        unsafe { *data.cast::<u8>() }
    }
}

fn out(status: i32, code: i32, data: &'static [u8]) -> dynamic_module::hook::HookReturnAbi {
    dynamic_module::hook::HookReturnAbi {
        status,
        code,
        data: data.as_ptr(),
        data_len: data.len(),
    }
}

fn read_position(position: *const c_char) -> String {
    if position.is_null() {
        return String::new();
    }
    // SAFETY: 宿主传入 NUL 结尾的位置字符串，生命周期覆盖本次调用。
    unsafe { CStr::from_ptr(position) }
        .to_string_lossy()
        .into_owned()
}

#[unsafe(no_mangle)]
pub extern "C" fn check_a(
    position: *const c_char,
    data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    if read_position(position) != "auth.check" {
        return out(FATAL, 9, b"bad-position");
    }
    match code(data) {
        4 => out(FAIL, 3, b"a-fail"),
        6 => out(FATAL, 99, b"a-fatal"),
        _ => out(PASS, 0, b"a-ok"),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_b(
    position: *const c_char,
    data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    if read_position(position) != "auth.check" {
        return out(FATAL, 9, b"bad-position");
    }
    if code(data) == 7 {
        out(FATAL, 77, b"b-fatal")
    } else {
        out(PASS, 0, b"b-ok")
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_reject(
    position: *const c_char,
    data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    if read_position(position) != "request.filter" {
        return out(FATAL, 9, b"bad-position");
    }
    if code(data) == 2 {
        out(FAIL, 7, b"filter-fail")
    } else {
        out(PASS, 0, b"filter-ok")
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_slow(
    position: *const c_char,
    data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    if read_position(position) != "request.slow" {
        return out(FATAL, 9, b"bad-position");
    }
    if code(data) == 1 {
        std::thread::sleep(Duration::from_millis(300));
    }
    out(PASS, 0, b"slow-ok")
}

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    // 静态字符串指针数组。裸指针不是 `Sync`，需要包一层显式声明。
    struct HookList([*const c_char; 5]);
    // SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
    unsafe impl Sync for HookList {}

    static HOOKS: HookList = HookList([
        b"auth.check:check_a\0".as_ptr().cast(),
        b"auth.check:check_b\0".as_ptr().cast(),
        b"request.filter:check_reject\0".as_ptr().cast(),
        b"request.slow:check_slow\0".as_ptr().cast(),
        std::ptr::null(),
    ]);
    HOOKS.0.as_ptr()
}
