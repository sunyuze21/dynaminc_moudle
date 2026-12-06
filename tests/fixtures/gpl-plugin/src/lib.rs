//! 集成测试用的 GPL 插件。
//!
//! 数据指针按 `*mut u8` 解释：
//! - `0`：全部通过
//! - `1`：`check_slow` 休眠 300ms
//! - `2`：`check_reject` 返回 7
//! - `4`：`check_a` 返回 3（用于验证调用顺序与短路）
//!
//! 每个 hook 还会校验收到的位置参数，位置不对返回 9，用于验证宿主把
//! “当前运行到的位置”正确传给了插件。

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

fn code(data: *mut c_void) -> u8 {
    if data.is_null() {
        0
    } else {
        // SAFETY: 测试与插件约定数据指针指向 u8。
        unsafe { *data.cast::<u8>() }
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
pub extern "C" fn check_a(position: *const c_char, data: *mut c_void) -> i32 {
    if read_position(position) != "auth.check" {
        return 9;
    }
    if code(data) == 4 { 3 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_b(position: *const c_char, _data: *mut c_void) -> i32 {
    if read_position(position) != "auth.check" {
        return 9;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn check_reject(position: *const c_char, data: *mut c_void) -> i32 {
    if read_position(position) != "request.filter" {
        return 9;
    }
    if code(data) == 2 { 7 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_slow(position: *const c_char, data: *mut c_void) -> i32 {
    if read_position(position) != "request.slow" {
        return 9;
    }
    if code(data) == 1 {
        std::thread::sleep(Duration::from_millis(300));
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    /// 静态字符串指针数组。裸指针不是 `Sync`，需要显式包装。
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
