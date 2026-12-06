//! 第二个集成测试插件，和 gpl fixture 共享 `auth.check` 位置。
//!
//! 用于验证“同一位置多个模块按注册顺序调用，全部通过才算通过”。
//! 数据指针按 `*mut u8` 解释：`5` 时返回 `5`，其余返回 `0`。

use std::ffi::{CStr, c_char, c_void};

dynamic_module::module_info! {
    id = "fixture.second",
    author = "Fixture",
    version = "0.1.0",
    license = "GPL",
    description = "second integration fixture",
}

#[unsafe(no_mangle)]
pub extern "C" fn check_second(position: *const c_char, data: *mut c_void) -> i32 {
    if position.is_null() {
        return 10;
    }
    // SAFETY: 宿主传入 NUL 结尾的位置字符串，生命周期覆盖本次调用。
    let position = unsafe { CStr::from_ptr(position) }.to_string_lossy();
    if position.as_ref() != "auth.check" {
        return 10;
    }

    let code = if data.is_null() {
        0
    } else {
        // SAFETY: 测试与插件约定数据指针指向 u8。
        unsafe { *data.cast::<u8>() }
    };
    if code == 5 { 5 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    struct HookList([*const c_char; 2]);
    // SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
    unsafe impl Sync for HookList {}

    static HOOKS: HookList = HookList([
        b"auth.check:check_second\0".as_ptr().cast(),
        std::ptr::null(),
    ]);
    HOOKS.0.as_ptr()
}
