//! 集成测试用的非白名单许可证插件。故意不导出 description，顺便测可选元数据。

use std::ffi::{c_char, c_void};

dynamic_module::module_info! {
    id = "fixture.proprietary",
    license = "Proprietary",
    author = "Fixture",
    version = "0.1.0",
}

#[unsafe(no_mangle)]
pub extern "C" fn hook_check(
    _position: *const c_char,
    _data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    dynamic_module::hook::HookReturnAbi {
        status: 0,
        code: 0,
        data: std::ptr::null(),
        data_len: 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    struct HookList([*const c_char; 2]);
    // SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
    unsafe impl Sync for HookList {}

    static HOOKS: HookList = HookList([
        b"proprietary.check:hook_check\0".as_ptr().cast(),
        std::ptr::null(),
    ]);
    HOOKS.0.as_ptr()
}
