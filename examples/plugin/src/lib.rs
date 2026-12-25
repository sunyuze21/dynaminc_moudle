//! 示例插件：导出模块元数据，并在 `demo.check` 位置挂两个 hook。

use std::ffi::{c_char, c_void};

dynamic_module::module_info! {
    id = "demo.plugin",
    author = "Example Author",
    version = env!("CARGO_PKG_VERSION"),
    license = "GPL",
    description = "demo plugin",
}

fn pass(data: &'static [u8]) -> dynamic_module::hook::HookReturnAbi {
    dynamic_module::hook::HookReturnAbi {
        status: 0,
        code: 0,
        data: data.as_ptr(),
        data_len: data.len(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn check_a(
    _position: *const c_char,
    _data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    pass(b"check-a-ok")
}

#[unsafe(no_mangle)]
pub extern "C" fn check_b(
    _position: *const c_char,
    _data: *mut c_void,
) -> dynamic_module::hook::HookReturnAbi {
    pass(b"check-b-ok")
}

/// 静态字符串指针数组。裸指针不是 `Sync`，需要显式包装。
struct HookList([*const c_char; 3]);
// SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
unsafe impl Sync for HookList {}

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    static HOOKS: HookList = HookList([
        b"demo.check:check_a\0".as_ptr().cast(),
        b"demo.check:check_b\0".as_ptr().cast(),
        std::ptr::null(),
    ]);
    HOOKS.0.as_ptr()
}
