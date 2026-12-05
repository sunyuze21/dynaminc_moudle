use libloading::{Library, Symbol};
use std::ffi::CStr;
use std::os::raw::c_char;

pub fn load_dynamic_modules_version(
    library: &Library,
) -> Result<String, Box<dyn std::error::Error>> {
    // 约定函数：get_modules_version() -> *const c_char
    let get_version: Symbol<extern "C" fn() -> *const c_char> =
        unsafe { library.get(b"get_modules_version\0")? };

    let ptr = get_version();
    if ptr.is_null() {
        return Err("get_modules_version 返回空指针".into());
    }

    // 指针指向库内静态数据，library 存活则有效
    let version = unsafe { CStr::from_ptr(ptr) }.to_str()?;

    Ok(version.to_string())
}
