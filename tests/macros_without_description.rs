use std::ffi::CStr;

// 从外部 crate 使用宏，且省略 description（应导出空字符串）。
dynamic_module::module_info! {
    id = "bob.plugin",
    author = "Bob",
    version = "2.0.0",
    license = "Proprietary",
}

fn read(ptr: *const std::ffi::c_char) -> String {
    // SAFETY: 宏导出的函数返回静态 NUL 结尾字符串。
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string()
}

#[test]
fn external_macro_and_default_description() {
    assert_eq!(read(moudles_id()), "bob.plugin");
    assert_eq!(read(moudles_author()), "Bob");
    assert_eq!(read(moudles_version()), "2.0.0");
    assert_eq!(read(moudles_license()), "Proprietary");
    assert_eq!(read(moudles_description()), "");
}
