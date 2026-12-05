//! 插件（cdylib）用的模块元数据导出宏。
//!
//! 在**插件 crate** 中调用即可自动生成：
//!
//! - `moudles_author` / `moudles_version` / `moudles_license`
//! - `moudles_description`（可选，供 [`crate::discover`] 读取，不参与“是否模块”的判定）
//!
//! 生成的是 `pub extern "C" fn() -> *const c_char`，返回静态、以 NUL 结尾的字符串。
//!
//! # 约束
//!
//! 值必须是字符串字面量，或能展开为字符串字面量的宏/表达式（如 `env!`、`concat!`）。
//!
//! # 示例
//!
//! 一次导出全部（推荐）：
//!
//! ```ignore
//! dynaminc_moudle::module_info! {
//!     author = "Alice",
//!     version = env!("CARGO_PKG_VERSION"),
//!     license = "GPL",
//!     description = "demo plugin",
//! }
//! ```
//!
//! 也可以省略 `description`：
//!
//! ```ignore
//! dynaminc_moudle::module_info! {
//!     author = "Alice",
//!     version = "1.0.0",
//!     license = "GPL",
//! }
//! ```
//!
//! 或按需单独导出某一项：
//!
//! ```ignore
//! dynaminc_moudle::module_author!("Alice");
//! dynaminc_moudle::module_version!("1.0.0");
//! dynaminc_moudle::module_license!("GPL");
//! dynaminc_moudle::module_description!("demo plugin");
//! ```
//!
//! 注意：同一个 crate 中只能导出一次同名符号；请勿混用 `module_info!` 与单项宏。

/// 生成 `moudles_author` 导出函数。
#[macro_export]
macro_rules! module_author {
    ($value:expr) => {
        static __DYNAMINC_MODULE_AUTHOR: &[u8] = ::core::concat!($value, "\0").as_bytes();

        #[unsafe(no_mangle)]
        pub extern "C" fn moudles_author() -> *const ::core::ffi::c_char {
            __DYNAMINC_MODULE_AUTHOR.as_ptr().cast()
        }
    };
}

/// 生成 `moudles_version` 导出函数。
#[macro_export]
macro_rules! module_version {
    ($value:expr) => {
        static __DYNAMINC_MODULE_VERSION: &[u8] = ::core::concat!($value, "\0").as_bytes();

        #[unsafe(no_mangle)]
        pub extern "C" fn moudles_version() -> *const ::core::ffi::c_char {
            __DYNAMINC_MODULE_VERSION.as_ptr().cast()
        }
    };
}

/// 生成 `moudles_license` 导出函数。
#[macro_export]
macro_rules! module_license {
    ($value:expr) => {
        static __DYNAMINC_MODULE_LICENSE: &[u8] = ::core::concat!($value, "\0").as_bytes();

        #[unsafe(no_mangle)]
        pub extern "C" fn moudles_license() -> *const ::core::ffi::c_char {
            __DYNAMINC_MODULE_LICENSE.as_ptr().cast()
        }
    };
}

/// 生成 `moudles_description` 导出函数。
#[macro_export]
macro_rules! module_description {
    ($value:expr) => {
        static __DYNAMINC_MODULE_DESCRIPTION: &[u8] = ::core::concat!($value, "\0").as_bytes();

        #[unsafe(no_mangle)]
        pub extern "C" fn moudles_description() -> *const ::core::ffi::c_char {
            __DYNAMINC_MODULE_DESCRIPTION.as_ptr().cast()
        }
    };
}

/// 一次性生成作者、版本、许可证、描述四个导出函数。
///
/// `description` 可省略，省略时导出空字符串。
#[macro_export]
macro_rules! module_info {
    (
        author = $author:expr,
        version = $version:expr,
        license = $license:expr,
        description = $description:expr
        $(,)?
    ) => {
        $crate::module_author!($author);
        $crate::module_version!($version);
        $crate::module_license!($license);
        $crate::module_description!($description);
    };
    (
        author = $author:expr,
        version = $version:expr,
        license = $license:expr
        $(,)?
    ) => {
        $crate::module_author!($author);
        $crate::module_version!($version);
        $crate::module_license!($license);
        $crate::module_description!("");
    };
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    crate::module_info! {
        author = "Alice",
        version = env!("CARGO_PKG_VERSION"),
        license = "GPL",
        description = "macro test",
    }

    fn read(ptr: *const ::core::ffi::c_char) -> String {
        // SAFETY: 宏导出的函数返回静态 NUL 结尾字符串。
        unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string()
    }

    #[test]
    fn module_info_exports_all_fields() {
        assert_eq!(read(moudles_author()), "Alice");
        assert_eq!(read(moudles_version()), env!("CARGO_PKG_VERSION"));
        assert_eq!(read(moudles_license()), "GPL");
        assert_eq!(read(moudles_description()), "macro test");
    }
}
