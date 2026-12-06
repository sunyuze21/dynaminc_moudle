//! 插件（cdylib）用的模块元数据导出宏。
//!
//! 在**插件 crate** 中调用即可自动生成：
//!
//! - `moudles_id` / `moudles_author` / `moudles_version` / `moudles_license`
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
//! 字段顺序任意，一次导出全部（推荐）：
//!
//! ```ignore
//! dynamic_module::module_info! {
//!     id = "demo.plugin",
//!     version = env!("CARGO_PKG_VERSION"),
//!     author = "Alice",
//!     description = "demo plugin",
//!     license = "GPL",
//! }
//! ```
//!
//! `description` 可以省略：
//!
//! ```ignore
//! dynamic_module::module_info! {
//!     id = "demo.plugin",
//!     author = "Alice",
//!     version = "1.0.0",
//!     license = "GPL",
//! }
//! ```
//!
//! 或按需单独导出某一项：
//!
//! ```ignore
//! dynamic_module::module_id!("demo.plugin");
//! dynamic_module::module_author!("Alice");
//! dynamic_module::module_version!("1.0.0");
//! dynamic_module::module_license!("GPL");
//! dynamic_module::module_description!("demo plugin");
//! ```
//!
//! 注意：同一个 crate 中只能导出一次同名符号；请勿混用 `module_info!` 与单项宏。

/// 生成 `moudles_id` 导出函数。
#[macro_export]
macro_rules! module_id {
    ($value:expr) => {
        static __DYNAMINC_MODULE_ID: &[u8] = ::core::concat!($value, "\0").as_bytes();

        #[unsafe(no_mangle)]
        pub extern "C" fn moudles_id() -> *const ::core::ffi::c_char {
            __DYNAMINC_MODULE_ID.as_ptr().cast()
        }
    };
}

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

/// 一次性生成 id、作者、版本、许可证、描述五个导出函数。
///
/// 字段顺序任意；`description` 可省略，省略时导出空字符串。
#[macro_export]
macro_rules! module_info {
    ($($input:tt)*) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [unset unset unset unset]]
            [
                id = [__dynamic_module_missing_field__]
                author = [__dynamic_module_missing_field__]
                version = [__dynamic_module_missing_field__]
                license = [__dynamic_module_missing_field__]
                description = [""]
            ]
            $($input)*
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __module_info_parse {
    // ---- 读取 id ----
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        id = $value:expr, $($rest:tt)*
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [set $author_flag $version_flag $license_flag]]
            [id = [$value] author = [$author] version = [$version] license = [$license] description = [$description]]
            $($rest)*
        }
    };
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        id = $value:expr
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [set $author_flag $version_flag $license_flag]]
            [id = [$value] author = [$author] version = [$version] license = [$license] description = [$description]]
        }
    };

    // ---- 读取 author ----
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        author = $value:expr, $($rest:tt)*
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag set $version_flag $license_flag]]
            [id = [$id] author = [$value] version = [$version] license = [$license] description = [$description]]
            $($rest)*
        }
    };
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        author = $value:expr
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag set $version_flag $license_flag]]
            [id = [$id] author = [$value] version = [$version] license = [$license] description = [$description]]
        }
    };

    // ---- 读取 version ----
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        version = $value:expr, $($rest:tt)*
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag set $license_flag]]
            [id = [$id] author = [$author] version = [$value] license = [$license] description = [$description]]
            $($rest)*
        }
    };
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        version = $value:expr
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag set $license_flag]]
            [id = [$id] author = [$author] version = [$value] license = [$license] description = [$description]]
        }
    };

    // ---- 读取 license ----
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        license = $value:expr, $($rest:tt)*
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag $version_flag set]]
            [id = [$id] author = [$author] version = [$version] license = [$value] description = [$description]]
            $($rest)*
        }
    };
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        license = $value:expr
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag $version_flag set]]
            [id = [$id] author = [$author] version = [$version] license = [$value] description = [$description]]
        }
    };

    // ---- 读取 description ----
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        description = $value:expr, $($rest:tt)*
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag $version_flag $license_flag]]
            [id = [$id] author = [$author] version = [$version] license = [$license] description = [$value]]
            $($rest)*
        }
    };
    (@scan
        [flags = [$id_flag:tt $author_flag:tt $version_flag:tt $license_flag:tt]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
        description = $value:expr
    ) => {
        $crate::__module_info_parse! {
            @scan
            [flags = [$id_flag $author_flag $version_flag $license_flag]]
            [id = [$id] author = [$author] version = [$version] license = [$license] description = [$value]]
        }
    };

    // ---- 必需的字段缺失 ----
    (@scan
        [flags = [unset $($rest:tt)*]]
        [$($values:tt)*]
    ) => {
        compile_error!("module_info! 缺少 `id` 字段");
    };
    (@scan
        [flags = [set unset $($rest:tt)*]]
        [$($values:tt)*]
    ) => {
        compile_error!("module_info! 缺少 `author` 字段");
    };
    (@scan
        [flags = [set set unset $($rest:tt)*]]
        [$($values:tt)*]
    ) => {
        compile_error!("module_info! 缺少 `version` 字段");
    };
    (@scan
        [flags = [set set set unset]]
        [$($values:tt)*]
    ) => {
        compile_error!("module_info! 缺少 `license` 字段");
    };

    // ---- 全部字段齐全 ----
    (@scan
        [flags = [set set set set]]
        [id = [$id:expr] author = [$author:expr] version = [$version:expr] license = [$license:expr] description = [$description:expr]]
    ) => {
        $crate::module_id!($id);
        $crate::module_author!($author);
        $crate::module_version!($version);
        $crate::module_license!($license);
        $crate::module_description!($description);
    };

    // ---- 未知 / 不完整的输入 ----
    (@scan
        [flags = [$($flags:tt)*]]
        [$($values:tt)*]
        $($bad:tt)*
    ) => {
        compile_error!(::core::concat!(
            "module_info! 无法识别的字段: ",
            ::core::stringify!($($bad)*)
        ));
    };
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    // 故意打乱字段顺序，验证任意顺序都能解析。
    crate::module_info! {
        version = env!("CARGO_PKG_VERSION"),
        description = "macro test",
        license = "GPL",
        id = "test.macro",
        author = "Alice",
    }

    fn read(ptr: *const ::core::ffi::c_char) -> String {
        // SAFETY: 宏导出的函数返回静态 NUL 结尾字符串。
        unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string()
    }

    #[test]
    fn module_info_exports_all_fields_in_any_order() {
        assert_eq!(read(moudles_id()), "test.macro");
        assert_eq!(read(moudles_author()), "Alice");
        assert_eq!(read(moudles_version()), env!("CARGO_PKG_VERSION"));
        assert_eq!(read(moudles_license()), "GPL");
        assert_eq!(read(moudles_description()), "macro test");
    }
}
