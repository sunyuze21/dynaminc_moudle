//! 插件目录扫描、模块识别与自动注册（跨平台）。
//!
//! # 模块识别（必需）
//!
//! 只有同时导出以下三个元数据符号的库才会被识别为「模块」，缺一即跳过：
//!
//! ```c
//! const char *moudles_author(void);   // 作者
//! const char *moudles_version(void);  // 版本
//! const char *moudles_license(void);  // 许可证
//! ```
//!
//! 可选描述（缺失不影响识别，`ModuleMeta::description` 为空）：
//!
//! ```c
//! const char *moudles_description(void);  // 描述
//! ```
//!
//! Rust 插件可直接用 [`crate::module_info!`] 等宏生成这些导出函数。
//!
//! 返回以 NULL 结尾的 C 字符串（静态存储，生命周期覆盖调用）。
//!
//! # hook 约定（识别为模块后，二选一）
//!
//! 1. **推荐：清单函数**（一个模块可含多个 hook）
//!
//!    ```c
//!    const char *const *dynaminc_module_hooks(void);  // NULL 结尾的字符串数组
//!    int check_a(void *data);  // 0=通过，非0=拒绝
//!    int check_b(void *data);
//!    ```
//!
//! 2. **简易：单 hook**
//!
//!    ```c
//!    int hook_check(void *data);
//!    ```
//!
//! # 许可证策略（类似 Linux 内核 taint）
//!
//! - 许可证不在 GPL 兼容列表中的模块被标记为 **污染（tainted）**，但仍会安装；
//! - 通过 [`set_strict_gpl`] 打开严格模式后，非 GPL 模块会被**拒绝安装**；
//! - 用 [`is_tainted`] / [`tainted_modules`] 查询污染状态，[`clear_taint`] 清除。
//!
//! 扫描时按平台自动筛选动态库：Linux `*.so` / macOS `*.dylib` / Windows `*.dll`。

use crate::hook::{CheckFn, Hook};
use libloading::{Library, Symbol};
use std::collections::BTreeSet;
use std::ffi::{CStr, c_char};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// 推荐的清单符号名。
pub const MANIFEST_SYMBOL: &str = "dynaminc_module_hooks";
/// 没有清单时回退使用的单 hook 符号名。
pub const DEFAULT_HOOK_SYMBOL: &str = "hook_check";

/// 模块必需元数据符号（按需求保留 `moudles` 拼写）。
pub const AUTHOR_SYMBOL: &str = "moudles_author";
pub const VERSION_SYMBOL: &str = "moudles_version";
pub const LICENSE_SYMBOL: &str = "moudles_license";
/// 可选描述符号；缺失或为空时 `ModuleMeta::description` 为空字符串。
pub const DESCRIPTION_SYMBOL: &str = "moudles_description";

/// Linux 内核认可为 GPL 兼容的 `MODULE_LICENSE` 取值。
///
/// 参考内核 `kernel/module/main.c` 的 `gpl_compatible[]`；匹配时忽略 ASCII 大小写。
const GPL_COMPATIBLE_LICENSES: &[&str] = &[
    "GPL",
    "GPL v2",
    "GPL and additional rights",
    "Dual BSD/GPL",
    "Dual MIT/GPL",
    "Dual MPL/GPL",
];

/// 清单函数签名：返回以 NULL 结尾的 C 字符串数组（数组以 NULL 结尾）。
type ManifestFn = unsafe extern "C" fn() -> *const *const c_char;
/// 元数据函数签名：返回以 NULL 结尾的 C 字符串。
type StrFn = unsafe extern "C" fn() -> *const c_char;

/// 模块元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleMeta {
    pub author: String,
    pub version: String,
    pub license: String,
    /// 可选描述；模块未导出 `moudles_description` 时为空字符串。
    pub description: String,
    /// 许可证是否 GPL 兼容（Linux 内核口径）；`false` 即会被标记为污染。
    pub gpl_compatible: bool,
}

/// 一个成功识别的模块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredModule {
    /// 绝对路径（可作为 `Hook::invoke_hook` 的路径）。
    pub path: PathBuf,
    pub meta: ModuleMeta,
    /// 该模块发现的 hook 符号名（保持清单顺序、已去重）。
    pub hooks: Vec<String>,
}

/// 一个被跳过的文件/模块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedModule {
    pub path: PathBuf,
    pub reason: String,
}

/// 一次目录扫描 + 自动注册的结果。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub registered: Vec<DiscoveredModule>,
    pub skipped: Vec<SkippedModule>,
}

impl ScanReport {
    /// 本次成功注册的 hook 总数。
    pub fn total_hooks(&self) -> usize {
        self.registered.iter().map(|m| m.hooks.len()).sum()
    }
}

// ---- 全局策略：严格模式 + 污染标记 ----

static STRICT_GPL: AtomicBool = AtomicBool::new(false);
static TAINTED: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();

fn tainted_set() -> &'static Mutex<BTreeSet<PathBuf>> {
    TAINTED.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn tainted_lock() -> MutexGuard<'static, BTreeSet<PathBuf>> {
    tainted_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 启用/关闭严格模式。开启后，非 GPL 兼容的模块将被拒绝安装。
pub fn set_strict_gpl(enabled: bool) {
    STRICT_GPL.store(enabled, Ordering::SeqCst);
}

/// 当前是否处于严格模式。
pub fn strict_gpl() -> bool {
    STRICT_GPL.load(Ordering::SeqCst)
}

/// 是否已有非 GPL 模块被安装（全局污染标记，类似内核 `tainted`）。
pub fn is_tainted() -> bool {
    !tainted_lock().is_empty()
}

/// 已导致污染（非 GPL）的模块路径列表。
pub fn tainted_modules() -> Vec<PathBuf> {
    tainted_lock().iter().cloned().collect()
}

/// 清除污染标记（主要用于测试或重新加载场景）。
pub fn clear_taint() {
    tainted_lock().clear();
}

/// 按 Linux 内核口径判断许可证是否 GPL 兼容。
///
/// 只认内核 `gpl_compatible[]` 中的取值（忽略 ASCII 大小写）：
/// `GPL`、`GPL v2`、`GPL and additional rights`、`Dual BSD/GPL`、
/// `Dual MIT/GPL`、`Dual MPL/GPL`。其余（如 `Proprietary`、`MIT`、`LGPL`）均为非 GPL。
pub fn is_gpl_compatible(license: &str) -> bool {
    let license = license.trim();
    GPL_COMPATIBLE_LICENSES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(license))
}

// ---- 目录扫描 ----

/// 当前平台的动态库扩展名（不含点）：`so` / `dylib` / `dll`。
pub fn library_extension() -> &'static str {
    std::env::consts::DLL_EXTENSION
}

/// 判断某个文件是否是当前平台的动态库。
///
/// - Linux：`*.so`，也接受版本化库 `*.so.1`；
/// - macOS：`*.dylib`；
/// - Windows：`*.dll`（大小写不敏感）。
pub fn is_library_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };

    #[cfg(windows)]
    let name = name.to_ascii_lowercase();
    #[cfg(not(windows))]
    let name = name.to_string();

    if name.ends_with(std::env::consts::DLL_SUFFIX) {
        return true;
    }
    // Unix 版本化共享库：libfoo.so.1 这类文件名扩展名不是 so。
    cfg!(unix) && name.contains(&format!(".{}.", library_extension()))
}

/// 扫描目录下当前平台的所有动态库，返回**绝对路径**（已排序）。
pub fn scan_dir(dir: impl AsRef<Path>) -> std::io::Result<Vec<PathBuf>> {
    let dir = std::path::absolute(dir)?;
    let mut libs = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let path = entry.path();
            if is_library_file(&path) {
                libs.push(path);
            }
        }
    }
    libs.sort();
    Ok(libs)
}

// ---- 模块识别与安装 ----

/// 识别单个模块：加载库、读取必需元数据、发现并校验 hook。
///
/// 缺少 `moudles_author` / `moudles_version` / `moudles_license` 任一个都会返回
/// `Err`，即“不是有效模块”。本函数**不注册**、也不改变污染标记。
pub fn discover_module(path: impl AsRef<Path>) -> Result<DiscoveredModule, String> {
    let path = std::path::absolute(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_path_buf());

    // SAFETY: 本函数只在 Library 存活期间读取元数据/清单并校验符号，随后自行 drop。
    let lib = unsafe { Library::new(&path) }
        .map_err(|e| format!("加载 '{}' 失败: {e}", path.display()))?;

    let author = read_cstr_meta(&lib, AUTHOR_SYMBOL)?;
    let version = read_cstr_meta(&lib, VERSION_SYMBOL)?;
    let license = read_cstr_meta(&lib, LICENSE_SYMBOL)?;
    let description = read_optional_cstr(&lib, DESCRIPTION_SYMBOL).unwrap_or_default();
    let hooks = read_hooks(&lib)?;

    Ok(DiscoveredModule {
        path,
        meta: ModuleMeta {
            author,
            version,
            license: license.clone(),
            description,
            gpl_compatible: is_gpl_compatible(&license),
        },
        hooks,
    })
}

/// 兼容入口：只返回 hook 名。仍然要求模块元数据齐全，否则视为无效模块。
pub fn discover_hooks(path: impl AsRef<Path>) -> Result<Vec<String>, String> {
    discover_module(path).map(|m| m.hooks)
}

/// 判断某个库是否是可识别的有效模块（元数据齐全且 hook 合法）。
pub fn is_module(path: impl AsRef<Path>) -> bool {
    discover_module(path).is_ok()
}

/// 识别并安装单个模块：应用许可证策略后注册其 hook。
///
/// - 非 GPL 且严格模式开启 → 返回 `Err`，不注册、不污染；
/// - 非 GPL 且非严格模式 → 注册并标记污染；
/// - GPL 兼容 → 直接注册。
pub fn install_module(path: impl AsRef<Path>) -> Result<DiscoveredModule, String> {
    let module = discover_module(path)?;

    if !module.meta.gpl_compatible {
        if strict_gpl() {
            return Err(format!(
                "严格模式拒绝非 GPL 模块（license = '{}'）",
                module.meta.license
            ));
        }
        // 类似 Linux 内核 taint：非 GPL 模块被安装 -> 全局污染。
        tainted_lock().insert(module.path.clone());
    }

    for name in &module.hooks {
        let _ = Hook::register_hook(&module.path, name);
    }
    Ok(module)
}

/// 扫描目录、识别模块、按许可证策略自动注册。
///
/// - 目录本身不可读时返回 `Err`；
/// - 单个库加载/元数据/hook/策略异常只记录到 [`ScanReport::skipped`]，不影响其它库。
/// - 注册使用的是**绝对路径**，请用 [`DiscoveredModule::path`] 调用 `invoke_hook`。
pub fn auto_register_dir(dir: impl AsRef<Path>) -> std::io::Result<ScanReport> {
    let mut report = ScanReport::default();

    for path in scan_dir(dir)? {
        match install_module(&path) {
            Ok(module) => report.registered.push(module),
            Err(reason) => report.skipped.push(SkippedModule { path, reason }),
        }
    }

    Ok(report)
}

// ---- 内部解析 ----

/// 读取一个返回 C 字符串的元数据符号，要求存在且非空。
fn read_cstr_meta(lib: &Library, symbol: &str) -> Result<String, String> {
    // SAFETY: 仅查询符号地址；调用约定为 extern "C" 返回 *const c_char。
    let f: Symbol<StrFn> = unsafe { lib.get(symbol.as_bytes()) }
        .map_err(|_| format!("不是有效模块：缺少元数据符号 '{symbol}'"))?;

    // SAFETY: 约定返回 NULL 或指向静态、NULL 结尾字符串。
    let ptr = unsafe { f() };
    if ptr.is_null() {
        return Err(format!("元数据符号 '{symbol}' 返回空指针"));
    }

    // SAFETY: 非 NULL 指针按约定指向 NULL 结尾的 C 字符串。
    let value = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("元数据符号 '{symbol}' 不是合法 UTF-8: {e}"))?;

    if value.trim().is_empty() {
        return Err(format!("元数据符号 '{symbol}' 为空"));
    }
    Ok(value.to_string())
}

/// 读取可选的 C 字符串元数据：符号缺失、空指针、非法 UTF-8 或空串都返回 `None`。
fn read_optional_cstr(lib: &Library, symbol: &str) -> Option<String> {
    // SAFETY: 仅查询符号地址；缺失即视为未提供。
    let f: Symbol<StrFn> = unsafe { lib.get(symbol.as_bytes()) }.ok()?;

    // SAFETY: 约定返回 NULL 或指向静态、NULL 结尾字符串。
    let ptr = unsafe { f() };
    if ptr.is_null() {
        return None;
    }

    // SAFETY: 非 NULL 指针按约定指向 NULL 结尾的 C 字符串。
    let value = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
    if value.trim().is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// 读取 hook 清单（优先清单函数，回退单 hook），并校验每个符号存在。
fn read_hooks(lib: &Library) -> Result<Vec<String>, String> {
    // SAFETY: 清单函数按约定返回静态、以 NULL 结尾的 C 字符串数组。
    let hooks = unsafe {
        match lib.get::<ManifestFn>(MANIFEST_SYMBOL.as_bytes()) {
            Ok(manifest) => read_manifest(manifest())?,
            Err(_) => {
                // 回退：单 hook 约定。
                lib.get::<CheckFn>(DEFAULT_HOOK_SYMBOL.as_bytes())
                    .map_err(|_| {
                        format!(
                            "既没有清单符号 '{MANIFEST_SYMBOL}'，也没有 '{DEFAULT_HOOK_SYMBOL}'"
                        )
                    })?;
                vec![DEFAULT_HOOK_SYMBOL.to_string()]
            }
        }
    };

    // 校验清单里的每个符号确实导出且签名可用，避免调用时才发现配置错误。
    for name in &hooks {
        // SAFETY: 仅查询符号地址，不执行插件代码。
        if unsafe { lib.get::<CheckFn>(name.as_bytes()) }.is_err() {
            return Err(format!("清单中的符号不存在: '{name}'"));
        }
    }

    // 去重保序。
    let mut unique = Vec::with_capacity(hooks.len());
    for name in hooks {
        if !unique.iter().any(|n| n == &name) {
            unique.push(name);
        }
    }
    if unique.is_empty() {
        return Err("清单为空".to_string());
    }
    Ok(unique)
}

/// 解析清单指针，返回 hook 名称列表。
fn read_manifest(mut ptr: *const *const c_char) -> Result<Vec<String>, String> {
    if ptr.is_null() {
        return Err(format!("'{MANIFEST_SYMBOL}' 返回空指针"));
    }

    let mut names = Vec::new();
    loop {
        // SAFETY: 约定数组以 NULL 指针结尾；调用方保证数组生命周期覆盖本函数。
        let item = unsafe { *ptr };
        if item.is_null() {
            break;
        }
        // SAFETY: 约定每个元素都是以 NULL 结尾的 C 字符串。
        let name = unsafe { CStr::from_ptr(item) }
            .to_str()
            .map_err(|e| format!("清单字符串不是合法 UTF-8: {e}"))?;
        if !name.is_empty() {
            names.push(name.to_string());
        }
        // SAFETY: 继续读取下一个元素，循环由 NULL 终止。
        ptr = unsafe { ptr.add(1) };
    }

    if names.is_empty() {
        return Err("清单为空".to_string());
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dynaminc_moudle_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn lib_name(stem: &str) -> String {
        format!(
            "{}{}{}",
            std::env::consts::DLL_PREFIX,
            stem,
            std::env::consts::DLL_SUFFIX
        )
    }

    #[test]
    fn kernel_gpl_license_list_is_compatible() {
        for license in GPL_COMPATIBLE_LICENSES {
            assert!(is_gpl_compatible(license), "{license} 应兼容");
            assert!(is_gpl_compatible(&license.to_ascii_lowercase()));
        }
    }

    #[test]
    fn non_gpl_licenses_are_tainting() {
        for license in ["Proprietary", "MIT", "LGPL", "BSD", "", " "] {
            assert!(!is_gpl_compatible(license), "{license:?} 不应兼容");
        }
    }

    #[test]
    fn extension_matches_platform() {
        assert_eq!(library_extension(), std::env::consts::DLL_EXTENSION);
        assert!(is_library_file(Path::new(&lib_name("foo"))));
        assert!(!is_library_file(Path::new("foo.txt")));
    }

    #[test]
    fn scan_dir_only_returns_libraries_and_is_absolute() {
        let dir = temp_dir("scan");
        fs::write(dir.join(lib_name("a")), b"x").unwrap();
        fs::write(dir.join("readme.txt"), b"x").unwrap();
        fs::write(dir.join(lib_name("b")), b"x").unwrap();

        let libs = scan_dir(&dir).unwrap();
        assert_eq!(libs.len(), 2);
        assert!(libs.iter().all(|p| p.is_absolute()));
        assert!(libs.iter().all(|p| is_library_file(p)));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_library_is_skipped_instead_of_failing_the_scan() {
        let dir = temp_dir("invalid");
        fs::write(dir.join(lib_name("broken")), b"not a real library").unwrap();

        let report = auto_register_dir(&dir).unwrap();
        assert!(report.registered.is_empty());
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.total_hooks(), 0);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_an_error() {
        let dir = std::env::temp_dir().join("dynaminc_moudle_definitely_missing_12345");
        assert!(scan_dir(&dir).is_err());
    }
}
