//! 插件扫描、模块识别和自动注册。
//!
//! 一个动态库要同时导出 `moudles_id`、`moudles_author`、`moudles_version`、
//! `moudles_license` 才算模块，`moudles_description` 是可选的，没有时
//! `description` 为空串。这些函数都返回静态的 NUL 结尾 C 字符串，Rust 插件可以
//! 直接用 [`crate::module_info!`] 生成。
//!
//! 模块还要导出 `get_all_hook`，返回以 NULL 结尾的字符串数组，每项是
//! `"位置:函数名"`，比如 `{ "auth.check:check_a", NULL }`。函数名对应导出的
//! C ABI 函数 `dynamic_module_hook_return_t fn(const char *position, void *data)`，
//! 第一个参数是当前位置，第二个是宿主传入的数据。返回值用
//! [`crate::hook::HookReturnAbi`] 表示，`status` 的 `0`/`1`/`2` 对应
//! Pass / Fail / Fatal，另外带诊断码和字节数据。
//!
//! 宿主先通过 [`Hook::register`] 声明支持的位置，框架只挂两边都有的位置，全名是
//! `<模块 id>::<函数名>`。同一位置按模块安装顺序调用，Pass 和 Fail 都会跑完，
//! Fatal 立即停下。
//!
//! 许可证沿用 Linux 内核 taint 的思路：不在内核白名单里的模块在
//! [`LicensePolicy::Permissive`] 下照样安装，但会标成污染；在
//! [`LicensePolicy::StrictGpl`] 下直接拒绝。用 [`is_tainted`] /
//! [`tainted_modules`] 查看污染状态，[`clear_taint`] / [`clear_taint_for`] 清除。
//!
//! 扫描时会按平台识别动态库（Linux `*.so`、macOS `*.dylib`、Windows `*.dll`），
//! 跟随符号链接，并按规范化路径去重。

use crate::error::Error;
use crate::hook::{Hook, HookDecl, HookFn, UnloadResult, lifecycle_guard};
use crate::paths::normalize;
use libloading::{Library, Symbol};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, c_char};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// 模块上报「位置:函数」清单的符号名。
pub const ALL_HOOKS_SYMBOL: &str = "get_all_hook";

/// 模块必需元数据符号（按历史 ABI 保留 `moudles` 拼写）。
pub const MODULE_ID_SYMBOL: &str = "moudles_id";
pub const AUTHOR_SYMBOL: &str = "moudles_author";
pub const VERSION_SYMBOL: &str = "moudles_version";
pub const LICENSE_SYMBOL: &str = "moudles_license";
/// 可选描述符号；缺失或为空时 `ModuleMeta::description` 为空字符串。
pub const DESCRIPTION_SYMBOL: &str = "moudles_description";

/// 单个清单允许的最大 hook 数，防止损坏的插件让宿主无限读取。
const MAX_HOOKS: usize = 1024;
/// 单个 hook 名称的最大长度。
const MAX_HOOK_NAME_LEN: usize = 256;

/// Linux 内核认为 taint-free 的 `MODULE_LICENSE` 取值。
///
/// 照着内核 `kernel/module/main.c` 里的 `gpl_compatible[]` 抄的，匹配时不区分
/// ASCII 大小写。
///
/// 注意这是内核的 taint 白名单，不是 FSF 定义的“GPL 兼容”。像 MIT、BSD 在 FSF
/// 那边算兼容 GPL，但不在这个列表里，会被标成污染。
const GPL_COMPATIBLE_LICENSES: &[&str] = &[
    "GPL",
    "GPL v2",
    "GPL and additional rights",
    "Dual BSD/GPL",
    "Dual MIT/GPL",
    "Dual MPL/GPL",
];

/// 清单函数签名：返回以 NULL 结尾的 C 字符串数组。
type ManifestFn = unsafe extern "C" fn() -> *const *const c_char;
/// 元数据函数签名：返回以 NULL 结尾的 C 字符串。
type StrFn = unsafe extern "C" fn() -> *const c_char;

/// 模块元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleMeta {
    /// 模块 id（KernelSU 风格，进程内唯一），用来拼接 hook 全名。
    pub id: String,
    pub author: String,
    pub version: String,
    pub license: String,
    /// 可选的描述，模块没导出 `moudles_description` 时是空字符串。
    pub description: String,
    /// 许可证是否在内核 taint-free 白名单里，见 [`is_kernel_gpl_compatible`]。
    pub kernel_gpl_compatible: bool,
}

/// 一个成功识别的模块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredModule {
    /// 规范化后的绝对路径，加载和卸载都用它。
    pub path: PathBuf,
    pub meta: ModuleMeta,
    /// 模块通过 `get_all_hook` 上报的 hook 声明，保持上报顺序，已经去重。
    pub hooks: Vec<HookDecl>,
}

/// 被跳过的文件或模块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedModule {
    pub path: PathBuf,
    pub reason: String,
}

/// 一次目录扫描和自动注册的结果。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub registered: Vec<DiscoveredModule>,
    pub skipped: Vec<SkippedModule>,
}

impl ScanReport {
    /// 这次成功注册的 hook 总数。
    pub fn total_hooks(&self) -> usize {
        self.registered.iter().map(|m| m.hooks.len()).sum()
    }
}

/// 安装模块时用的许可证策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LicensePolicy {
    /// 非白名单模块也安装，但标记全局污染。
    #[default]
    Permissive,
    /// 非白名单模块拒绝安装，不注册也不污染。
    StrictGpl,
}

// 全局默认策略、污染标记和模块登记表。

static STRICT_GPL: AtomicBool = AtomicBool::new(false);
static TAINTED: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
static MODULES: OnceLock<Mutex<BTreeMap<PathBuf, DiscoveredModule>>> = OnceLock::new();

fn tainted_set() -> &'static Mutex<BTreeSet<PathBuf>> {
    TAINTED.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn tainted_lock() -> MutexGuard<'static, BTreeSet<PathBuf>> {
    tainted_set()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn modules() -> &'static Mutex<BTreeMap<PathBuf, DiscoveredModule>> {
    MODULES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn modules_lock() -> MutexGuard<'static, BTreeMap<PathBuf, DiscoveredModule>> {
    modules()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 修改进程级默认策略。只影响之后调用 [`install_module`] / [`auto_register_dir`]
/// 的代码；想每次都明确指定就用带 `_with_policy` 的版本。
pub fn set_strict_gpl(enabled: bool) {
    STRICT_GPL.store(enabled, Ordering::SeqCst);
}

/// 当前进程级默认策略是不是严格模式。
pub fn strict_gpl() -> bool {
    STRICT_GPL.load(Ordering::SeqCst)
}

/// 当前的进程级默认策略。
pub fn current_policy() -> LicensePolicy {
    if strict_gpl() {
        LicensePolicy::StrictGpl
    } else {
        LicensePolicy::Permissive
    }
}

/// 有没有装过非白名单模块，也就是全局污染标记。
pub fn is_tainted() -> bool {
    !tainted_lock().is_empty()
}

/// 造成污染的模块路径列表。
pub fn tainted_modules() -> Vec<PathBuf> {
    tainted_lock().iter().cloned().collect()
}

/// 清除全部污染标记。
pub fn clear_taint() {
    tainted_lock().clear();
}

/// 清除单个模块的污染标记，返回有没有删掉东西。
pub fn clear_taint_for(path: impl AsRef<Path>) -> bool {
    tainted_lock().remove(&normalize(path.as_ref()))
}

/// 按 Linux 内核的口径判断许可证是否在白名单里。
///
/// 只认内核 `gpl_compatible[]` 里的那几个值，匹配时忽略 ASCII 大小写：
/// `GPL`、`GPL v2`、`GPL and additional rights`、`Dual BSD/GPL`、
/// `Dual MIT/GPL`、`Dual MPL/GPL`。像 `Proprietary`、`MIT`、`LGPL` 都不算。
pub fn is_kernel_gpl_compatible(license: &str) -> bool {
    let license = license.trim();
    GPL_COMPATIBLE_LICENSES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(license))
}

// 目录扫描

/// 当前平台的动态库扩展名，不带点：`so` / `dylib` / `dll`。
pub fn library_extension() -> &'static str {
    std::env::consts::DLL_EXTENSION
}

/// 判断文件是不是当前平台的动态库。
///
/// Linux 和 macOS 接受 `*.so` / `*.dylib`，也接受带版本号的 `*.so.1`、
/// `*.so.1.2.3`；Windows 接受 `*.dll`，不区分大小写。版本号部分必须全是数字，
/// 所以 `foo.so.txt` 不会被当成动态库。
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

    // Unix 版本化共享库：libfoo.so.1 / libfoo.so.1.2.3。
    if cfg!(unix) {
        let marker = format!(".{}.", library_extension());
        if let Some(index) = name.rfind(&marker) {
            let version = &name[index + marker.len()..];
            return !version.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    false
}

/// 扫描目录下当前平台的所有动态库，返回规范化后的绝对路径，已排序去重。
///
/// 符号链接会跟着走，读不了元数据的条目直接忽略，想看跳过原因就用
/// [`scan_dir_detailed`]。目录本身读不了会返回错误。
pub fn scan_dir(dir: impl AsRef<Path>) -> std::io::Result<Vec<PathBuf>> {
    scan_dir_detailed(dir).map(|(libs, _)| libs)
}

/// 和 [`scan_dir`] 一样，只是顺手把扫描阶段跳过的条目也返回。
///
/// 指向同一个文件的多个符号链接只会留一份。
pub fn scan_dir_detailed(
    dir: impl AsRef<Path>,
) -> std::io::Result<(Vec<PathBuf>, Vec<SkippedModule>)> {
    let dir = normalize(dir.as_ref());
    let mut libs = BTreeSet::new();
    let mut skipped = Vec::new();

    for entry in fs::read_dir(&dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                skipped.push(SkippedModule {
                    path: dir.clone(),
                    reason: format!("读取目录项失败: {error}"),
                });
                continue;
            }
        };
        let path = entry.path();
        if !is_library_file(&path) {
            continue;
        }
        // fs::metadata 会跟随符号链接；DirEntry::metadata 不会。
        match fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                libs.insert(normalize(&path));
            }
            Ok(_) => {}
            Err(error) => skipped.push(SkippedModule {
                path,
                reason: format!("读取文件元数据失败: {error}"),
            }),
        }
    }

    Ok((libs.into_iter().collect(), skipped))
}

// 模块识别和安装

/// 识别单个模块：加载库，读取必需的元数据，再读取并校验 `get_all_hook`。
///
/// 四个必需元数据符号少一个就返回 [`Error`]。这个函数不注册模块，也不动污染标记。
pub fn discover_module(path: impl AsRef<Path>) -> Result<DiscoveredModule, Error> {
    let path = normalize(path.as_ref());

    // SAFETY: 只在 Library 存活期间读元数据和清单、查符号，函数结束前就 drop。
    let lib = unsafe { Library::new(&path) }.map_err(|error| Error::LoadFailed {
        path: path.clone(),
        message: error.to_string(),
    })?;

    let id = read_cstr_meta(&lib, &path, MODULE_ID_SYMBOL)?;
    if let Err(message) = validate_module_id(&id) {
        return Err(Error::InvalidModuleId { path, id, message });
    }
    let author = read_cstr_meta(&lib, &path, AUTHOR_SYMBOL)?;
    let version = read_cstr_meta(&lib, &path, VERSION_SYMBOL)?;
    let license = read_cstr_meta(&lib, &path, LICENSE_SYMBOL)?;
    let description = read_optional_cstr(&lib, DESCRIPTION_SYMBOL).unwrap_or_default();
    let hooks = read_hooks(&lib, &path)?;

    Ok(DiscoveredModule {
        path,
        meta: ModuleMeta {
            id,
            author,
            version,
            license: license.clone(),
            description,
            kernel_gpl_compatible: is_kernel_gpl_compatible(&license),
        },
        hooks,
    })
}

/// 只返回模块通过 `get_all_hook` 上报的 hook 声明，同样要求元数据齐全。
pub fn discover_hooks(path: impl AsRef<Path>) -> Result<Vec<HookDecl>, Error> {
    discover_module(path).map(|module| module.hooks)
}

/// 判断一个库是不是有效模块（元数据齐全，hook 也合法）。
pub fn is_module(path: impl AsRef<Path>) -> bool {
    discover_module(path).is_ok()
}

/// 识别并安装单个模块，用进程级默认策略。
///
/// 相当于 [`install_module_with_policy`] 加 [`current_policy`]。
pub fn install_module(path: impl AsRef<Path>) -> Result<DiscoveredModule, Error> {
    install_module_with_policy(path, current_policy())
}

/// 识别并安装单个模块，应用许可证策略，并把模块挂到宿主支持的位置上。
///
/// 非白名单模块遇到 [`LicensePolicy::StrictGpl`] 会返回
/// [`Error::PolicyRejected`]，不注册也不标污染；遇到
/// [`LicensePolicy::Permissive`] 则正常注册并标成污染。白名单模块会清掉同一路径
/// 之前留下的污染标记。模块 id 已经被别的路径占用时返回
/// [`Error::DuplicateModuleId`]，同样什么状态都不改。
///
/// 安装时会调用模块的 `get_all_hook`。宿主已经用
/// [`Hook::register`](Hook::register) 声明过的位置会立刻挂载，其余的声明先存着，
/// 等之后注册对应位置时再补挂。装好之后模块会出现在 [`registered_modules`] 里。
pub fn install_module_with_policy(
    path: impl AsRef<Path>,
    policy: LicensePolicy,
) -> Result<DiscoveredModule, Error> {
    // 先加载插件、解析元数据，这一步不拿任何全局状态锁。
    let module = discover_module(path)?;

    // 用生命周期锁保证 hook 表、模块登记表和污染状态一起更新。
    let _lifecycle = lifecycle_guard();

    if !module.meta.kernel_gpl_compatible && policy == LicensePolicy::StrictGpl {
        return Err(Error::PolicyRejected {
            path: module.path,
            license: module.meta.license,
        });
    }

    Hook::register_module(&module.path, &module.meta.id, &module.hooks).map_err(|existing| {
        Error::DuplicateModuleId {
            path: module.path.clone(),
            id: module.meta.id.clone(),
            existing,
        }
    })?;
    modules_lock().insert(module.path.clone(), module.clone());

    let mut tainted = tainted_lock();
    if module.meta.kernel_gpl_compatible {
        // 同一路径以前可能装过非白名单模块，这次是白名单的就清掉旧标记。
        tainted.remove(&module.path);
    } else {
        // 和 Linux 内核的 taint 一样，装了非白名单模块就污染全局状态。
        tainted.insert(module.path.clone());
    }
    drop(tainted);

    Ok(module)
}

/// 扫描目录、识别模块，然后按进程级默认策略自动注册。
///
/// 相当于 [`auto_register_dir_with_policy`] 加 [`current_policy`]。
pub fn auto_register_dir(dir: impl AsRef<Path>) -> std::io::Result<ScanReport> {
    auto_register_dir_with_policy(dir, current_policy())
}

/// 扫描目录、识别模块，然后按给定策略自动注册。
///
/// 目录本身读不了会返回 `Err`。单个库加载失败、元数据或 hook 有问题、被策略拒绝，
/// 都只记到 [`ScanReport::skipped`] 里，不影响其他库。挂载好的 hook 之后可以用
/// [`Hook::invoke`](Hook::invoke) 按位置调用，模块路径用于安装、卸载和诊断。
pub fn auto_register_dir_with_policy(
    dir: impl AsRef<Path>,
    policy: LicensePolicy,
) -> std::io::Result<ScanReport> {
    let (paths, mut skipped) = scan_dir_detailed(dir)?;
    let mut registered = Vec::new();

    for path in paths {
        match install_module_with_policy(&path, policy) {
            Ok(module) => registered.push(module),
            Err(error) => skipped.push(SkippedModule {
                path,
                reason: error.to_string(),
            }),
        }
    }

    Ok(ScanReport {
        registered,
        skipped,
    })
}

/// 当前已安装的模块，按规范化路径排序。
pub fn registered_modules() -> Vec<DiscoveredModule> {
    modules_lock().values().cloned().collect()
}

/// 软卸载一个已安装的模块：清掉 hook、模块声明、登记表项和污染标记，不等在途调用。
///
/// 返回移除的 hook 数。需要等在途调用结束就用 [`uninstall_module_blocking`]。
pub fn uninstall_module(path: impl AsRef<Path>) -> usize {
    let key = normalize(path.as_ref());
    let token = {
        let _lifecycle = lifecycle_guard();
        let token = Hook::logical_unload_locked(&key);
        modules_lock().remove(&key);
        tainted_lock().remove(&key);
        token
    };
    token.finish_soft()
}

/// 硬卸载一个已安装的模块：先逻辑卸载，再等在途调用结束。
///
/// hook 表、模块登记表和污染标记在锁里一次清完，等在途调用和物理卸载放在锁外做。
pub fn uninstall_module_blocking(path: impl AsRef<Path>, timeout_ms: u64) -> UnloadResult {
    let key = normalize(path.as_ref());
    let token = {
        let _lifecycle = lifecycle_guard();
        let token = Hook::logical_unload_locked(&key);
        modules_lock().remove(&key);
        tainted_lock().remove(&key);
        token
    };
    token.wait(timeout_ms)
}

// 内部解析

/// 读取元数据符号返回的 C 字符串，要求符号存在且内容非空。
fn read_cstr_meta(lib: &Library, path: &Path, symbol: &'static str) -> Result<String, Error> {
    // SAFETY: 仅查询符号地址；调用约定为 extern "C" 返回 *const c_char。
    let f: Symbol<StrFn> =
        unsafe { lib.get(symbol.as_bytes()) }.map_err(|_| Error::MissingSymbol {
            path: path.to_path_buf(),
            symbol,
        })?;

    // SAFETY: 约定返回 NULL 或指向静态、NULL 结尾字符串。
    let ptr = unsafe { f() };
    if ptr.is_null() {
        return Err(Error::NullPointer {
            path: path.to_path_buf(),
            symbol,
        });
    }

    // SAFETY: 非 NULL 指针按约定指向 NULL 结尾的 C 字符串。
    let value = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|error| Error::InvalidUtf8 {
            path: path.to_path_buf(),
            symbol,
            message: error.to_string(),
        })?;

    if value.trim().is_empty() {
        return Err(Error::EmptyValue {
            path: path.to_path_buf(),
            symbol,
        });
    }
    Ok(value.to_string())
}

/// 读取可选的 C 字符串元数据：符号缺失、空指针、非法 UTF-8 或空串都返回 `None`。
fn read_optional_cstr(lib: &Library, symbol: &'static str) -> Option<String> {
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

/// 校验模块 id：KernelSU 风格，只允许 ASCII 字母、数字、`_`、`-`、`.`。
fn validate_module_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("模块 id 不能为空".to_string());
    }
    if id.len() > 128 {
        return Err("模块 id 过长（上限 128 字节）".to_string());
    }
    let Some(first) = id.bytes().next() else {
        return Err("模块 id 不能为空".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("模块 id 必须以 ASCII 字母或数字开头".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err("模块 id 只允许 ASCII 字母、数字、'_'、'-'、'.'".to_string());
    }
    Ok(())
}

/// 读取 `get_all_hook` 上报的「位置:函数」清单，并校验每个函数符号存在。
fn read_hooks(lib: &Library, path: &Path) -> Result<Vec<HookDecl>, Error> {
    // SAFETY: 清单函数按约定返回静态、以 NULL 结尾的 C 字符串数组。
    let manifest = unsafe { lib.get::<ManifestFn>(ALL_HOOKS_SYMBOL.as_bytes()) }.map_err(|_| {
        Error::MissingHookSymbol {
            path: path.to_path_buf(),
            symbol: ALL_HOOKS_SYMBOL,
        }
    })?;
    // SAFETY: 清单函数按约定返回静态、以 NULL 结尾的 C 字符串数组。
    let ptr = unsafe { manifest() };
    let hooks = read_manifest(ptr, path, ALL_HOOKS_SYMBOL)?;

    // 校验清单里的每个函数符号确实导出且签名可用，避免调用时才发现配置错误。
    for decl in &hooks {
        // SAFETY: 仅查询符号地址，不执行插件代码。
        if unsafe { lib.get::<HookFn>(decl.function.as_bytes()) }.is_err() {
            return Err(Error::HookSymbolNotFound {
                path: path.to_path_buf(),
                name: decl.function.clone(),
            });
        }
    }

    // 按 (位置, 函数) 去重保序。
    let mut unique = Vec::with_capacity(hooks.len());
    for decl in hooks {
        if !unique
            .iter()
            .any(|d: &HookDecl| d.position == decl.position && d.function == decl.function)
        {
            unique.push(decl);
        }
    }
    if unique.is_empty() {
        return Err(Error::ManifestEmpty {
            path: path.to_path_buf(),
        });
    }
    Ok(unique)
}

/// 解析清单指针，返回「位置:函数」声明列表。
fn read_manifest(
    mut ptr: *const *const c_char,
    path: &Path,
    symbol: &'static str,
) -> Result<Vec<HookDecl>, Error> {
    if ptr.is_null() {
        return Err(Error::NullPointer {
            path: path.to_path_buf(),
            symbol,
        });
    }

    let mut decls = Vec::new();
    let mut seen = 0usize;
    loop {
        // SAFETY: 约定数组以 NULL 指针结尾；调用方保证数组生命周期覆盖本函数。
        let item = unsafe { *ptr };
        if item.is_null() {
            break;
        }
        if seen == MAX_HOOKS {
            return Err(Error::ManifestTooLong {
                path: path.to_path_buf(),
                limit: MAX_HOOKS,
            });
        }
        seen += 1;
        // SAFETY: 约定每个元素都是以 NULL 结尾的 C 字符串。
        let raw =
            unsafe { CStr::from_ptr(item) }
                .to_str()
                .map_err(|error| Error::InvalidHookName {
                    path: path.to_path_buf(),
                    message: format!("清单字符串不是合法 UTF-8: {error}"),
                })?;
        let raw = raw.trim();
        if raw.is_empty() {
            // SAFETY: 继续读取下一个元素，循环由 NULL 终止。
            ptr = unsafe { ptr.add(1) };
            continue;
        }

        let (position, function) = raw.split_once(':').ok_or_else(|| Error::InvalidHookName {
            path: path.to_path_buf(),
            message: format!("条目 '{raw}' 缺少 ':' 分隔符，应为 \"位置:函数\""),
        })?;
        let position = position.trim();
        let function = function.trim();
        if position.is_empty() || function.is_empty() {
            return Err(Error::InvalidHookName {
                path: path.to_path_buf(),
                message: format!("条目 '{raw}' 的位置或函数名为空"),
            });
        }
        if position.len() > MAX_HOOK_NAME_LEN {
            return Err(Error::InvalidHookName {
                path: path.to_path_buf(),
                message: format!("hook 位置过长（上限 {MAX_HOOK_NAME_LEN} 字节）"),
            });
        }
        if function.len() > MAX_HOOK_NAME_LEN {
            return Err(Error::InvalidHookName {
                path: path.to_path_buf(),
                message: format!("hook 函数名过长（上限 {MAX_HOOK_NAME_LEN} 字节）"),
            });
        }
        if position.contains(':') {
            return Err(Error::InvalidHookName {
                path: path.to_path_buf(),
                message: format!("hook 位置 '{position}' 不能包含 ':'"),
            });
        }
        if function.contains(':') {
            return Err(Error::InvalidHookName {
                path: path.to_path_buf(),
                message: format!("hook 函数名 '{function}' 不能包含 ':'"),
            });
        }

        decls.push(HookDecl {
            position: position.to_string(),
            function: function.to_string(),
        });
        // SAFETY: 继续读取下一个元素，循环由 NULL 终止。
        ptr = unsafe { ptr.add(1) };
    }

    if decls.is_empty() {
        return Err(Error::ManifestEmpty {
            path: path.to_path_buf(),
        });
    }
    Ok(decls)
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
            "dynamic_module_{tag}_{}_{}",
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
    fn module_id_validation_accepts_kernelsu_style_ids() {
        assert!(validate_module_id("demo.plugin").is_ok());
        assert!(validate_module_id("demo_plugin-1").is_ok());
        assert!(validate_module_id("A1").is_ok());

        assert!(validate_module_id("").is_err());
        assert!(validate_module_id(".hidden").is_err());
        assert!(validate_module_id("bad:id").is_err());
        assert!(validate_module_id("bad id").is_err());
        assert!(validate_module_id(&"x".repeat(129)).is_err());
    }

    #[test]
    fn kernel_gpl_license_list_is_compatible() {
        for license in GPL_COMPATIBLE_LICENSES {
            assert!(is_kernel_gpl_compatible(license), "{license} 应兼容");
            assert!(is_kernel_gpl_compatible(&license.to_ascii_lowercase()));
        }
    }

    #[test]
    fn non_gpl_licenses_are_tainting() {
        for license in ["Proprietary", "MIT", "LGPL", "BSD", "", " "] {
            assert!(!is_kernel_gpl_compatible(license), "{license:?} 不应兼容");
        }
    }

    #[test]
    fn extension_matches_platform() {
        assert_eq!(library_extension(), std::env::consts::DLL_EXTENSION);
        assert!(is_library_file(Path::new(&lib_name("foo"))));
        assert!(!is_library_file(Path::new("foo.txt")));
        assert!(!is_library_file(Path::new("foo.so.txt")));
        assert!(!is_library_file(Path::new("foo.dylib.txt")));

        #[cfg(unix)]
        {
            assert!(is_library_file(Path::new("libfoo.so.1")));
            assert!(is_library_file(Path::new("libfoo.so.1.2.3")));
            assert!(!is_library_file(Path::new("libfoo.so.")));
            assert!(!is_library_file(Path::new("libfoo.so.1.debug")));
        }
    }

    #[test]
    fn scan_dir_only_returns_libraries_and_is_absolute() {
        let dir = temp_dir("scan");
        fs::write(dir.join(lib_name("a")), b"x").unwrap();
        fs::write(dir.join("readme.txt"), b"x").unwrap();
        fs::write(dir.join("note.so.txt"), b"x").unwrap();
        fs::write(dir.join(lib_name("b")), b"x").unwrap();

        let libs = scan_dir(&dir).unwrap();
        assert_eq!(libs.len(), 2);
        assert!(libs.iter().all(|p| p.is_absolute()));
        assert!(libs.iter().all(|p| is_library_file(p)));
        assert!(
            libs.iter()
                .all(|p| !p.to_string_lossy().contains("note.so.txt"))
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn scan_dir_follows_symlinks_and_deduplicates() {
        let dir = temp_dir("symlink");
        let real = dir.join(lib_name("real"));
        fs::write(&real, b"x").unwrap();
        std::os::unix::fs::symlink(&real, dir.join(lib_name("alias"))).unwrap();

        let libs = scan_dir(&dir).unwrap();
        assert_eq!(libs.len(), 1, "{libs:?}");
        assert_eq!(libs[0], fs::canonicalize(&real).unwrap());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_library_is_skipped_instead_of_failing_the_scan() {
        let dir = temp_dir("invalid");
        fs::write(dir.join(lib_name("broken")), b"not a real library").unwrap();

        let report = auto_register_dir_with_policy(&dir, LicensePolicy::Permissive).unwrap();
        assert!(report.registered.is_empty());
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.total_hooks(), 0);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_directory_is_an_error() {
        let dir = std::env::temp_dir().join("dynamic_module_definitely_missing_12345");
        assert!(scan_dir(&dir).is_err());
    }
}
