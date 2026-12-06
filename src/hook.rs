//! 动态库 Hook 管理器。
//!
//! 设计要点：
//! - 宿主先通过 [`Hook::register`] 声明自己支持哪些 hook 位置（扩展点）。
//! - 模块通过导出 `get_all_hook` 上报「位置 -> 具体函数」；模块加载时框架自动
//!   读取清单，并且只挂载宿主支持的位置。
//! - 注册的 hook 全名为 `<模块 id>::<函数名>`，避免不同模块提供同名函数时冲突。
//! - `POSITIONS` 保存「位置 -> 按注册顺序排列的 hook」，调用时先做快照，锁内
//!   不执行插件代码。
//! - `LIBS` 保存「库路径 -> 已加载库」，用内部租约在调用期间保活；
//!   卸载时通过引用计数 / 在途计数等待在途调用结束。
//! - 路径统一使用 [`Path`] / [`PathBuf`] 作为键，并在所有入口规范化为绝对、
//!   解析符号链接后的路径，跨平台支持非 UTF-8 路径。
//! - 严格模式（fail-closed）：位置没有注册 hook、加载途中被注销、加载失败、
//!   符号缺失都视为拒绝，绝不静默通过。
//! - 同一位置的 hook 按注册顺序调用；全部返回 0 才算通过，遇到第一个非 0
//!   立即拒绝并短路。
//! - 插件函数必须线程安全（同一库可能被并发调用），且不得 panic
//!   （跨 `extern "C"` 展开在 Rust 1.81+ 会 abort），并遵守 [`HookFn`] 的 ABI。
//! - `unregister` 是快照语义：已开始的调用仍可能执行被移除的符号。
//! - `unload_hook` / `unload_hook_blocking` 都在释放全局锁之后才执行
//!   `dlclose` / `FreeLibrary`，避免在锁内运行插件析构函数。

use libloading::{Library, Symbol};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, c_char, c_void};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::paths::normalize;

/// 模块通过 `get_all_hook` 上报的一条 hook 声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDecl {
    /// 应用挂载点，例如 `"auth.check"`。
    pub position: String,
    /// 模块导出的具体函数符号名。
    pub function: String,
}

impl HookDecl {
    /// 带模块 id 的 hook 全名，例如 `"demo_plugin::check_a"`。
    pub fn qualified_name(&self, module_id: &str) -> String {
        format!("{module_id}::{}", self.function)
    }
}

/// 调用结果。
#[derive(Debug, PartialEq, Eq)]
pub enum HookResult {
    /// 该位置的全部 hook 通过。
    Ok,
    /// 该位置没有注册任何 hook。严格模式下视为拒绝（fail-closed）。
    NotRegistered(String),
    /// 动态库加载失败（路径错误、权限、依赖缺失等）。
    LoadFailed(String),
    /// 符号找不到（函数名写错、未导出、C++ name mangling 等）。
    SymbolNotFound(String),
    /// 某个 hook 返回非 0，拒绝。携带 hook 全名和返回值。
    Rejected { hook: String, code: i32 },
    /// 位置字符串本身不合法（例如包含 NUL）。
    InvalidPosition(String),
}

impl fmt::Display for HookResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookResult::Ok => write!(f, "校验通过"),
            HookResult::NotRegistered(position) => {
                write!(f, "位置未注册任何 hook: {position}")
            }
            HookResult::LoadFailed(message) => write!(f, "动态库加载失败: {message}"),
            HookResult::SymbolNotFound(name) => write!(f, "hook 符号不存在: '{name}'"),
            HookResult::Rejected { hook, code } => {
                write!(f, "hook '{hook}' 拒绝，code={code}")
            }
            HookResult::InvalidPosition(position) => {
                write!(f, "非法的 hook 位置: {position:?}")
            }
        }
    }
}

/// 卸载结果，区分“物理已卸载”和“逻辑已卸载但物理延后”。
#[derive(Debug, PartialEq, Eq)]
pub enum UnloadResult {
    /// 物理卸载已完成：调用返回时库已 dlclose / FreeLibrary（或本来就没加载过）。
    Unloaded(usize),
    /// 逻辑卸载已完成（不再有新调用），但仍有引用处于释放过程中，
    /// 物理卸载由最后一个引用完成。
    Deferred(usize),
    /// 等待在途调用结束超时。逻辑卸载已完成，物理卸载延后。
    TimedOut(usize),
}

impl fmt::Display for UnloadResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnloadResult::Unloaded(count) => {
                write!(f, "已物理卸载（移除 {count} 个 hook）")
            }
            UnloadResult::Deferred(count) => {
                write!(f, "逻辑已卸载，物理释放延后（移除 {count} 个 hook）")
            }
            UnloadResult::TimedOut(count) => {
                write!(f, "等待在途调用超时，逻辑已卸载（移除 {count} 个 hook）")
            }
        }
    }
}

/// 已注册到某个位置下的 hook。
#[derive(Debug, Clone)]
struct RegisteredHook {
    /// `<模块 id>::<函数名>`
    name: String,
    /// 模块导出的函数符号名。
    function: String,
    /// 模块动态库路径。
    path: PathBuf,
}

// hook 位置 -> 多个已注册 hook。Vec 保持注册顺序。
static POSITIONS: OnceLock<Mutex<BTreeMap<String, Vec<RegisteredHook>>>> = OnceLock::new();
// 模块路径 -> 已加载库。调用期间由租约持有一份 Arc 保活。
static LIBS: OnceLock<Mutex<HashMap<PathBuf, Arc<LoadedLib>>>> = OnceLock::new();
// 宿主声明支持的位置，保持声明顺序。
static SUPPORTED_POSITIONS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
// 当前仍有 hook 注册的模块路径，用于加载前的双检。
static ACTIVE_PATHS: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
// 模块路径 -> 该模块上报的完整 hook 声明。
// 即使某些位置当前不被支持，也保留声明，供之后 `register` 追溯挂载。
static MODULE_DECLARATIONS: OnceLock<Mutex<BTreeMap<PathBuf, ModuleDeclaration>>> = OnceLock::new();

/// 一个模块上报的、尚未按宿主支持位置过滤的完整声明。
#[derive(Debug, Clone)]
struct ModuleDeclaration {
    module_id: String,
    hooks: Vec<HookDecl>,
}

fn positions() -> &'static Mutex<BTreeMap<String, Vec<RegisteredHook>>> {
    POSITIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn libs() -> &'static Mutex<HashMap<PathBuf, Arc<LoadedLib>>> {
    LIBS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn supported_positions_store() -> &'static Mutex<Vec<String>> {
    SUPPORTED_POSITIONS.get_or_init(|| Mutex::new(Vec::new()))
}
fn active_paths() -> &'static Mutex<BTreeSet<PathBuf>> {
    ACTIVE_PATHS.get_or_init(|| Mutex::new(BTreeSet::new()))
}
fn module_declarations() -> &'static Mutex<BTreeMap<PathBuf, ModuleDeclaration>> {
    MODULE_DECLARATIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// 取锁并在中毒时恢复，避免一个持锁线程 panic 后全局连锁 panic。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 已加载的库及其在途调用计数。
struct LoadedLib {
    lib: Library,
    /// 当前正在执行该库的调用数；归零时通知 `idle`。
    in_flight: Mutex<usize>,
    /// 供硬卸载等待在途调用归零。
    idle: Condvar,
}

/// 在途调用凭据：持有库，drop 时减少在途计数并在归零时唤醒等待者。
///
/// 构造（`new`）必须在持有 `LIBS` 锁时进行，这样“从缓存取库”与“计入在途”
/// 相对 `unload_hook_blocking` 的 “从 LIBS 移除” 是原子的，不会漏记在途调用。
struct LibLease {
    entry: Arc<LoadedLib>,
}

impl LibLease {
    fn new(entry: Arc<LoadedLib>) -> Self {
        *lock(&entry.in_flight) += 1;
        Self { entry }
    }

    fn lib(&self) -> &Library {
        &self.entry.lib
    }
}

impl Drop for LibLease {
    fn drop(&mut self) {
        let mut n = lock(&self.entry.in_flight);
        *n -= 1;
        if *n == 0 {
            self.entry.idle.notify_all();
        }
    }
}

thread_local! {
    /// 当前线程正在执行的模块路径，用于检测插件内对自身的阻塞卸载。
    static ACTIVE_HOOK_PATHS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// 记录“当前线程正在执行某模块的 hook”，退出时移除（支持重入）。
struct ActiveGuard {
    path: PathBuf,
}

impl ActiveGuard {
    fn enter(path: &Path) -> Self {
        ACTIVE_HOOK_PATHS.with(|p| p.borrow_mut().push(path.to_path_buf()));
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        ACTIVE_HOOK_PATHS.with(|p| {
            let mut paths = p.borrow_mut();
            if let Some(i) = paths.iter().rposition(|x| x == &self.path) {
                paths.remove(i);
            }
        });
    }
}

fn is_active_on_current_thread(path: &Path) -> bool {
    ACTIVE_HOOK_PATHS.with(|p| p.borrow().iter().any(|x| x == path))
}

/// 插件 hook 函数统一签名：
/// `(当前运行到的位置, 宿主传入的数据指针) -> i32`，`0` 通过、非 `0` 拒绝。
///
/// 位置是以 NUL 结尾的 C 字符串，生命周期覆盖本次调用；数据布局由宿主与插件
/// 共同约定。跨平台约定：插件必须导出 C ABI 符号（C 用 `extern "C"` +
/// `__declspec(dllexport)` / 默认可见；Rust 用 `#[unsafe(no_mangle)] pub extern "C"`）。
pub type HookFn = unsafe extern "C" fn(position: *const c_char, data: *mut c_void) -> i32;

/// 动态库 hook 管理器（无实例状态，全部为关联函数）。
#[derive(Debug)]
pub struct Hook;

impl Hook {
    /// 声明本应用支持的一个 hook 位置（扩展点）。
    ///
    /// 重复声明幂等，返回是否为本次新增。
    ///
    /// 如果模块在此前已经加载，本调用会立即扫描其 `get_all_hook` 声明，
    /// 把该位置下的 hook 追溯挂载进 hook 表。因此注册顺序不受加载顺序限制。
    ///
    /// 空字符串、包含 `:` 或 NUL 的位置会被拒绝并返回 `false`。
    pub fn register(position: &str) -> bool {
        if position.is_empty() || position.contains(':') || position.bytes().any(|b| b == 0) {
            return false;
        }
        {
            let mut supported = lock(supported_positions_store());
            if supported.iter().any(|p| p == position) {
                return false;
            }
            supported.push(position.to_string());
        }

        // 追溯挂载：持有 MODULE_DECLARATIONS 锁完成声明读取与 hook 表更新，
        // 避免与并发的模块卸载交错。
        // 锁顺序：MODULE_DECLARATIONS -> POSITIONS -> ACTIVE_PATHS。
        let declarations = lock(module_declarations());

        let mut touched = BTreeSet::new();
        {
            let mut registered = lock(positions());
            for (path, decl) in declarations.iter() {
                for hook in &decl.hooks {
                    if hook.position != position {
                        continue;
                    }
                    let name = hook.qualified_name(&decl.module_id);
                    let list = registered.entry(position.to_string()).or_default();
                    if list
                        .iter()
                        .any(|item| item.name == name && item.path == *path)
                    {
                        continue;
                    }
                    list.push(RegisteredHook {
                        name,
                        function: hook.function.clone(),
                        path: path.clone(),
                    });
                    touched.insert(path.clone());
                }
            }
        }
        drop(declarations);

        if !touched.is_empty() {
            let mut active = lock(active_paths());
            for path in touched {
                active.insert(path);
            }
        }
        true
    }

    /// 撤销一个宿主支持声明，并从 hook 表移除该位置下的全部 hook。
    ///
    /// 返回是否实际移除了支持声明或 hook 表条目。模块声明会保留，之后再次
    /// [`Hook::register`] 可以重新挂载。
    pub fn unregister(position: &str) -> bool {
        let removed_support = {
            let mut supported = lock(supported_positions_store());
            let before = supported.len();
            supported.retain(|p| p != position);
            supported.len() != before
        };

        let removed_hooks = {
            // 锁顺序：POSITIONS -> ACTIVE_PATHS。其它路径不会反向获取。
            let mut registered = lock(positions());
            let removed = registered.remove(position).is_some();
            if removed {
                let active: BTreeSet<PathBuf> = registered
                    .values()
                    .flat_map(|hooks| hooks.iter().map(|hook| hook.path.clone()))
                    .collect();
                *lock(active_paths()) = active;
            }
            removed
        };

        removed_support || removed_hooks
    }

    /// 当前宿主声明支持的位置（保持声明顺序）。
    pub fn supported_positions() -> Vec<String> {
        lock(supported_positions_store()).clone()
    }

    /// 是否已声明支持某个位置。
    pub fn is_position_supported(position: &str) -> bool {
        lock(supported_positions_store())
            .iter()
            .any(|p| p == position)
    }

    /// 清空宿主支持的位置声明，并同步清空 hook 表。
    ///
    /// 模块声明与已加载的库会保留；之后重新 [`Hook::register`] 可以再次挂载。
    pub fn clear_supported_positions() {
        lock(supported_positions_store()).clear();
        // 锁顺序：MODULE_DECLARATIONS -> POSITIONS -> ACTIVE_PATHS。
        // 只清 hook 表，不清模块声明，之后重新 register 仍可恢复。
        let _declarations = lock(module_declarations());
        lock(positions()).clear();
        lock(active_paths()).clear();
    }

    /// 模块加载时登记完整声明，并挂载宿主当前支持的位置。
    ///
    /// 未支持位置的声明也会被保留，供之后 [`Hook::register`] 追溯挂载。
    /// 同一路径重复登记会替换旧声明，并先清掉该路径已挂载的 hook。
    /// 注册的 hook 全名为 `<module_id>::<function>`。
    /// 返回本次新增的 hook 数。
    pub(crate) fn register_module(
        module_path: &Path,
        module_id: &str,
        hooks: &[HookDecl],
    ) -> usize {
        if module_id.is_empty() {
            return 0;
        }
        let key = normalize(module_path);

        // 锁顺序：MODULE_DECLARATIONS -> POSITIONS -> ACTIVE_PATHS。
        let mut declarations = lock(module_declarations());
        declarations.insert(
            key.clone(),
            ModuleDeclaration {
                module_id: module_id.to_string(),
                hooks: hooks.to_vec(),
            },
        );

        // 重新登记 / 重装时先移除旧 hook，避免残留。
        remove_module_hooks(&key);
        lock(active_paths()).remove(&key);

        let attached = Self::attach_declaration(&key, module_id, hooks);
        drop(declarations);
        attached
    }

    /// 把一份模块声明中、宿主当前支持的位置挂载进 hook 表。
    fn attach_declaration(key: &Path, module_id: &str, hooks: &[HookDecl]) -> usize {
        let supported = Self::supported_positions();
        let mut registered = lock(positions());
        let mut attached = 0;

        for decl in hooks {
            if decl.position.is_empty() || decl.function.is_empty() {
                continue;
            }
            if !supported.iter().any(|p| p == &decl.position) {
                continue;
            }
            let name = decl.qualified_name(module_id);
            let list = registered.entry(decl.position.clone()).or_default();
            if list
                .iter()
                .any(|hook| hook.name == name && hook.path == key)
            {
                continue;
            }
            list.push(RegisteredHook {
                name,
                function: decl.function.clone(),
                path: key.to_path_buf(),
            });
            attached += 1;
        }
        drop(registered);

        if attached > 0 {
            lock(active_paths()).insert(key.to_path_buf());
        }
        attached
    }

    /// 按位置调用所有已注册 hook。
    ///
    /// 同一位置的 hook 按注册顺序执行；全部返回 `0` 才算通过，遇到第一个
    /// 非 `0` 立即返回 [`HookResult::Rejected`]。
    #[must_use = "必须检查 hook 校验结果"]
    pub fn invoke<T>(position: &str, data: &mut T) -> HookResult {
        // SAFETY: `data` 在本次调用期间有效；布局约定由调用方与插件共同保证。
        unsafe { Self::invoke_raw(position, data as *mut T as *mut c_void) }
    }

    /// 裸指针入口：调用方自行保证指针有效性与布局约定。
    ///
    /// # Safety
    ///
    /// - `data` 必须指向一个对该 ABI 约定有效的对象，且在本次调用期间保持有效；
    /// - `data` 的布局 / 对齐必须与注册的插件所期望的一致；
    /// - 插件函数不得 panic（Rust 1.81+ 跨 `extern "C"` 的 panic 会 abort）。
    #[must_use = "必须检查 hook 校验结果"]
    pub unsafe fn invoke_raw(position: &str, data: *mut c_void) -> HookResult {
        // 1) 快照该位置下的 hook，锁立即释放，避免持锁调用外部代码。
        let hooks = Self::snapshot_position(position);
        if hooks.is_empty() {
            // 严格模式：没有 hook 意味着无法完成校验，拒绝而非放行。
            return HookResult::NotRegistered(position.to_string());
        }

        // 2) 把位置转成 C 字符串，作为 hook 的第一个参数。
        let c_position = match CString::new(position) {
            Ok(value) => value,
            Err(_) => return HookResult::InvalidPosition(position.to_string()),
        };

        // 3) 逐个模块调用。租约持有期间库不会被物理卸载。
        for hook in &hooks {
            let lease = match Self::acquire_lib(&hook.path) {
                Ok(Some(lease)) => lease,
                // 加载途中该模块已被注销：严格模式下拒绝。
                Ok(None) => return HookResult::NotRegistered(position.to_string()),
                Err(error) => return HookResult::LoadFailed(error),
            };

            // 标记当前线程正在执行该模块，供插件内自卸载检测。
            let _active = ActiveGuard::enter(&hook.path);

            let sym: Symbol<HookFn> = match unsafe { lease.lib().get(hook.function.as_bytes()) } {
                Ok(symbol) => symbol,
                Err(_) => return HookResult::SymbolNotFound(hook.name.clone()),
            };
            // SAFETY: 位置字符串与数据指针在本次调用期间有效；插件按约定解释布局。
            let ret = unsafe { sym(c_position.as_ptr(), data) };
            if ret != 0 {
                return HookResult::Rejected {
                    hook: hook.name.clone(),
                    code: ret,
                };
            }
        }
        HookResult::Ok
    }

    /// 软卸载一个模块的全部 hook：移除模块声明、hook 表条目和库引用。
    ///
    /// 不打断在途调用，库延后到最后一个租约释放才 drop。返回被移除的 hook 数量。
    #[must_use]
    pub fn unload_hook(hook_path: impl AsRef<Path>) -> usize {
        let key = normalize(hook_path.as_ref());
        // 锁顺序：MODULE_DECLARATIONS -> POSITIONS -> ACTIVE_PATHS。
        // 先删模块声明，之后即使重新 register 位置也不会把它挂回来。
        let mut declarations = lock(module_declarations());
        declarations.remove(&key);
        // 再从各位置摘掉 hook：新调用快照返回空，直接 NotRegistered，不会再触发加载。
        let removed = remove_module_hooks(&key);
        lock(active_paths()).remove(&key);
        drop(declarations);
        // 再删 LIBS。若这是最后一个引用，Library 在此 drop（dlclose / FreeLibrary）；
        // 在途调用持有的租约让 drop 延后。注意：必须让 Library 在锁外 drop，
        // 否则插件析构函数会在持有全局 LIBS 锁时运行。
        let lib = { lock(libs()).remove(&key) };
        drop(lib);
        removed
    }

    /// 硬卸载：先逻辑卸载（阻止新调用），再等待在途调用结束。
    /// 返回 UnloadResult 明确区分“物理已卸载”和“延后卸载”。
    #[must_use]
    pub fn unload_hook_blocking(hook_path: impl AsRef<Path>, timeout_ms: u64) -> UnloadResult {
        let key = normalize(hook_path.as_ref());

        // 1) 先删模块声明并摘掉 hook，阻止新调用。
        //    锁顺序：MODULE_DECLARATIONS -> POSITIONS -> ACTIVE_PATHS。
        let mut declarations = lock(module_declarations());
        declarations.remove(&key);
        let removed = remove_module_hooks(&key);
        lock(active_paths()).remove(&key);
        drop(declarations);

        // 2) 取出 map 里那份 Arc。此后 map 不再持有该库。
        let entry = { lock(libs()).remove(&key) };
        let entry = match entry {
            Some(entry) => entry,
            None => return UnloadResult::Unloaded(removed), // 本来就没加载
        };

        // 3) 插件在自己的回调里对同一模块做阻塞卸载：逻辑卸载已完成，
        //    但当前帧仍持有租约，物理卸载只能延后，直接返回 Deferred 避免自等超时。
        if is_active_on_current_thread(&key) {
            return UnloadResult::Deferred(removed);
        }

        // 4) 等待在途调用归零。归零后不会再有新的在途调用：
        //    ACTIVE_PATHS 中已无该路径，acquire_lib 缓存未命中时会双检并取消。
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .unwrap_or_else(Instant::now);
        let mut in_flight = lock(&entry.in_flight);
        while *in_flight > 0 {
            let now = Instant::now();
            if now >= deadline {
                return UnloadResult::TimedOut(removed);
            }
            let (guard, waited) = entry
                .idle
                .wait_timeout(in_flight, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            in_flight = guard;
            if waited.timed_out() && *in_flight > 0 {
                return UnloadResult::TimedOut(removed);
            }
        }
        drop(in_flight);

        // 5) 在途计数已归零，不会再有插件代码执行。若仍有其他 Arc 引用，
        //    说明某个租约正处于 drop 流程中，物理释放会在其完成时发生。
        //    这里不再自旋等待，避免把“即将释放”误报为超时。
        let physically_unloaded = Arc::strong_count(&entry) == 1;
        drop(entry);

        if physically_unloaded {
            UnloadResult::Unloaded(removed)
        } else {
            UnloadResult::Deferred(removed)
        }
    }

    /// 获取或加载库，返回带在途计数的租约。
    ///
    /// 返回 `Ok(None)` 表示调用期间该模块已被注销：严格模式下调用方应拒绝本次调用。
    /// 这消除了“已拿到位置快照、卸载却已返回后仍重新加载并调用”的竞态，
    /// 使 [`Hook::unload_hook_blocking`] 的等待语义成立。
    ///
    /// 并发说明：租约的构造与 `LIBS` 查询/插入都在 `LIBS` 锁内完成，
    /// 与卸载的“从 LIBS 移除”互斥，因此不会漏记在途调用。
    fn acquire_lib(hook_path: &Path) -> Result<Option<LibLease>, String> {
        // 先查缓存（短锁）。
        {
            let map = lock(libs());
            if let Some(entry) = map.get(hook_path) {
                return Ok(Some(LibLease::new(Arc::clone(entry))));
            }
        }

        // 缓存未命中：锁外加载，避免持锁加载阻塞其他线程。
        let new_lib = unsafe { Library::new(hook_path) }
            .map_err(|e| format!("load '{}': {}", hook_path.display(), e))?;
        let entry = Arc::new(LoadedLib {
            lib: new_lib,
            in_flight: Mutex::new(0),
            idle: Condvar::new(),
        });

        // 插入前双检：LIBS 里是否已被别人插入；该路径是否仍有 hook 注册。
        let mut map = lock(libs());
        if let Some(existing) = map.get(hook_path) {
            return Ok(Some(LibLease::new(Arc::clone(existing))));
        }
        // 双检 ACTIVE_PATHS：若卸载已发生，丢弃自己加载的库，取消本次调用。
        // 注意锁顺序：这里持 LIBS 锁去拿 ACTIVE_PATHS 锁。unload_hook /
        // unload_hook_blocking 先摘 hook、再清 ACTIVE_PATHS、最后才动 LIBS，
        // 且不同时持有这些锁，不会成环。
        {
            let active = lock(active_paths());
            if !active.contains(hook_path) {
                return Ok(None);
            }
        }
        let lease = LibLease::new(Arc::clone(&entry));
        map.insert(hook_path.to_path_buf(), entry);
        Ok(Some(lease))
    }

    fn snapshot_position(position: &str) -> Vec<RegisteredHook> {
        lock(positions()).get(position).cloned().unwrap_or_default()
    }

    /// 诊断用：按位置排序列出每个位置下已注册的 hook 全名。
    pub fn list_hooks() -> Vec<(String, Vec<String>)> {
        lock(positions())
            .iter()
            .map(|(position, hooks)| {
                (
                    position.clone(),
                    hooks.iter().map(|hook| hook.name.clone()).collect(),
                )
            })
            .collect()
    }

    /// 诊断用：按路径排序列出已加载库及其在途调用数（>0 表示有调用进行中）。
    pub fn list_loaded_libs() -> Vec<(PathBuf, usize)> {
        let mut list: Vec<(PathBuf, usize)> = lock(libs())
            .iter()
            .map(|(k, v)| (k.clone(), *lock(&v.in_flight)))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }
}

/// 从所有位置摘掉指定模块路径的 hook，返回移除数量；空位置一并删除。
fn remove_module_hooks(path: &Path) -> usize {
    let mut positions = lock(positions());
    let mut removed = 0;
    positions.retain(|_, hooks| {
        let before = hooks.len();
        hooks.retain(|hook| hook.path != path);
        removed += before - hooks.len();
        !hooks.is_empty()
    });
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 单元测试共享全局状态，必须串行执行。
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn decl(position: &str, function: &str) -> HookDecl {
        HookDecl {
            position: position.to_string(),
            function: function.to_string(),
        }
    }

    fn key(path: &str) -> PathBuf {
        normalize(Path::new(path))
    }

    #[test]
    fn register_positions_is_idempotent_and_ordered() {
        let _guard = serial();
        Hook::clear_supported_positions();

        assert!(Hook::register("auth.check"));
        assert!(Hook::register("request.filter"));
        assert!(!Hook::register("auth.check"));
        assert!(!Hook::register(""));
        assert!(!Hook::register("bad:position"));

        assert_eq!(
            Hook::supported_positions(),
            vec!["auth.check".to_string(), "request.filter".to_string()]
        );
        assert!(Hook::is_position_supported("auth.check"));
        assert!(!Hook::is_position_supported("request.slow"));

        assert!(Hook::unregister("auth.check"));
        assert!(!Hook::unregister("auth.check"));
        assert_eq!(
            Hook::supported_positions(),
            vec!["request.filter".to_string()]
        );

        Hook::clear_supported_positions();
    }

    #[test]
    fn attach_filters_positions_and_namespaces_hooks() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");

        let path = "unit-test-attach.so";
        let hooks = vec![
            decl("auth.check", "check_a"),
            decl("request.filter", "check_b"),
            decl("auth.check", "check_c"),
            decl("auth.check", "check_a"),
        ];

        assert_eq!(Hook::register_module(Path::new(path), "demo", &hooks), 2);
        assert_eq!(
            Hook::list_hooks(),
            vec![(
                "auth.check".to_string(),
                vec!["demo::check_a".to_string(), "demo::check_c".to_string()]
            )]
        );

        assert_eq!(Hook::unload_hook(path), 2);
        assert!(Hook::list_hooks().is_empty());
        Hook::clear_supported_positions();
    }

    #[test]
    fn register_after_load_attaches_retroactively() {
        let _guard = serial();
        Hook::clear_supported_positions();
        let path = "unit-test-retro.so";
        let hooks = vec![
            decl("auth.check", "check_a"),
            decl("request.filter", "check_b"),
        ];

        // 加载时没有任何受支持位置 -> hook 表为空，但声明被保留。
        assert_eq!(Hook::register_module(Path::new(path), "demo", &hooks), 0);
        assert!(Hook::list_hooks().is_empty());

        assert!(Hook::register("auth.check"));
        assert_eq!(
            Hook::list_hooks(),
            vec![("auth.check".to_string(), vec!["demo::check_a".to_string()])]
        );

        assert!(Hook::register("request.filter"));
        assert_eq!(
            Hook::list_hooks(),
            vec![
                ("auth.check".to_string(), vec!["demo::check_a".to_string()]),
                (
                    "request.filter".to_string(),
                    vec!["demo::check_b".to_string()]
                ),
            ]
        );

        assert_eq!(Hook::unload_hook(path), 2);
        assert!(Hook::list_hooks().is_empty());
        Hook::clear_supported_positions();
    }

    #[test]
    fn unregister_removes_hooks_without_losing_declaration() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");
        Hook::register("request.filter");
        let path = "unit-test-unregister.so";
        let hooks = vec![
            decl("auth.check", "check_a"),
            decl("request.filter", "check_b"),
        ];
        assert_eq!(Hook::register_module(Path::new(path), "demo", &hooks), 2);

        assert!(Hook::unregister("auth.check"));
        assert_eq!(
            Hook::list_hooks(),
            vec![(
                "request.filter".to_string(),
                vec!["demo::check_b".to_string()]
            )]
        );

        // 模块声明保留，重新注册位置可以恢复。
        assert!(Hook::register("auth.check"));
        assert_eq!(Hook::list_hooks().len(), 2);

        assert_eq!(Hook::unload_hook(path), 2);
        Hook::clear_supported_positions();
    }

    #[test]
    fn unload_removes_module_declaration() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");
        let path = "unit-test-unload-declaration.so";
        let hooks = vec![
            decl("auth.check", "check_a"),
            decl("request.filter", "check_b"),
        ];
        assert_eq!(Hook::register_module(Path::new(path), "demo", &hooks), 1);

        assert_eq!(Hook::unload_hook(path), 1);
        assert!(Hook::list_hooks().is_empty());

        // 模块声明已被删除，之后注册新位置不会凭空挂载。
        Hook::unregister("auth.check");
        assert!(Hook::register("request.filter"));
        assert!(Hook::list_hooks().is_empty());
        Hook::clear_supported_positions();
    }

    #[test]
    fn clear_supported_positions_clears_hook_table_but_keeps_declarations() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");
        let path = "unit-test-clear.so";
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &[decl("auth.check", "check_a")]),
            1
        );

        Hook::clear_supported_positions();
        assert!(Hook::supported_positions().is_empty());
        assert!(Hook::list_hooks().is_empty());

        // 声明还在，重新注册后会恢复。
        Hook::register("auth.check");
        assert_eq!(
            Hook::list_hooks(),
            vec![("auth.check".to_string(), vec!["demo::check_a".to_string()])]
        );

        let _ = Hook::unload_hook(path);
        Hook::clear_supported_positions();
    }

    #[test]
    fn re_register_module_replaces_old_hooks() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");
        let path = "unit-test-replace.so";
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &[decl("auth.check", "check_a")]),
            1
        );
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &[decl("auth.check", "check_b")]),
            1
        );
        assert_eq!(
            Hook::list_hooks(),
            vec![("auth.check".to_string(), vec!["demo::check_b".to_string()])]
        );
        let _ = Hook::unload_hook(path);
        Hook::clear_supported_positions();
    }

    #[test]
    fn invoke_unregistered_position_is_rejected() {
        let _guard = serial();
        Hook::clear_supported_positions();

        assert_eq!(
            Hook::invoke::<u8>("no.such.position", &mut 0),
            HookResult::NotRegistered("no.such.position".to_string())
        );
    }

    #[test]
    fn invoke_bad_path_reports_load_failure() {
        let _guard = serial();
        Hook::clear_supported_positions();
        Hook::register("auth.check");

        let path = "/nonexistent/unit-test-missing-12345.so";
        assert_eq!(
            Hook::register_module(Path::new(path), "unit", &[decl("auth.check", "check")]),
            1
        );
        let result = Hook::invoke::<u8>("auth.check", &mut 0);
        assert!(matches!(result, HookResult::LoadFailed(_)));
        let _ = Hook::unload_hook(path);
        Hook::clear_supported_positions();
    }

    #[test]
    fn blocking_unload_of_never_loaded_path_is_unloaded() {
        let _guard = serial();
        let path = "unit-test-never-loaded.so";
        assert_eq!(
            Hook::unload_hook_blocking(path, 100),
            UnloadResult::Unloaded(0)
        );
        assert_eq!(key(path), normalize(Path::new(path)));
    }
}
