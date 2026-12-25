//! 动态库 hook 管理。
//!
//! 宿主用 [`Hook::register`] 声明支持的位置，插件通过 `get_all_hook` 上报
//! 「位置 -> 函数」。加载时框架读取清单，只挂载宿主支持的位置；hook 全名是
//! `<模块 id>::<函数名>`。
//!
//! 支持位置、hook 表和模块声明由同一把锁保护，注册、撤销、挂载、卸载都在锁内
//! 一起更新。`LIBS` 存已加载的库，调用时通过租约保活；卸载靠引用计数和在途计数
//! 等待调用结束，`dlclose` / `FreeLibrary` 在全局锁外执行。
//!
//! 路径会统一规范化成绝对路径并解析符号链接，支持非 UTF-8 路径。同一位置的 hook
//! 按模块安装顺序调用：`Pass` / `Fail` 会继续调后面的 hook，结果交给调用方；
//! `Fatal` 立刻停下并返回已有结果。没有挂载 hook、加载途中被卸载、加载失败、
//! 符号缺失或返回值非法都算调用失败，不会静默通过。
//!
//! 插件函数必须线程安全，也不能 panic（Rust 1.81+ 跨 `extern "C"` 的 panic 会
//! abort），并且遵守 [`HookFn`] 的 ABI。已经开始的调用是快照语义，
//! `unload_hook_blocking` 会等这些调用结束。

use libloading::{Library, Symbol};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, c_char, c_void};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::paths::normalize;

/// 单个 hook 允许返回的最大数据字节数。
pub const MAX_RETURN_DATA_LEN: usize = 16 * 1024 * 1024;

/// 模块通过 `get_all_hook` 上报的一条 hook 声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDecl {
    /// 宿主声明的扩展点位置，比如 `"auth.check"`。
    pub position: String,
    /// 模块导出的函数符号名。
    pub function: String,
}

impl HookDecl {
    /// 带上模块 id 的 hook 全名，比如 `"demo_plugin::check_a"`。
    pub fn qualified_name(&self, module_id: &str) -> String {
        format!("{module_id}::{}", self.function)
    }
}

/// hook 返回给框架的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    /// 成功，继续调后面的 hook。
    Pass,
    /// 失败，但不会短路，继续调后面的 hook。
    Fail,
    /// 严重错误，立刻停止，不再调后面的 hook。
    Fatal,
}

impl HookStatus {
    fn from_abi(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Pass),
            1 => Some(Self::Fail),
            2 => Some(Self::Fatal),
            _ => None,
        }
    }
}

/// hook 通过 C ABI 返回的原始结果。
///
/// `data` 只要在 hook 返回前有效就行，框架返回后马上复制一份。
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HookReturnAbi {
    /// `0` = Pass，`1` = Fail，`2` = Fatal。
    pub status: i32,
    /// 模块自己定义的诊断码，框架只保存，不影响控制流。
    pub code: i32,
    /// 返回数据的指针；`data_len == 0` 时可以是空指针。
    pub data: *const u8,
    /// 返回数据的长度（字节）。
    pub data_len: usize,
}

/// 单个 hook 的结构化返回值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutput {
    pub status: HookStatus,
    pub code: i32,
    /// 框架复制出来的数据，不依赖插件内存。
    pub data: Vec<u8>,
}

/// 一次位置调用的完整报告。
///
/// `outputs` 是本次调用过的 hook 的哈希表，键为 `<模块 id>::<函数名>`；
/// `order` 记实际调用顺序；只有 `HookResult::Fatal` 时 `fatal_hook` 才有值。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HookReport {
    pub outputs: HashMap<String, HookOutput>,
    pub order: Vec<String>,
    pub fatal_hook: Option<String>,
}

impl HookReport {
    /// 按 hook 全名取返回值。
    pub fn output(&self, hook: &str) -> Option<&HookOutput> {
        self.outputs.get(hook)
    }

    /// 按 hook 全名取返回数据。
    pub fn data(&self, hook: &str) -> Option<&[u8]> {
        self.outputs.get(hook).map(|output| output.data.as_slice())
    }

    /// 按实际调用顺序遍历 `(hook 全名, 返回值)`。
    pub fn iter_in_order(&self) -> impl Iterator<Item = (&str, &HookOutput)> + '_ {
        self.order
            .iter()
            .filter_map(|name| self.outputs.get(name).map(|output| (name.as_str(), output)))
    }

    /// 是否有 hook 返回了 `Fail` 或 `Fatal`。
    pub fn has_failure(&self) -> bool {
        self.outputs
            .values()
            .any(|output| output.status != HookStatus::Pass)
    }
}

/// 调用结果。
#[derive(Debug, PartialEq, Eq)]
pub enum HookResult {
    /// 所有 hook 都执行完了。结果里可能有 Pass 也有 Fail，接不接受由调用方决定。
    Finished(HookReport),

    /// 某个 hook 返回了 `Fatal`，后面的 hook 没再调用；报告里是已经执行过的结果。
    Fatal(HookReport),

    /// 这个位置没有挂载任何 hook。
    NotRegistered(String),

    /// 动态库加载失败（路径不对、权限不足、依赖缺失等）。
    LoadFailed(String),

    /// 找不到符号（函数名写错、没有导出、被 C++ name mangling 等）。
    SymbolNotFound(String),

    /// 位置字符串本身不合法，比如里面有 NUL。
    InvalidPosition(String),

    /// 插件返回值不符合 ABI（状态值非法、空数据指针、数据超限等）。
    InvalidReturn { hook: String, message: String },
}

impl fmt::Display for HookResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookResult::Finished(report) => {
                write!(f, "调用完成，共执行 {} 个 hook", report.order.len())
            }
            HookResult::Fatal(report) => {
                let hook = report.fatal_hook.as_deref().unwrap_or("<unknown>");
                write!(
                    f,
                    "hook '{hook}' 返回严重错误，已停止后续调用（此前共执行 {} 个 hook）",
                    report.order.len()
                )
            }
            HookResult::NotRegistered(position) => {
                write!(f, "位置未注册任何 hook: {position}")
            }
            HookResult::LoadFailed(message) => write!(f, "动态库加载失败: {message}"),
            HookResult::SymbolNotFound(name) => write!(f, "hook 符号不存在: '{name}'"),
            HookResult::InvalidPosition(position) => {
                write!(f, "非法的 hook 位置: {position:?}")
            }
            HookResult::InvalidReturn { hook, message } => {
                write!(f, "hook '{hook}' 返回值非法: {message}")
            }
        }
    }
}

/// 卸载结果。逻辑卸载和物理卸载可能不是同一时间完成。
#[derive(Debug, PartialEq, Eq)]
pub enum UnloadResult {
    /// 物理卸载已经完成：返回时库已经 dlclose / FreeLibrary（或者本来就没加载过）。
    Unloaded(usize),
    /// 逻辑卸载完成了，不会再有新调用，但还有引用没释放完，库由最后一个引用释放。
    Deferred(usize),
    /// 等待在途调用超时了。逻辑卸载已经完成，物理卸载推后。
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

/// 已经挂到某个位置下的 hook。
#[derive(Debug, Clone)]
struct RegisteredHook {
    /// `<模块 id>::<函数名>`
    name: String,
    /// 模块导出的函数名。
    function: String,
    /// 模块动态库路径。
    path: PathBuf,
}

/// 一个模块上报的完整声明，还没按宿主支持的位置过滤。
#[derive(Debug, Clone)]
struct ModuleDeclaration {
    module_id: String,
    hooks: Vec<HookDecl>,
    /// 安装顺序号，后注册位置补挂时还要按这个顺序排。
    order: u64,
}

/// 由同一把锁保护的 hook 注册状态。
#[derive(Debug, Default)]
struct HookState {
    /// 宿主声明支持的位置，保持声明顺序。
    supported: Vec<String>,
    /// 位置 -> 该位置下已注册的 hook。Vec 保持调用顺序。
    positions: BTreeMap<String, Vec<RegisteredHook>>,
    /// 模块路径 -> 模块上报的完整 hook 声明。
    declarations: BTreeMap<PathBuf, ModuleDeclaration>,
    next_order: u64,
}

impl HookState {
    /// 这个路径下是否还挂着 hook。直接看 `positions`，不另外维护一份容易失同步的
    /// active 集合。
    fn is_path_active(&self, path: &Path) -> bool {
        self.positions
            .values()
            .any(|hooks| hooks.iter().any(|hook| hook.path == path))
    }
}

// hook 注册状态锁。
static STATE: OnceLock<Mutex<HookState>> = OnceLock::new();
// 模块路径 -> 已加载的库。调用期间靠租约里的 Arc 保活。
static LIBS: OnceLock<Mutex<HashMap<PathBuf, Arc<LoadedLib>>>> = OnceLock::new();
// 跨 hook / discover 的生命周期锁。锁内只改状态，不调插件代码也不等待。
static LIFECYCLE: OnceLock<Mutex<()>> = OnceLock::new();

fn state() -> MutexGuard<'static, HookState> {
    lock(STATE.get_or_init(|| Mutex::new(HookState::default())))
}

fn libs() -> &'static Mutex<HashMap<PathBuf, Arc<LoadedLib>>> {
    LIBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lifecycle_mutex() -> &'static Mutex<()> {
    LIFECYCLE.get_or_init(|| Mutex::new(()))
}

/// 获取生命周期锁。discover 的安装和卸载也用它来保证跨层状态一起更新。
pub(crate) fn lifecycle_guard() -> MutexGuard<'static, ()> {
    lock(lifecycle_mutex())
}

/// 取锁。锁中毒了也继续用里面的数据，免得一个线程 panic 后全都跟着 panic。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 已加载的库和在途调用计数。
struct LoadedLib {
    lib: Library,
    /// 当前正在执行这个库的调用数，归零时通知 `idle`。
    in_flight: Mutex<usize>,
    /// 硬卸载在这里等调用数归零。
    idle: Condvar,
}

/// 一次在途调用的凭据，持有库的引用；drop 时把在途计数减一，归零就唤醒等待的
/// 线程。
///
/// 构造必须在持有 `LIBS` 锁时进行，这样“从缓存取库并计入在途”相对于
/// `unload_hook_blocking` 里“从 `LIBS` 移除”是原子的，不会漏记调用。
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

/// 插件 hook 函数签名：`(当前位置, 宿主数据指针) -> HookReturnAbi`。
///
/// 位置是以 NUL 结尾的 C 字符串，在本次调用期间有效；数据怎么解析由宿主和插件
/// 自己约定。插件必须导出 C ABI 符号：C 用 `extern "C"` 加
/// `__declspec(dllexport)` 或默认可见；Rust 用
/// `#[unsafe(no_mangle)] pub extern "C"`。
pub type HookFn = unsafe extern "C" fn(position: *const c_char, data: *mut c_void) -> HookReturnAbi;

/// 逻辑卸载后的收尾凭据。拿到它时调用方已经放掉了全局锁，可以安全地 drop 库或
/// 等还在跑的调用结束。
pub(crate) struct UnloadToken {
    key: PathBuf,
    removed: usize,
    entry: Option<Arc<LoadedLib>>,
}

impl UnloadToken {
    /// 软卸载收尾：直接释放库引用，还在跑的调用会让物理卸载往后拖。
    pub(crate) fn finish_soft(self) -> usize {
        let UnloadToken { removed, entry, .. } = self;
        drop(entry);
        removed
    }

    /// 硬卸载收尾：等在途调用结束后再释放库引用。
    pub(crate) fn wait(self, timeout_ms: u64) -> UnloadResult {
        let UnloadToken {
            key,
            removed,
            entry,
        } = self;
        let Some(entry) = entry else {
            return UnloadResult::Unloaded(removed);
        };

        // 插件在自己的回调里对同一模块做阻塞卸载：逻辑卸载已完成，
        // 但当前帧仍持有租约，物理卸载只能延后，直接返回 Deferred 避免自等超时。
        if is_active_on_current_thread(&key) {
            drop(entry);
            return UnloadResult::Deferred(removed);
        }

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

        // 在途计数已归零，不会再有插件代码执行。若仍有其他 Arc 引用，
        // 说明某个租约正处于 drop 流程中，物理释放会在其完成时发生。
        let physically_unloaded = Arc::strong_count(&entry) == 1;
        drop(entry);

        if physically_unloaded {
            UnloadResult::Unloaded(removed)
        } else {
            UnloadResult::Deferred(removed)
        }
    }
}

/// 动态库 hook 管理器。没有实例状态，方法都是关联函数。
#[derive(Debug)]
pub struct Hook;

impl Hook {
    /// 声明宿主支持的一个 hook 位置。
    ///
    /// 重复声明不会报错，返回值表示这次是不是新增的。
    ///
    /// 如果之前已经有模块加载过，会马上扫一遍它们的 `get_all_hook` 声明，按安装
    /// 顺序把这个位置下的 hook 补挂到 hook 表。
    ///
    /// 空字符串、带 `:` 或 NUL 的位置不合法，直接返回 `false`。
    pub fn register(position: &str) -> bool {
        if position.is_empty() || position.contains(':') || position.bytes().any(|b| b == 0) {
            return false;
        }

        let mut state = state();
        if state.supported.iter().any(|p| p == position) {
            return false;
        }
        state.supported.push(position.to_string());

        // 补挂要按模块安装顺序，不能按 BTreeMap 的路径字典序。
        let mut pending: Vec<(u64, RegisteredHook)> = Vec::new();
        for (path, declaration) in &state.declarations {
            for hook in &declaration.hooks {
                if hook.position != position {
                    continue;
                }
                pending.push((
                    declaration.order,
                    RegisteredHook {
                        name: hook.qualified_name(&declaration.module_id),
                        function: hook.function.clone(),
                        path: path.clone(),
                    },
                ));
            }
        }
        pending.sort_by_key(|(order, _)| *order);

        if !pending.is_empty() {
            let list = state.positions.entry(position.to_string()).or_default();
            for (_, hook) in pending {
                if list
                    .iter()
                    .any(|item| item.name == hook.name && item.path == hook.path)
                {
                    continue;
                }
                list.push(hook);
            }
        }
        true
    }

    /// 撤销一个位置声明，并把这个位置下的 hook 从 hook 表里删掉。
    ///
    /// 模块声明还会保留，之后再调用 [`Hook::register`] 还能重新挂上。返回值表示
    /// 有没有实际删掉位置声明或 hook。
    pub fn unregister(position: &str) -> bool {
        let mut state = state();
        let before = state.supported.len();
        state.supported.retain(|p| p != position);
        let removed_support = state.supported.len() != before;
        let removed_hooks = state.positions.remove(position).is_some();
        removed_support || removed_hooks
    }

    /// 当前宿主支持的位置，按声明顺序。
    pub fn supported_positions() -> Vec<String> {
        state().supported.clone()
    }

    /// 某个位置是否已被声明支持。
    pub fn is_position_supported(position: &str) -> bool {
        state().supported.iter().any(|p| p == position)
    }

    /// 清空支持的位置，同时清空 hook 表。
    ///
    /// 模块声明和已加载的库会留着，之后重新 [`Hook::register`] 还能挂载。
    pub fn clear_supported_positions() {
        let mut state = state();
        state.supported.clear();
        state.positions.clear();
    }

    /// 模块加载时登记完整声明，并挂上宿主当前支持的位置。
    ///
    /// 不支持的位置也会先留着，之后 [`Hook::register`] 时再补挂。同一路径重复登记
    /// 会替换旧声明，并先清掉这个路径原来挂的 hook。不同路径用了同一个模块 id 时
    /// 返回已有的模块路径。hook 全名是 `<module_id>::<function>`，返回本次新挂上
    /// 的 hook 数。
    pub(crate) fn register_module(
        module_path: &Path,
        module_id: &str,
        hooks: &[HookDecl],
    ) -> Result<usize, PathBuf> {
        if module_id.is_empty() {
            return Ok(0);
        }
        let key = normalize(module_path);

        let mut state = state();
        // 模块 id 在同一宿主进程内必须唯一（同一路径重装允许覆盖）。
        if let Some(existing) = state
            .declarations
            .iter()
            .find(|(path, declaration)| *path != &key && declaration.module_id == module_id)
            .map(|(path, _)| path.clone())
        {
            return Err(existing);
        }

        // 重新登记 / 重装时先移除旧 hook，避免残留。
        remove_module_hooks_from_state(&mut state, &key);

        let order = state.next_order;
        state.next_order += 1;
        state.declarations.insert(
            key.clone(),
            ModuleDeclaration {
                module_id: module_id.to_string(),
                hooks: hooks.to_vec(),
                order,
            },
        );

        let supported = state.supported.clone();
        let mut attached = 0;
        for decl in hooks {
            if decl.position.is_empty() || decl.function.is_empty() {
                continue;
            }
            if !supported.iter().any(|p| p == &decl.position) {
                continue;
            }
            let name = decl.qualified_name(module_id);
            let list = state.positions.entry(decl.position.clone()).or_default();
            if list
                .iter()
                .any(|hook| hook.name == name && hook.path == key)
            {
                continue;
            }
            list.push(RegisteredHook {
                name,
                function: decl.function.clone(),
                path: key.clone(),
            });
            attached += 1;
        }
        Ok(attached)
    }

    /// 按位置调用这个位置下的所有 hook。
    ///
    /// `Pass` / `Fail` 都会继续调后面的 hook，所有结果放到
    /// [`HookResult::Finished`] 里返回；遇到 `Fatal` 立刻停止并返回
    /// [`HookResult::Fatal`]。
    #[must_use = "必须检查 hook 调用结果"]
    pub fn invoke<T>(position: &str, data: &mut T) -> HookResult {
        // SAFETY: `data` 在调用期间有效，内存在布局上兼容与否由调用方和插件约定。
        unsafe { Self::invoke_raw(position, data as *mut T as *mut c_void) }
    }

    /// 裸指针入口，指针能不能用、布局对不对由调用方保证。
    ///
    /// # Safety
    ///
    /// - `data` 必须指向符合这个 ABI 的对象，并且在调用期间一直有效；
    /// - `data` 的布局和对齐要和插件期望的一致；
    /// - 插件函数不能 panic（Rust 1.81+ 跨 `extern "C"` panic 会 abort）。
    #[must_use = "必须检查 hook 调用结果"]
    pub unsafe fn invoke_raw(position: &str, data: *mut c_void) -> HookResult {
        // 先检查位置本身，再查有没有注册，这样 InvalidPosition 才能返回出去。
        let c_position = match CString::new(position) {
            Ok(value) => value,
            Err(_) => return HookResult::InvalidPosition(position.to_string()),
        };

        // 先拷一份该位置的 hook 快照，锁马上放掉，后面不持锁调插件。
        let hooks = Self::snapshot_position(position);
        if hooks.is_empty() {
            return HookResult::NotRegistered(position.to_string());
        }

        let mut report = HookReport::default();

        // 逐个调用，租约还在的时候库不会被物理卸载。
        for hook in &hooks {
            let lease = match Self::acquire_lib(&hook.path) {
                Ok(Some(lease)) => lease,
                // 加载过程中模块被卸载了，直接按未注册处理。
                Ok(None) => return HookResult::NotRegistered(position.to_string()),
                Err(error) => return HookResult::LoadFailed(error),
            };

            // 标记当前线程正在跑这个模块，插件里阻塞卸载自己时会用到。
            let _active = ActiveGuard::enter(&hook.path);

            let sym: Symbol<HookFn> = match unsafe { lease.lib().get(hook.function.as_bytes()) } {
                Ok(symbol) => symbol,
                Err(_) => return HookResult::SymbolNotFound(hook.name.clone()),
            };
            // SAFETY: 位置字符串和数据指针在调用期间有效，数据内容由插件按约定解析。
            let raw = unsafe { sym(c_position.as_ptr(), data) };
            let output = match decode_hook_return(raw) {
                Ok(output) => output,
                Err(message) => {
                    return HookResult::InvalidReturn {
                        hook: hook.name.clone(),
                        message,
                    };
                }
            };
            let status = output.status;

            report.order.push(hook.name.clone());
            report.outputs.insert(hook.name.clone(), output);

            if status == HookStatus::Fatal {
                report.fatal_hook = Some(hook.name.clone());
                return HookResult::Fatal(report);
            }
        }
        HookResult::Finished(report)
    }

    /// 软卸载一个模块的所有 hook：删掉模块声明、hook 表里的条目和库引用。
    ///
    /// 不会打断正在跑的调用，库要等最后一个租约释放后才 drop。返回删掉的 hook 数。
    #[must_use]
    pub fn unload_hook(hook_path: impl AsRef<Path>) -> usize {
        let token = {
            let _lifecycle = lifecycle_guard();
            Self::logical_unload_locked(hook_path.as_ref())
        };
        token.finish_soft()
    }

    /// 硬卸载：先做逻辑卸载（不再接新调用），再等在途调用结束。
    /// 返回 [`UnloadResult`]，区分物理已卸载和延后卸载。
    #[must_use]
    pub fn unload_hook_blocking(hook_path: impl AsRef<Path>, timeout_ms: u64) -> UnloadResult {
        let token = {
            let _lifecycle = lifecycle_guard();
            Self::logical_unload_locked(hook_path.as_ref())
        };
        token.wait(timeout_ms)
    }

    /// 逻辑卸载：在生命周期锁和状态锁里删掉声明、hook 和库表项。
    ///
    /// 调用前必须拿着 [`lifecycle_guard`]，并且返回的 token 不能还在全局锁里就 drop。
    pub(crate) fn logical_unload_locked(hook_path: &Path) -> UnloadToken {
        let key = normalize(hook_path);
        // 锁顺序：LIFECYCLE -> STATE -> (释放) -> LIBS。
        let removed = {
            let mut state = state();
            state.declarations.remove(&key);
            remove_module_hooks_from_state(&mut state, &key)
        };
        // 再删 LIBS；库对象由 token 在锁外 drop。
        let entry = { lock(libs()).remove(&key) };
        UnloadToken {
            key,
            removed,
            entry,
        }
    }

    /// 获取已加载的库，没加载过就加载，返回带在途计数的租约。
    ///
    /// `Ok(None)` 表示调用期间这个模块已经被卸载了，调用方应该按失败处理。有这个
    /// 检查就不会出现“刚拿到快照、卸载已经返回，却又重新加载并调用”的情况。
    ///
    /// 租约的创建和 `LIBS` 的查/插都在 `LIBS` 锁内完成；加载新库后会在 `STATE`
    /// 锁里再确认一次这个路径是否还挂着 hook。锁顺序是 `LIBS` -> `STATE`，其他
    /// 地方不会拿着 `STATE` 再取 `LIBS`。
    fn acquire_lib(hook_path: &Path) -> Result<Option<LibLease>, String> {
        // 先查缓存，锁拿一下就走。
        {
            let map = lock(libs());
            if let Some(entry) = map.get(hook_path) {
                return Ok(Some(LibLease::new(Arc::clone(entry))));
            }
        }

        // 没命中就锁外加载，加载慢的时候别堵着其他线程。
        let new_lib = unsafe { Library::new(hook_path) }
            .map_err(|e| format!("load '{}': {}", hook_path.display(), e))?;
        let entry = Arc::new(LoadedLib {
            lib: new_lib,
            in_flight: Mutex::new(0),
            idle: Condvar::new(),
        });

        // 插入前再查一遍：可能已经有别的线程插入了，也要确认路径仍然有效。
        let mut map = lock(libs());
        if let Some(existing) = map.get(hook_path) {
            return Ok(Some(LibLease::new(Arc::clone(existing))));
        }
        // 再看一眼 STATE，如果期间被卸载了就丢掉刚加载的库。
        {
            let state = state();
            if !state.is_path_active(hook_path) {
                return Ok(None);
            }
        }
        let lease = LibLease::new(Arc::clone(&entry));
        map.insert(hook_path.to_path_buf(), entry);
        Ok(Some(lease))
    }

    fn snapshot_position(position: &str) -> Vec<RegisteredHook> {
        state().positions.get(position).cloned().unwrap_or_default()
    }

    /// 诊断用：按位置排序列出每个位置下已注册的 hook 全名。
    pub fn list_hooks() -> Vec<(String, Vec<String>)> {
        state()
            .positions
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
fn remove_module_hooks_from_state(state: &mut HookState, path: &Path) -> usize {
    let mut removed = 0;
    state.positions.retain(|_, hooks| {
        let before = hooks.len();
        hooks.retain(|hook| hook.path != path);
        removed += before - hooks.len();
        !hooks.is_empty()
    });
    removed
}

/// 校验并复制插件返回值。
fn decode_hook_return(raw: HookReturnAbi) -> Result<HookOutput, String> {
    let status = HookStatus::from_abi(raw.status).ok_or_else(|| {
        format!(
            "非法的状态值 {}（期望 0=Pass、1=Fail、2=Fatal）",
            raw.status
        )
    })?;
    if raw.data_len > MAX_RETURN_DATA_LEN {
        return Err(format!(
            "返回数据过长：{} 字节（上限 {MAX_RETURN_DATA_LEN} 字节）",
            raw.data_len
        ));
    }
    let data = if raw.data_len == 0 {
        Vec::new()
    } else {
        if raw.data.is_null() {
            return Err(format!("data_len = {} 但 data 为空指针", raw.data_len));
        }
        // SAFETY: 非空指针由插件保证在 hook 返回前指向 data_len 个可读字节；
        // 这里立即复制为框架拥有的 Vec。插件可信边界见 README。
        unsafe { std::slice::from_raw_parts(raw.data, raw.data_len) }.to_vec()
    };
    Ok(HookOutput {
        status,
        code: raw.code,
        data,
    })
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

        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &hooks),
            Ok(2)
        );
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
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &hooks),
            Ok(0)
        );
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
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &hooks),
            Ok(2)
        );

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
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &hooks),
            Ok(1)
        );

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
            Ok(1)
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
            Ok(1)
        );
        assert_eq!(
            Hook::register_module(Path::new(path), "demo", &[decl("auth.check", "check_b")]),
            Ok(1)
        );
        assert_eq!(
            Hook::list_hooks(),
            vec![("auth.check".to_string(), vec!["demo::check_b".to_string()])]
        );
        let _ = Hook::unload_hook(path);
        Hook::clear_supported_positions();
    }

    #[test]
    fn retroactive_attach_preserves_install_order() {
        let _guard = serial();
        Hook::clear_supported_positions();
        let hooks = vec![decl("auth.check", "check")];

        // 安装顺序：z 在前，a 在后；路径字典序相反。
        assert_eq!(
            Hook::register_module(Path::new("unit-test-order-z.so"), "module.z", &hooks),
            Ok(0)
        );
        assert_eq!(
            Hook::register_module(Path::new("unit-test-order-a.so"), "module.a", &hooks),
            Ok(0)
        );

        assert!(Hook::register("auth.check"));
        assert_eq!(
            Hook::list_hooks(),
            vec![(
                "auth.check".to_string(),
                vec!["module.z::check".to_string(), "module.a::check".to_string()]
            )]
        );

        let _ = Hook::unload_hook("unit-test-order-z.so");
        let _ = Hook::unload_hook("unit-test-order-a.so");
        Hook::clear_supported_positions();
    }

    #[test]
    fn concurrent_position_updates_keep_supported_and_hook_tables_consistent() {
        use std::sync::{Arc, Barrier};

        let _guard = serial();
        Hook::clear_supported_positions();
        let path = "unit-test-concurrent-position.so";
        assert_eq!(
            Hook::register_module(Path::new(path), "race.module", &[decl("race.pos", "check")]),
            Ok(0)
        );

        let barrier = Arc::new(Barrier::new(3));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let barrier = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                for i in 0..2_000 {
                    if i % 2 == 0 {
                        Hook::register("race.pos");
                    } else {
                        Hook::unregister("race.pos");
                    }
                }
            }));
        }

        barrier.wait();
        for _ in 0..5_000 {
            let state = state();
            let supported = state.supported.iter().any(|p| p == "race.pos");
            let has_hooks = state.positions.contains_key("race.pos");
            assert_eq!(
                supported, has_hooks,
                "支持位置与 hook 表出现不一致：supported={supported}, has_hooks={has_hooks}"
            );
            if let Some(hooks) = state.positions.get("race.pos") {
                assert!(!hooks.is_empty(), "hook 表不应包含空位置条目");
            }
        }
        for worker in workers {
            worker.join().unwrap();
        }

        let _ = Hook::unload_hook(path);
        Hook::clear_supported_positions();
    }

    #[test]
    fn duplicate_module_id_is_rejected_across_paths() {
        let _guard = serial();
        Hook::clear_supported_positions();
        let hooks = vec![decl("auth.check", "check")];

        let first = Path::new("unit-test-id-first.so");
        let second = Path::new("unit-test-id-second.so");
        assert_eq!(Hook::register_module(first, "same.id", &hooks), Ok(0));
        assert_eq!(
            Hook::register_module(second, "same.id", &hooks),
            Err(key("unit-test-id-first.so"))
        );
        // 同一路径重装允许覆盖。
        assert_eq!(Hook::register_module(first, "same.id", &hooks), Ok(0));

        let _ = Hook::unload_hook(first);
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
    fn invoke_invalid_position_is_reported_before_not_registered() {
        let _guard = serial();
        Hook::clear_supported_positions();

        assert_eq!(
            Hook::invoke::<u8>("bad\0position", &mut 0),
            HookResult::InvalidPosition("bad\0position".to_string())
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
            Ok(1)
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

    #[test]
    fn decode_hook_return_copies_valid_data_and_preserves_status() {
        let payload = b"hello";
        let raw = HookReturnAbi {
            status: 1,
            code: 42,
            data: payload.as_ptr(),
            data_len: payload.len(),
        };
        let output = decode_hook_return(raw).unwrap();
        assert_eq!(output.status, HookStatus::Fail);
        assert_eq!(output.code, 42);
        assert_eq!(output.data, b"hello");

        let empty = decode_hook_return(HookReturnAbi {
            status: 0,
            code: 0,
            data: std::ptr::null(),
            data_len: 0,
        })
        .unwrap();
        assert_eq!(empty.status, HookStatus::Pass);
        assert!(empty.data.is_empty());
    }

    #[test]
    fn decode_hook_return_rejects_invalid_values() {
        let payload = b"x";
        assert!(
            decode_hook_return(HookReturnAbi {
                status: 9,
                code: 0,
                data: std::ptr::null(),
                data_len: 0,
            })
            .is_err()
        );
        assert!(
            decode_hook_return(HookReturnAbi {
                status: 0,
                code: 0,
                data: std::ptr::null(),
                data_len: 1,
            })
            .is_err()
        );
        assert!(
            decode_hook_return(HookReturnAbi {
                status: 0,
                code: 0,
                data: payload.as_ptr(),
                data_len: MAX_RETURN_DATA_LEN + 1,
            })
            .is_err()
        );
    }
}
