//! 动态库 Hook 管理器。
//!
//! 设计要点：
//! - `HOOKS` 保存「库路径 -> 符号名列表」，调用时先做快照，锁内不执行插件代码。
//! - `LIBS` 保存「库路径 -> 已加载库」，用 [`LibLease`] 在调用期间保活；
//!   卸载时通过引用计数 / 在途计数等待在途调用结束。
//! - 路径统一使用 [`Path`] / [`PathBuf`] 作为键，跨平台支持非 UTF-8 路径。
//! - 严格模式（fail-closed）：未注册任何 hook、加载途中被注销、加载失败、
//!   符号缺失都视为拒绝，绝不静默通过。
//! - 同一路径下的 hook 按注册顺序调用，遇到第一个非 0 返回值立即拒绝。
//! - 插件函数必须线程安全（同一库可能被并发调用），且不得 panic
//!   （跨 `extern "C"` 展开是未定义行为），并遵守
//!   [`CheckFn`] 的 ABI 与数据布局约定。
//! - `unregister_hook` 是快照语义：已开始的调用仍可能执行被注销的符号。

use libloading::{Library, Symbol};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// 调用结果。
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum HookResult {
    /// 全部 hook 通过。
    Ok,
    /// 该路径没有注册任何 hook。严格模式下视为拒绝（fail-closed）。
    NotRegistered(PathBuf),
    /// 动态库加载失败（路径错误、权限、依赖缺失等）。
    LoadFailed(String),
    /// 符号找不到（hook_name 写错、未导出、C++ name mangling 等）。
    SymbolNotFound(String),
    /// 某个 hook 返回非 0，拒绝。携带 hook_name 和返回值。
    Rejected { hook: String, code: i32 },
}

/// 卸载结果，区分“物理已卸载”和“逻辑已卸载但物理延后”。
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum UnloadResult {
    /// 物理卸载已完成：调用返回时库已 dlclose / FreeLibrary（或本来就没加载过）。
    Unloaded(usize),
    /// 逻辑卸载已完成（不再有新调用），但仍有在途调用（含插件内对自身的
    /// 阻塞卸载）持有库，物理卸载延后。
    Deferred(usize),
    /// 等待在途调用结束超时。逻辑卸载已完成，物理卸载延后。
    TimedOut(usize),
}

// hook_path -> 多个 hook_name。Vec 保持注册顺序、便于去重。
static HOOKS: OnceLock<Mutex<HashMap<PathBuf, Vec<String>>>> = OnceLock::new();
// hook_path -> 已加载库。调用期间由 LibLease 持有一份 Arc 保活。
static LIBS: OnceLock<Mutex<HashMap<PathBuf, Arc<LoadedLib>>>> = OnceLock::new();

fn hooks() -> &'static Mutex<HashMap<PathBuf, Vec<String>>> {
    HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn libs() -> &'static Mutex<HashMap<PathBuf, Arc<LoadedLib>>> {
    LIBS.get_or_init(|| Mutex::new(HashMap::new()))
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
    /// 当前线程正在执行的 hook 路径，用于检测插件内对自身的阻塞卸载。
    static ACTIVE_HOOK_PATHS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// 记录“当前线程正在执行某路径的 hook”，退出时移除（支持重入）。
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

/// 插件检查函数统一签名：不透明数据指针 -> i32（0=通过，非0=拒绝）。
///
/// 跨平台约定：插件必须导出 C ABI 符号（C 用 `extern "C"` + `__declspec(dllexport)`
/// / 默认可见；Rust 用 `#[unsafe(no_mangle)] pub extern "C"`）。
pub type CheckFn = unsafe extern "C" fn(*mut c_void) -> i32;

pub struct Hook;

impl Hook {
    /// 注册 hook。同一 (path, name) 幂等：重复注册不产生重复项。
    pub fn register_hook(hook_path: impl AsRef<Path>, hook_name: &str) -> HookResult {
        let key = hook_path.as_ref().to_path_buf();
        let mut map = lock(hooks());
        let entry = map.entry(key).or_default();
        if !entry.iter().any(|n| n == hook_name) {
            entry.push(hook_name.to_string());
        }
        HookResult::Ok
    }

    /// 注销单个 hook_name（不卸载库）。返回是否实际删除。
    pub fn unregister_hook(hook_path: impl AsRef<Path>, hook_name: &str) -> bool {
        let key = hook_path.as_ref();
        let mut map = lock(hooks());
        if let Some(names) = map.get_mut(key) {
            let before = names.len();
            names.retain(|n| n != hook_name);
            let removed = names.len() != before;
            if names.is_empty() {
                map.remove(key);
            }
            removed
        } else {
            false
        }
    }

    /// 泛型入口：取 &mut T 的地址转发。T 在调用期间由借用保证有效。
    pub fn invoke_hook<T>(hook_path: impl AsRef<Path>, data: &mut T) -> HookResult {
        // SAFETY: `data` 在本次调用期间有效；布局约定由调用方与插件共同保证。
        unsafe { Self::invoke_hook_raw(hook_path.as_ref(), data as *mut T as *mut c_void) }
    }

    /// 裸指针入口：调用方自行保证指针有效性与布局约定。
    ///
    /// # Safety
    ///
    /// - `data` 必须指向一个对该 ABI 约定有效的对象，且在本次调用期间保持有效；
    /// - `data` 的布局 / 对齐必须与注册的插件所期望的一致；
    /// - 插件函数不得 panic（跨 `extern "C"` 展开是 UB）。
    pub unsafe fn invoke_hook_raw(hook_path: &Path, data: *mut c_void) -> HookResult {
        // 1) 快照名字列表，锁立即释放，避免持锁调用外部代码。
        let names = Self::get_hooks(hook_path);
        if names.is_empty() {
            // 严格模式：没有 hook 意味着无法完成校验，拒绝而非放行。
            return HookResult::NotRegistered(hook_path.to_path_buf());
        }

        // 2) 取租约。持有期间库不会被物理卸载。
        //    `None` 表示加载途中该路径已被注销：严格模式下同样拒绝。
        let lease = match Self::acquire_lib(hook_path) {
            Ok(Some(l)) => l,
            Ok(None) => return HookResult::NotRegistered(hook_path.to_path_buf()),
            Err(e) => return HookResult::LoadFailed(e),
        };

        // 标记当前线程正在执行该路径，供插件内自卸载检测。
        let _active = ActiveGuard::enter(hook_path);

        // 3) 逐个调用。Symbol 借用 lease，作用域不越过本次循环迭代即可。
        for name in &names {
            let sym: Symbol<CheckFn> = match unsafe { lease.lib().get(name.as_bytes()) } {
                Ok(s) => s,
                Err(_) => return HookResult::SymbolNotFound(name.clone()),
            };
            // SAFETY: 指针有效性由调用方保证；插件侧按约定解释布局。
            let ret = unsafe { sym(data) };
            if ret != 0 {
                return HookResult::Rejected {
                    hook: name.clone(),
                    code: ret,
                };
            }
        }
        HookResult::Ok
    }

    /// 软卸载：不打断在途调用，库延后到最后一个租约释放才 drop。
    /// 返回被移除的 hook 数量。
    pub fn unload_hook(hook_path: impl AsRef<Path>) -> usize {
        let key = hook_path.as_ref();
        // 先删 HOOKS：新调用 get_hooks 返回空，直接 NotRegistered，不会再触发加载。
        let removed = {
            let mut map = lock(hooks());
            map.remove(key).map(|v| v.len()).unwrap_or(0)
        };
        // 再删 LIBS。若这是最后一个引用，Library 在此 drop（dlclose / FreeLibrary）；
        // 在途调用持有的租约让 drop 延后。
        lock(libs()).remove(key);
        removed
    }

    /// 硬卸载：先逻辑卸载（阻止新调用），再等待在途调用结束。
    /// 返回 UnloadResult 明确区分“物理已卸载”和“延后卸载”。
    pub fn unload_hook_blocking(hook_path: impl AsRef<Path>, timeout_ms: u64) -> UnloadResult {
        let key = hook_path.as_ref();

        // 1) 先删名字，阻止新调用。
        let removed = {
            let mut map = lock(hooks());
            map.remove(key).map(|v| v.len()).unwrap_or(0)
        };

        // 2) 取出 map 里那份 Arc。此后 map 不再持有该库。
        let entry = {
            let mut map = lock(libs());
            map.remove(key)
        };
        let entry = match entry {
            Some(a) => a,
            None => return UnloadResult::Unloaded(removed), // 本来就没加载
        };

        // 3) 插件在自己的回调里对同一路径做阻塞卸载：逻辑卸载已完成，
        //    但当前帧仍持有租约，物理卸载只能延后，直接返回 Deferred 避免自等超时。
        if is_active_on_current_thread(key) {
            return UnloadResult::Deferred(removed);
        }

        // 4) 等待在途调用归零。归零后不会再有新的在途调用：
        //    LIBS 中已无该路径，acquire_lib 缓存未命中时会双检 HOOKS 并取消。
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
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

        // 5) 等在途租约全部释放，使本线程成为唯一强引用，drop 即同步释放库。
        //    此时已无插件代码执行，其余 Arc 仅处于 drop 过程中，yield 即可。
        while Arc::strong_count(&entry) > 1 {
            if Instant::now() >= deadline {
                return UnloadResult::TimedOut(removed);
            }
            std::thread::yield_now();
        }
        drop(entry);
        UnloadResult::Unloaded(removed)
    }

    /// 获取或加载库，返回带在途计数的租约。
    ///
    /// 返回 `Ok(None)` 表示调用期间该路径已被注销：严格模式下调用方应拒绝本次调用。
    /// 这消除了“已拿到名字快照、卸载却已返回后仍重新加载并调用”的竞态，
    /// 使 [`Hook::unload_hook_blocking`] 的等待语义成立。
    ///
    /// 并发说明：`LibLease` 的构造与 `LIBS` 查询/插入都在 `LIBS` 锁内完成，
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

        // 插入前双检：LIBS 里是否已被别人插入；HOOKS 里是否仍注册着该路径。
        let mut map = lock(libs());
        if let Some(existing) = map.get(hook_path) {
            return Ok(Some(LibLease::new(Arc::clone(existing))));
        }
        // 双检 HOOKS：若卸载已发生，丢弃自己加载的库，取消本次调用。
        // 注意锁顺序：这里持 LIBS 锁去拿 HOOKS 锁。unload_hook /
        // unload_hook_blocking 都是先 HOOKS 后 LIBS 且不同时持有，不会成环。
        {
            let h = lock(hooks());
            if !h.contains_key(hook_path) {
                return Ok(None);
            }
        }
        let lease = LibLease::new(Arc::clone(&entry));
        map.insert(hook_path.to_path_buf(), entry);
        Ok(Some(lease))
    }

    fn get_hooks(hook_path: &Path) -> Vec<String> {
        lock(hooks()).get(hook_path).cloned().unwrap_or_default()
    }

    /// 诊断用：按路径排序列出已注册路径及 hook 列表。
    pub fn list_hooks() -> Vec<(PathBuf, Vec<String>)> {
        let mut list: Vec<(PathBuf, Vec<String>)> = lock(hooks())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_is_idempotent_and_ordered() {
        let path = "unit-test-register.so";
        assert_eq!(Hook::register_hook(path, "b"), HookResult::Ok);
        assert_eq!(Hook::register_hook(path, "a"), HookResult::Ok);
        assert_eq!(Hook::register_hook(path, "b"), HookResult::Ok);

        let found = Hook::list_hooks()
            .into_iter()
            .find(|(p, _)| p == Path::new(path))
            .map(|(_, v)| v);
        assert_eq!(found, Some(vec!["b".to_string(), "a".to_string()]));

        assert!(Hook::unregister_hook(path, "b"));
        assert!(!Hook::unregister_hook(path, "b"));
        assert_eq!(Hook::unload_hook(path), 1);
    }

    #[test]
    fn invoke_without_registration_is_rejected() {
        assert_eq!(
            Hook::invoke_hook::<u8>("unit-test-none.so", &mut 0),
            HookResult::NotRegistered(PathBuf::from("unit-test-none.so"))
        );
    }

    #[test]
    fn invoke_after_unregister_is_rejected() {
        let path = "unit-test-unregistered.so";
        assert_eq!(Hook::register_hook(path, "check"), HookResult::Ok);
        assert!(Hook::unregister_hook(path, "check"));
        assert_eq!(
            Hook::invoke_hook::<u8>(path, &mut 0),
            HookResult::NotRegistered(PathBuf::from(path))
        );
    }

    #[test]
    fn invoke_bad_path_reports_load_failure() {
        let path = "/nonexistent/unit-test-missing-12345.so";
        assert_eq!(Hook::register_hook(path, "check"), HookResult::Ok);
        let result = Hook::invoke_hook::<u8>(path, &mut 0);
        assert!(matches!(result, HookResult::LoadFailed(_)));
        Hook::unload_hook(path);
    }

    #[test]
    fn blocking_unload_of_never_loaded_path_is_unloaded() {
        let path = "unit-test-never-loaded.so";
        assert_eq!(
            Hook::unload_hook_blocking(path, 100),
            UnloadResult::Unloaded(0)
        );
    }
}
