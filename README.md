# dynamic_module

Rust 编写的**动态插件模块**框架：运行时加载动态库、按“位置”动态挂载和调用校验 Hook、管理模块 id 与元数据、应用许可证策略，支持安全的软/硬卸载、目录扫描自动注册，以及真实插件集成测试覆盖。

> **命名说明**
>
> - 仓库目录仍叫 `dynaminc_moudle`，包名已更正为 `dynamic_module`。
> - 插件元数据符号沿用 `moudles_*` 拼写（`moudles_id` / `moudles_author` /
>   `moudles_version` / `moudles_license` / `moudles_description`）。
> - 模块通过 `get_all_hook` 上报「位置:函数」清单，没有旧清单兼容路径。

## 特性

- **动态加载**：基于 [`libloading`](https://crates.io/crates/libloading)，Linux / macOS / Windows 通用。
- **位置驱动**：宿主用 `Hook::register("位置")` 声明应用支持哪些扩展点；模块用 `get_all_hook` 上报「位置 -> 函数」，加载时自动取交集。注册与加载顺序无关：先加载后注册会追溯挂载，撤销位置或卸载模块会立即从 hook 表摘除。
- **模块命名空间**：hook 全名为 `<模块 id>::<函数名>`，不同模块提供同名函数也不会冲突。
- **Hook 校验**：同一位置的多个模块按注册顺序执行，`0` 通过、非 `0` 拒绝并短路；全部通过才算该位置通过。
- **位置参数**：hook 函数签名为 `int fn(const char *position, void *data)`，第一个参数是当前运行到的位置，第二个是宿主传入的数据。
- **路径即身份**：安装、卸载都会规范化路径（绝对路径 + 解析符号链接），相对路径与绝对路径不会变成两个模块。
- **fail-closed**：位置没有挂载 hook、加载中被卸载、加载失败、符号缺失一律拒绝，绝不静默放行。
- **安全卸载**：租约 + 引用计数 + 在途计数 + `Condvar`，调用期间库不会被物理卸载；`dlclose` / `FreeLibrary` 在全局锁之外执行，避免在锁内运行插件析构函数。
- **模块识别**：必须导出模块 id / 作者 / 版本 / 许可证元数据，否则不算有效模块。
- **许可证策略**：按 Linux 内核 taint 白名单判定；非白名单模块默认标记为**污染（tainted）**，严格策略下拒绝安装。支持进程级默认策略与单次调用策略。
- **模块生命周期**：`registered_modules`、`uninstall_module`、`uninstall_module_blocking`、`clear_taint_for`。
- **健壮扫描**：精确识别平台动态库与版本号后缀、跟随符号链接并去重、逐条错误隔离、清单长度上限。
- **元数据宏**：Rust 插件一行宏导出模块 id、作者、版本、许可证、描述；字段顺序任意。
- **错误类型化**：发现/安装错误是 `Error` 枚举，实现 `Display + std::error::Error`。

## 安装

```toml
[dependencies]
dynamic_module = { git = "https://github.com/sunyuze21/dynaminc_moudle.git" }
```

最低 Rust 版本：**1.85**（Edition 2024）。

## 快速开始

### 宿主端：声明位置、扫描并按位置调用

```rust
use dynamic_module::discover::{auto_register_dir_with_policy, LicensePolicy};
use dynamic_module::hook::{Hook, HookResult};

fn main() -> std::io::Result<()> {
    // 声明应用支持哪些位置。也可以在扫描/加载之后任意时刻注册；
    // 已加载模块中匹配的位置会被追溯挂载。
    Hook::register("demo.check");

    // 也可以用 auto_register_dir 走进程级默认策略。
    let report = auto_register_dir_with_policy("./plugins", LicensePolicy::StrictGpl)?;

    for module in &report.registered {
        println!(
            "{} (id={}) v{} by {} [{}] {}",
            module.path.display(),
            module.meta.id,
            module.meta.version,
            module.meta.author,
            module.meta.license,
            module.meta.description
        );
    }

    for (position, hooks) in Hook::list_hooks() {
        println!("位置 {position}: {hooks:?}");
    }

    // 应用按位置触发，框架按注册顺序调用该位置下所有模块的 hook。
    // 实际使用时替换为与插件约定一致的 repr(C) 结构。
    let mut payload = 0u8;
    match Hook::invoke("demo.check", &mut payload) {
        HookResult::Ok => println!("通过"),
        HookResult::Rejected { hook, code } => eprintln!("{hook} 拒绝，code={code}"),
        other => eprintln!("调用异常: {other}"),
    }

    for skipped in &report.skipped {
        eprintln!("跳过 {}: {}", skipped.path.display(), skipped.reason);
    }
    Ok(())
}
```

`auto_register_dir` 的简写版本：

```rust
let report = dynamic_module::discover::auto_register_dir("./plugins")?;
```

位置注册不要求发生在扫描之前：如果模块已经加载，`Hook::register` 会扫描已登记的
`get_all_hook` 声明并追溯挂载；`Hook::unregister` 会立即从 hook 表摘除该位置。
模块卸载则会同时删除其声明与 hook，之后重新注册同名位置也不会复活。

### 完整可运行示例

仓库内提供宿主与插件示例：

```bash
# 1. 构建示例插件
cargo build --manifest-path examples/plugin/Cargo.toml

# 2. 放入插件目录（按平台复制对应文件）
mkdir -p plugins
cp examples/plugin/target/debug/libdemo_plugin.so plugins/       # Linux
cp examples/plugin/target/debug/libdemo_plugin.dylib plugins/    # macOS
cp examples/plugin/target/debug/demo_plugin.dll plugins/         # Windows

# 3. 运行宿主
cargo run --example host -- plugins
cargo run --example host -- plugins --strict
```

## 插件约定

### 1. 必需的模块元数据

只有同时导出以下四个符号的库才会被识别为模块（缺一即跳过）：

```c
const char *moudles_id(void);       // 模块 id
const char *moudles_author(void);   // 作者
const char *moudles_version(void);  // 版本
const char *moudles_license(void);  // 许可证
```

可选描述（缺失不影响识别）：

```c
const char *moudles_description(void);
```

均返回静态、以 NUL 结尾的 C 字符串。

模块 id 的规则：

- 非空，最长 128 字节；
- 只允许 ASCII 字母、数字、`_`、`-`、`.`；
- 必须以字母或数字开头；
- 同一个宿主进程内应全局唯一，用作 hook 全名的命名空间。

### 2. Hook 声明

模块必须导出 `get_all_hook`，返回 NULL 结尾的字符串数组。每个元素是
`"位置:函数名"`：

```c
#include <stddef.h>

const char *const *get_all_hook(void);

int check_a(const char *position, void *data);  // 0=通过，非0=拒绝
int check_b(const char *position, void *data);

const char *const *get_all_hook(void) {
    static const char *const hooks[] = {
        "auth.check:check_a",
        "request.filter:check_b",
        NULL
    };
    return hooks;
}
```

- **位置**：应用预先定义的扩展点，例如 `"auth.check"`。宿主用
  `Hook::register("auth.check")` 声明支持；模块加载时只挂载双方都认可的位置。
  注册可以在加载前或加载后任意时刻进行，已加载模块会被追溯挂载。
- **函数名**：模块导出的 C ABI 符号。
- **hook 全名**：框架内部注册为 `<模块 id>::<函数名>`，例如
  `"demo.plugin::check_a"`，避免不同模块同名函数冲突。
- **调用顺序**：同一位置下按模块注册顺序依次调用，全部返回 `0` 才算通过；
  遇到第一个非 `0` 立即拒绝。

Hook 函数签名：

```c
int check_a(const char *position, void *data);
```

第一个参数是当前运行到的位置（NUL 结尾字符串），第二个参数是宿主传入的数据指针。
位置参数让同一个函数可以服务多个位置；数据布局由宿主与插件共同约定。

### 3. 完整 C 插件示例

```c
#include <stddef.h>

const char *moudles_id(void)      { return "demo.plugin"; }
const char *moudles_author(void)  { return "Alice"; }
const char *moudles_version(void) { return "1.0.0"; }
const char *moudles_license(void) { return "GPL"; }
const char *moudles_description(void) { return "demo plugin"; }

int check_a(const char *position, void *data) {
    (void)position; (void)data;
    return 0;
}

int check_b(const char *position, void *data) {
    (void)position; (void)data;
    return 0;
}

const char *const *get_all_hook(void) {
    static const char *const hooks[] = {
        "auth.check:check_a",
        "request.filter:check_b",
        NULL
    };
    return hooks;
}
```

编译为动态库：

```bash
# Linux
cc -shared -fPIC -O2 -o libdemo.so demo.c
# macOS
cc -shared -fPIC -O2 -o libdemo.dylib demo.c
# Windows (MSVC)
cl /LD demo.c /Fe:demo.dll
```

### 4. Rust 插件（使用元数据宏）

```rust
use std::ffi::{c_char, c_void};

dynamic_module::module_info! {
    id = "demo.plugin",
    version = env!("CARGO_PKG_VERSION"),
    author = "Alice",
    description = "demo rust plugin",
    license = "GPL",
}

#[unsafe(no_mangle)]
pub extern "C" fn check_a(_position: *const c_char, _data: *mut c_void) -> i32 {
    0
}

struct HookList([*const c_char; 3]);
// SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
unsafe impl Sync for HookList {}

static HOOKS: HookList = HookList([
    b"auth.check:check_a\0".as_ptr().cast(),
    b"request.filter:check_b\0".as_ptr().cast(),
    std::ptr::null(),
]);

#[unsafe(no_mangle)]
pub extern "C" fn get_all_hook() -> *const *const c_char {
    HOOKS.0.as_ptr()
}
```

```toml
[lib]
crate-type = ["cdylib"]
```

宏集合：

| 宏 | 生成的导出函数 |
|----|----------------|
| `module_info!` | 一次生成全部五个（`id` / 作者 / 版本 / 许可证 / 描述；字段顺序任意，`description` 可省略） |
| `module_id!` | `moudles_id` |
| `module_author!` | `moudles_author` |
| `module_version!` | `moudles_version` |
| `module_license!` | `moudles_license` |
| `module_description!` | `moudles_description` |

> 值必须是字符串字面量或能展开为字面量的宏（如 `env!`、`concat!`）。同一 crate 中
> `#[no_mangle]` 符号不可重复，请勿混用 `module_info!` 与单项宏。

## 位置与命名

hook 以“位置”为组织单位，而不是以模块路径为调用入口：

```rust
use dynamic_module::hook::Hook;

// 宿主声明应用支持的位置。注册顺序不受模块加载顺序限制。
Hook::register("auth.check");

// 模块加载后，hook 注册为 "<模块 id>::<函数名>"。
let hooks = Hook::list_hooks();
// [("auth.check", ["demo.plugin::check_a", ...])]

// 应用按位置触发，框架按注册顺序调用该位置下所有模块。
let _ = Hook::invoke("auth.check", &mut 0u8);

// 撤销位置：立即从 hook 表移除该位置下的 hook（模块声明保留）。
Hook::unregister("auth.check");

// 再次注册：已加载模块中匹配的位置会立即恢复。
Hook::register("auth.check");
```

加载 / 卸载与位置注册的同步规则：

- `install_module` / `auto_register_dir` 登记模块的完整 `get_all_hook` 声明，并挂载当前支持的位置。
- `Hook::register(position)` 在任意时刻调用，都会扫描已登记模块，追溯挂载匹配的 hook。
- `Hook::unregister(position)` 撤销支持，并立即从 hook 表移除该位置。
- `uninstall_module` / `Hook::unload_hook` 删除模块声明、hook 表条目和库引用；之后重新注册位置不会复活。
- `Hook::clear_supported_positions` 清空支持位置并同步清空 hook 表，但保留模块声明。

模块路径仍然是安装 / 卸载的身份：`install_module` 与 `uninstall_module` 都会
规范化路径（绝对路径 + 解析符号链接），相对路径与绝对路径不会变成两个模块。
这也让插件内部对自身执行 `unload_hook_blocking` 的自卸载检测不受路径写法影响。

> 规范化需要一次文件系统 `canonicalize`。高频安装 / 卸载时可复用
> `DiscoveredModule::path`（已经是规范化路径）。

## 许可证策略与污染（taint）

兼容判定对齐 Linux 内核 `gpl_compatible[]`（忽略 ASCII 大小写），即以下许可证不会污染：

```
GPL
GPL v2
GPL and additional rights
Dual BSD/GPL
Dual MIT/GPL
Dual MPL/GPL
```

注意：这是**内核 taint 白名单**，不是 FSF 意义上的“GPL 兼容”。例如 MIT、BSD 在 FSF
口径下与 GPL 兼容，但不在此列表中，因此会被标记为污染。

```rust
use dynamic_module::discover::{
    LicensePolicy, clear_taint, clear_taint_for, install_module_with_policy,
    is_kernel_gpl_compatible, is_tainted, tainted_modules,
};

is_kernel_gpl_compatible("GPL");          // true
is_kernel_gpl_compatible("Proprietary");  // false
is_kernel_gpl_compatible("MIT");          // false（不在内核白名单）

// 非白名单模块：Permissive 安装并污染；StrictGpl 拒绝安装。
install_module_with_policy("./plugins/libx.so", LicensePolicy::Permissive)?;
install_module_with_policy("./plugins/liby.so", LicensePolicy::StrictGpl)?;

is_tainted();
tainted_modules();
clear_taint_for("./plugins/libx.so"); // 清除单个模块
clear_taint();                        // 清除全部
```

进程级默认策略：

```rust
use dynamic_module::discover::{current_policy, set_strict_gpl, strict_gpl};

set_strict_gpl(true);
assert!(strict_gpl());
assert_eq!(current_policy(), dynamic_module::discover::LicensePolicy::StrictGpl);

// 只影响之后调用 install_module / auto_register_dir 的代码。
let report = dynamic_module::discover::auto_register_dir("./plugins")?;
```

需要避免全局状态干扰时，优先使用带 `_with_policy` 的 API，显式传入策略。

## 模块生命周期

```rust
use dynamic_module::discover::{
    registered_modules, uninstall_module, uninstall_module_blocking,
};

let modules = registered_modules();
for module in &modules {
    println!(
        "{} (id={}) {}",
        module.path.display(),
        module.meta.id,
        module.meta.version
    );

    // 软卸载：不等待在途调用，返回移除的 hook 数。
    uninstall_module(&module.path);

    // 或硬卸载：等待在途调用结束。
    // uninstall_module_blocking(&module.path, 5_000);
}
```

`uninstall_module` / `uninstall_module_blocking` 会同时移除 hook、模块声明、模块登记表项
和该路径的污染标记。直接调用 `Hook::unload_hook` 会移除 hook 与模块声明，但不会清理
`discover` 的模块登记表与 taint。

## API 概览

### `hook` 模块

| API | 说明 |
|-----|------|
| `Hook::register(position)` | 声明应用支持的位置；已加载模块会追溯挂载（幂等） |
| `Hook::unregister(position)` | 撤销位置声明并立即从 hook 表移除该位置 |
| `Hook::supported_positions()` | 当前支持的位置 |
| `Hook::clear_supported_positions()` | 清空支持位置并同步清空 hook 表（保留模块声明） |
| `Hook::invoke(position, &mut data)` | 安全入口，按位置调用所有模块的 hook |
| `Hook::invoke_raw(position, ptr)` | `unsafe` 裸指针入口 |
| `Hook::unload_hook(path)` | 软卸载该模块的全部 hook 与声明，返回移除数 |
| `Hook::unload_hook_blocking(path, timeout_ms)` | 硬卸载，等待在途调用 |
| `Hook::list_hooks()` / `Hook::list_loaded_libs()` | 诊断用 |

`HookResult`：`Ok` / `NotRegistered` / `LoadFailed` / `SymbolNotFound` / `Rejected` /
`InvalidPosition`，实现 `Display`。

`UnloadResult`：`Unloaded` / `Deferred` / `TimedOut`，实现 `Display`。

### `discover` 模块

| API | 说明 |
|-----|------|
| `scan_dir(dir)` | 扫描当前平台动态库，返回规范化绝对路径 |
| `scan_dir_detailed(dir)` | 同上，并返回扫描阶段跳过的条目 |
| `discover_module(path)` | 识别模块（id / 元数据齐全，读取 `get_all_hook`），不注册 |
| `discover_hooks(path)` | 只返回 `HookDecl`（位置 + 函数），仍要求元数据 |
| `is_module(path)` | 是否为有效模块 |
| `install_module(path)` | 识别 + 默认策略 + 自动挂载支持的位置 |
| `install_module_with_policy(path, policy)` | 识别 + 指定策略 + 自动挂载支持的位置 |
| `auto_register_dir(dir)` | 扫描目录并按默认策略批量安装 |
| `auto_register_dir_with_policy(dir, policy)` | 扫描目录并按指定策略批量安装 |
| `registered_modules()` | 当前已安装模块（按路径排序） |
| `uninstall_module(path)` | 软卸载并清理 hook / 声明 / 登记表 / taint |
| `uninstall_module_blocking(path, timeout_ms)` | 硬卸载并清理 hook / 声明 / 登记表 / taint |
| `is_kernel_gpl_compatible(license)` | 内核 taint 白名单判定 |
| `set_strict_gpl` / `strict_gpl` / `current_policy` | 进程级默认策略 |
| `is_tainted` / `tainted_modules` | 污染状态 |
| `clear_taint` / `clear_taint_for` | 清除污染标记 |

数据结构：`ModuleMeta`（`id` / `kernel_gpl_compatible` 字段）、`DiscoveredModule`
（`hooks: Vec<HookDecl>`）、`HookDecl`（`position` / `function`）、`SkippedModule`、
`ScanReport`、`LicensePolicy`。

错误类型：`dynamic_module::Error`（`discover` 的 `Result<_, Error>`），包含
`InvalidModuleId`、`InvalidHookName`、`HookSymbolNotFound`、`PolicyRejected` 等。

## 跨平台与最低版本

- 动态库扩展名使用标准库 `std::env::consts::DLL_EXTENSION` / `DLL_SUFFIX`：
  `so` / `dylib` / `dll`。
- 版本化 Unix 库 `libfoo.so.1` / `libfoo.so.1.2.3` 会被识别；`foo.so.txt` 不会。
- 路径统一使用 `Path` / `PathBuf`，模块路径键支持非 UTF-8。
- 插件需以 C ABI 导出符号：
  - C：默认可见或 `__declspec(dllexport)`；
  - Rust：`#[unsafe(no_mangle)] pub extern "C"`。
- 最低 Rust 1.85（Edition 2024）。

## 安全与约束

- 插件以**同进程、完整权限**运行；扫描目录会对其中每个动态库执行 `dlopen`，
  因而会运行插件的构造/析构函数。**请只扫描可信目录，本框架不是沙箱。**
- `discover_module` / 目录扫描会在读取元数据后 `dlclose`；首次调用 hook 时会重新
  加载。插件静态状态会在“识别”和“调用”之间重新初始化，不要依赖跨阶段的全局状态。
- 许可证策略读取插件“自报”的许可证字符串，只能用于策略提示，不能作为安全边界。
- 插件函数必须**线程安全**（同一库可能被并发调用）。
- Rust 1.81+ 中，跨 `extern "C"` 的 panic 会 abort（旧版本为 UB）；插件仍不得 panic。
- `*mut c_void` 数据布局由宿主与插件共同约定，建议使用 `#[repr(C)]` 结构并做版本校验。
- `Hook::unregister` / 模块卸载是快照语义：已开始的调用仍可能执行已摘除的符号。
- 严格/污染策略作用于模块识别与安装路径；`Hook::register` 只声明位置，不检查许可证。
- 全局策略、污染标记、支持位置与 hook 注册表都是进程级状态；多宿主 / 并行测试请自行串行化。

## 开发与测试

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo doc --no-deps
cargo package --allow-dirty --no-verify
```

测试包含真实动态库端到端用例：`tests/integration.rs` 会按需构建
`tests/fixtures/*` 下的 Rust `cdylib` 插件，覆盖发现、位置过滤、同位置多模块顺序调用、
位置参数传递、拒绝码、路径规范化、在途硬卸载、GPL 污染/严格策略、扫描过滤与
符号链接去重等。CI 在 Ubuntu / macOS / Windows 三平台运行上述检查。

## 许可证

GPL-2.0-only，见 [LICENSE](LICENSE)。
