# dynaminc_moudle

Rust 编写的**动态插件模块**框架：运行时加载动态库、按注册顺序执行校验 Hook、管理模块元数据与许可证策略，支持安全的软/硬卸载与目录扫描自动注册。

> 注：仓库名与导出符号中的 `moudles` 是有意保留的拼写约定（`moudles_author` / `moudles_version` / `moudles_license` / `moudles_description`）。

## 特性

- **动态加载**：基于 [`libloading`](https://crates.io/crates/libloading)，Linux / macOS / Windows 通用。
- **Hook 校验**：同一模块内多个校验函数按注册顺序执行，`0` 通过、非 `0` 拒绝并短路。
- **严格模式（fail-closed）**：未注册、加载中被卸载、加载失败、符号缺失一律拒绝，绝不静默放行。
- **模块识别**：必须导出作者 / 版本 / 许可证元数据，否则不算有效模块。
- **许可证策略**：按 Linux 内核口径判定 GPL 兼容性，非 GPL 模块标记为**污染（tainted）**；可开启严格模式拒绝私有模块。
- **安全卸载**：`LibLease` + 引用计数 + 在途计数 + `Condvar`，调用期间库不会被物理卸载。
- **目录扫描**：自动发现平台动态库、读取清单、校验符号并注册。
- **元数据宏**：Rust 插件一行宏导出作者、版本、许可证、描述。

## 目录结构

```
src/
├── hook.rs                  # 核心：注册 / 调用 / 卸载、库生命周期管理
├── discover.rs              # 目录扫描、模块识别、许可证策略与污染标记
├── macros.rs                # 插件元数据导出宏
├── load_dynaminc_moudles.rs # 读取 get_modules_version 的辅助函数
├── create_moudles.rs        # 预留
└── lib.rs
tests/
└── macros_without_description.rs
```

## 快速开始

```toml
# Cargo.toml
[dependencies]
dynaminc_moudle = { git = "https://github.com/sunyuze21/dynaminc_moudle.git" }
```

### 宿主端：扫描并调用

```rust
use dynaminc_moudle::discover::{auto_register_dir, set_strict_gpl};
use dynaminc_moudle::hook::{Hook, HookResult};

fn main() -> std::io::Result<()> {
    // 开启后拒绝安装非 GPL 模块
    set_strict_gpl(true);

    let report = auto_register_dir("./plugins")?;

    for m in &report.registered {
        println!(
            "{} v{} by {} [{}] {}",
            m.path.display(),
            m.meta.version,
            m.meta.author,
            m.meta.license,
            m.meta.description
        );

        let mut payload = 0u8; // 实际使用时替换为与插件约定一致的 repr(C) 结构
        match Hook::invoke_hook(&m.path, &mut payload) {
            HookResult::Ok => println!("通过"),
            HookResult::Rejected { hook, code } => eprintln!("{hook} 拒绝，code={code}"),
            other => eprintln!("调用异常: {other:?}"),
        }
    }

    for s in &report.skipped {
        eprintln!("跳过 {}: {}", s.path.display(), s.reason);
    }
    Ok(())
}
```

## 插件约定

### 1. 必需的模块元数据

只有同时导出以下三个符号的库才会被识别为模块（缺一即跳过）：

```c
const char *moudles_author(void);   // 作者
const char *moudles_version(void);  // 版本
const char *moudles_license(void);  // 许可证
```

可选描述（缺失不影响识别）：

```c
const char *moudles_description(void);
```

均返回静态、以 NUL 结尾的 C 字符串。

### 2. Hook 声明（二选一）

**推荐：清单函数（一个模块多个 hook）**

```c
const char *const *dynaminc_module_hooks(void); // NULL 结尾的字符串数组

int check_a(void *data);  // 0=通过，非0=拒绝
int check_b(void *data);

const char *const *dynaminc_module_hooks(void) {
    static const char *const hooks[] = { "check_a", "check_b", NULL };
    return hooks;
}
```

**简易：单 hook**

```c
int hook_check(void *data);
```

### 3. 完整 C 插件示例

```c
#include <stddef.h>

const char *moudles_author(void)  { return "Alice"; }
const char *moudles_version(void) { return "1.0.0"; }
const char *moudles_license(void) { return "GPL"; }
const char *moudles_description(void) { return "demo plugin"; }

int check_a(void *data) { (void)data; return 0; }
int check_b(void *data) { (void)data; return 0; }

const char *const *dynaminc_module_hooks(void) {
    static const char *const hooks[] = { "check_a", "check_b", NULL };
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
use std::ffi::c_void;

dynaminc_moudle::module_info! {
    author = "Alice",
    version = env!("CARGO_PKG_VERSION"),
    license = "GPL",
    description = "demo rust plugin",
}

#[unsafe(no_mangle)]
pub extern "C" fn hook_check(_data: *mut c_void) -> i32 {
    0
}
```

```toml
[lib]
crate-type = ["cdylib"]
```

宏集合：

| 宏 | 生成的导出函数 |
|----|----------------|
| `module_info!` | 一次生成全部四项 |
| `module_author!` | `moudles_author` |
| `module_version!` | `moudles_version` |
| `module_license!` | `moudles_license` |
| `module_description!` | `moudles_description` |

> 值必须是字符串字面量或能展开为字面量的宏（如 `env!`、`concat!`）。同一 crate 中 `#[no_mangle]` 符号不可重复，请勿混用 `module_info!` 与单项宏。

## 许可证策略与污染（taint）

GPL 兼容判定对齐 Linux 内核 `gpl_compatible[]`（忽略 ASCII 大小写）：

```
GPL
GPL v2
GPL and additional rights
Dual BSD/GPL
Dual MIT/GPL
Dual MPL/GPL
```

- 非 GPL（如 `Proprietary`、`MIT`、`LGPL`）在普通模式下**仍安装**，但会标记为污染；
- 严格模式下非 GPL 模块被**拒绝安装**，不注册、不污染；
- 污染是进程级全局状态，线程安全。

```rust
use dynaminc_moudle::discover::{
    clear_taint, is_gpl_compatible, is_tainted, set_strict_gpl, strict_gpl, tainted_modules,
};

set_strict_gpl(true);
assert!(strict_gpl());

is_gpl_compatible("GPL");          // true
is_gpl_compatible("Proprietary");  // false

is_tainted();          // 是否已被非 GPL 模块污染
tainted_modules();     // 导致污染的模块路径
clear_taint();         // 清除污染标记
```

## API 概览

### `hook` 模块

| API | 说明 |
|-----|------|
| `Hook::register_hook(path, name)` | 注册 hook（幂等，保持顺序） |
| `Hook::unregister_hook(path, name)` | 注销单个 hook（不卸载库） |
| `Hook::invoke_hook(path, &mut data)` | 安全入口，调用某模块全部 hook |
| `Hook::invoke_hook_raw(path, ptr)` | `unsafe` 裸指针入口 |
| `Hook::unload_hook(path)` | 软卸载，返回移除的 hook 数 |
| `Hook::unload_hook_blocking(path, timeout_ms)` | 硬卸载，等待在途调用 |
| `Hook::list_hooks()` / `Hook::list_loaded_libs()` | 诊断用 |

`HookResult`：`Ok` / `NotRegistered` / `LoadFailed` / `SymbolNotFound` / `Rejected`。

`UnloadResult`：`Unloaded` / `Deferred` / `TimedOut`。

### `discover` 模块

| API | 说明 |
|-----|------|
| `scan_dir(dir)` | 扫描当前平台动态库，返回绝对路径 |
| `discover_module(path)` | 识别模块（元数据齐全），不注册 |
| `discover_hooks(path)` | 只返回 hook 名（仍要求元数据） |
| `is_module(path)` | 是否为有效模块 |
| `install_module(path)` | 识别 + 许可证策略 + 注册 |
| `auto_register_dir(dir)` | 扫描目录并批量安装 |
| `is_gpl_compatible(license)` | GPL 兼容判定 |
| `set_strict_gpl` / `strict_gpl` | 严格模式开关 / 查询 |
| `is_tainted` / `tainted_modules` / `clear_taint` | 污染状态 |

数据结构：`ModuleMeta`、`DiscoveredModule`、`SkippedModule`、`ScanReport`。

## 跨平台

- 动态库扩展名使用标准库 `std::env::consts::DLL_EXTENSION` / `DLL_SUFFIX`：`so` / `dylib` / `dll`。
- 路径统一使用 `Path` / `PathBuf`，支持非 UTF-8 路径。
- 插件需以 C ABI 导出符号：
  - C：默认可见或 `__declspec(dllexport)`；
  - Rust：`#[unsafe(no_mangle)] pub extern "C"`。

## 安全与约束

- 插件函数必须**线程安全**（同一库可能被并发调用）。
- 插件**不得 panic**（跨 `extern "C"` 展开是未定义行为）。
- `*mut c_void` 数据布局由宿主与插件共同约定，建议使用 `#[repr(C)]` 结构并做版本校验。
- `unregister_hook` 是快照语义：已开始的调用仍可能执行被注销的符号。
- 严格/污染策略作用于模块识别与安装路径；直接 `Hook::register_hook` 不检查许可证。

## 开发与测试

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
```
