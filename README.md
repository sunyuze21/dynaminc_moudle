# dynamic_module

一个用 Rust 写的动态插件模块加载框架。程序运行时可以扫描目录、加载动态库作为插件，把插件里的 hook 挂到宿主预先定义好的“位置”上调用，同时处理模块元数据、许可证检查和卸载。

> 当前是 0.3.0 的新 ABI，不兼容 0.2.x 的 `int (*hook)(...)` 返回约定。
> 仓库目录还叫 `dynaminc_moudle`，包名是 `dynamic_module`。插件元数据符号沿用
> `moudles_*` 拼写（`moudles_id` / `moudles_author` / `moudles_version` /
> `moudles_license` / `moudles_description`）。模块通过 `get_all_hook` 上报
> 「位置:函数」清单。

## 功能

- 基于 [`libloading`](https://crates.io/crates/libloading) 加载动态库，支持 Linux、macOS 和 Windows。
- 宿主用 `Hook::register` 声明扩展点位置，插件用 `get_all_hook` 上报「位置 -> 函数」，加载时取交集。注册和加载的顺序没有要求；如果模块先加载，后注册的位置会按模块安装顺序补挂上去。
- hook 全名是 `<模块 id>::<函数名>`。模块 id 在进程内唯一，不同路径的模块用同一个 id 会被拒绝。
- hook 返回 `Pass` / `Fail` / `Fatal`、诊断码 `code` 和一段字节数据。Pass 和 Fail 都会跑完该位置下的所有 hook，具体怎么处理由调用方决定；Fatal 会立刻停下后面的 hook。
- 每次调用的结果会按 hook 全名收进 `HashMap`，同时保留实际调用顺序。
- 插件返回的数据只需要在 hook 返回前有效，框架会立即复制成自己的 `Vec<u8>`。
- 路径就是模块身份。安装和卸载前都会规范化路径：转绝对路径、解析符号链接，文件被删后也会继续解析已经存在的父目录。
- 调用期间有租约、在途计数和 `Condvar` 保护，动态库不会被卸载；`dlclose` / `FreeLibrary` 在全局锁之外执行。阻塞卸载会等在途调用结束。
- 许可证检查按 Linux 内核 taint 白名单判断。不在白名单里的模块默认标为污染，严格策略下拒绝安装；白名单模块重新安装时会清掉该路径之前的污染标记。
- 目录扫描会识别平台动态库和版本号后缀，跟随符号链接去重，单个条目出错不影响其他条目。
- 提供 `module_info!` 等宏，一行导出模块元数据。
- 发现和安装阶段的错误是 `Error` 枚举，实现了 `Display` 和 `std::error::Error`。

## 安装

```toml
[dependencies]
dynamic_module = { git = "https://github.com/sunyuze21/dynaminc_moudle.git" }
```

最低 Rust 版本：1.85（Edition 2024）。

## 快速开始

### 宿主：声明位置、扫描并调用

```rust
use dynamic_module::discover::{auto_register_dir_with_policy, LicensePolicy};
use dynamic_module::hook::{Hook, HookResult};

fn main() -> std::io::Result<()> {
    // 声明应用支持的位置。扫描之后再注册也可以，
    // 已加载模块里匹配的位置会按安装顺序补挂。
    Hook::register("demo.check");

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

    let mut payload = 0u8;
    match Hook::invoke("demo.check", &mut payload) {
        HookResult::Finished(report) => {
            // 所有 hook 都调用完了，里面可能有 Pass 也可能有 Fail。
            for (hook, output) in report.iter_in_order() {
                println!(
                    "{hook}: {:?}, code={}, data={:?}",
                    output.status, output.code, output.data
                );
            }
            if report.has_failure() {
                eprintln!("至少一个 hook 返回 Fail，是否接受由调用方决定");
            } else {
                println!("全部通过");
            }

            if let Some(data) = report.data("demo.plugin::check_a") {
                println!("check_a 返回数据: {data:?}");
            }
        }
        HookResult::Fatal(report) => {
            // 有 hook 返回 Fatal，后面的 hook 没有执行。
            eprintln!(
                "在 {} 处终止，code={}",
                report.fatal_hook.as_deref().unwrap_or("<unknown>"),
                report
                    .fatal_hook
                    .as_deref()
                    .and_then(|name| report.output(name))
                    .map(|output| output.code)
                    .unwrap_or(0)
            );
        }
        other => eprintln!("调用异常: {other}"),
    }

    Ok(())
}
```

不想每次传策略的话，可以用 `auto_register_dir` 走进程级默认策略：

```rust
let report = dynamic_module::discover::auto_register_dir("./plugins")?;
```

位置注册不要求在扫描之前进行。模块已经加载时，`Hook::register` 会按安装顺序补挂；`Hook::unregister` 会把它从 hook 表里摘掉。模块卸载后，它的声明和 hook 都没了，之后重新注册同名位置也不会恢复。

## 插件约定

### 1. 模块元数据

一个动态库必须同时导出下面四个符号才算模块，缺一个就会被跳过：

```c
const char *moudles_id(void);       // 模块 id
const char *moudles_author(void);   // 作者
const char *moudles_version(void);  // 版本
const char *moudles_license(void);  // 许可证
```

描述是可选的：

```c
const char *moudles_description(void);
```

这些函数都返回静态的、以 NUL 结尾的 C 字符串。

模块 id 的要求：

- 非空，最多 128 字节；
- 只能包含 ASCII 字母、数字、`_`、`-`、`.`；
- 必须以字母或数字开头；
- 同一进程内不能重复，不同路径用相同 id 时后安装的那个返回 `Error::DuplicateModuleId`。

### 2. Hook 声明

模块还要导出 `get_all_hook`，返回一个以 NULL 结尾的字符串数组，每项是 `"位置:函数名"`：

```c
#include <stddef.h>
#include "dynamic_module.h"

const char *const *get_all_hook(void);

dynamic_module_hook_return_t check_a(const char *position, void *data);
dynamic_module_hook_return_t check_b(const char *position, void *data);
```

- 位置：应用定义的扩展点，比如 `"auth.check"`。宿主用 `Hook::register("auth.check")` 声明后，模块里对应位置才会被挂载。
- 函数名：模块导出的 C ABI 符号，签名要符合下面的新 Hook ABI。
- hook 全名：`<模块 id>::<函数名>`，例如 `"demo.plugin::check_a"`。
- 调用顺序：同一个位置按模块安装顺序调用；同一个模块内的多个 hook 按清单里的顺序。
- 返回值含义：
  - `Pass`：记下结果，继续调后面的 hook；
  - `Fail`：记下结果，也继续，不短路，整体是否接受由调用方决定；
  - `Fatal`：记下结果，马上停掉后面的 hook 并返回。

### 3. Hook 返回值 ABI

完整定义在 [include/dynamic_module.h](include/dynamic_module.h)：

```c
typedef enum {
    DYNAMIC_MODULE_HOOK_PASS  = 0,
    DYNAMIC_MODULE_HOOK_FAIL  = 1,
    DYNAMIC_MODULE_HOOK_FATAL = 2
} dynamic_module_hook_status_t;

typedef struct {
    int32_t status;          // 0=Pass, 1=Fail, 2=Fatal
    int32_t code;            // 模块自定义诊断码，框架不据此改变控制流
    const uint8_t *data;     // 只需在 hook 返回前有效
    size_t data_len;
} dynamic_module_hook_return_t;

typedef dynamic_module_hook_return_t (*dynamic_module_hook_fn)(
    const char *position,
    void *data
);
```

返回值规则：

- `data_len == 0` 表示没有数据，`data` 可以是 `NULL`；
- `data_len > 0` 时 `data` 必须非空，并且指向 `data_len` 个可读字节；
- hook 返回后数据会立即被复制，插件可以复用或释放原缓冲区；
- 单次返回数据最多 `MAX_RETURN_DATA_LEN`（16 MiB）；
- `status` 非法、空数据指针或数据超限会返回 `HookResult::InvalidReturn`，后面的 hook 不再调用。

### 4. C 插件示例

```c
#include <stddef.h>
#include <stdint.h>
#include "dynamic_module.h"

const char *moudles_id(void)      { return "demo.plugin"; }
const char *moudles_author(void)  { return "Alice"; }
const char *moudles_version(void) { return "1.0.0"; }
const char *moudles_license(void) { return "GPL"; }
const char *moudles_description(void) { return "demo plugin"; }

dynamic_module_hook_return_t check_a(const char *position, void *data) {
    (void)position; (void)data;
    return (dynamic_module_hook_return_t){
        .status = DYNAMIC_MODULE_HOOK_PASS,
        .code = 0,
        .data = (const uint8_t *)"check-a-ok",
        .data_len = 10,
    };
}

dynamic_module_hook_return_t check_b(const char *position, void *data) {
    (void)position; (void)data;
    return (dynamic_module_hook_return_t){
        .status = DYNAMIC_MODULE_HOOK_FAIL,
        .code = 7,
        .data = (const uint8_t *)"policy-failed",
        .data_len = 13,
    };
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

编译成动态库：

```bash
# Linux
cc -shared -fPIC -O2 -Iinclude -o libdemo.so demo.c
# macOS
cc -shared -fPIC -O2 -Iinclude -o libdemo.dylib demo.c
# Windows (MSVC)
cl /LD /Iinclude demo.c /Fe:demo.dll
```

### 5. Rust 插件

```rust
use std::ffi::{c_char, c_void};
use dynamic_module::hook::HookReturnAbi;

dynamic_module::module_info! {
    id = "demo.plugin",
    version = env!("CARGO_PKG_VERSION"),
    author = "Alice",
    description = "demo rust plugin",
    license = "GPL",
}

#[unsafe(no_mangle)]
pub extern "C" fn check_a(_position: *const c_char, _data: *mut c_void) -> HookReturnAbi {
    static DATA: &[u8] = b"check-a-ok";
    HookReturnAbi {
        status: 0,
        code: 0,
        data: DATA.as_ptr(),
        data_len: DATA.len(),
    }
}

struct HookList([*const c_char; 2]);
// SAFETY: 所有指针都指向静态字节串，数组在进程生命周期内只读。
unsafe impl Sync for HookList {}

static HOOKS: HookList = HookList([
    b"auth.check:check_a\0".as_ptr().cast(),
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

可用的宏：

| 宏 | 导出函数 |
|----|----------|
| `module_info!` | 一次生成全部五个：id、作者、版本、许可证、描述（字段顺序任意，`description` 可省略） |
| `module_id!` | `moudles_id` |
| `module_author!` | `moudles_author` |
| `module_version!` | `moudles_version` |
| `module_license!` | `moudles_license` |
| `module_description!` | `moudles_description` |

宏的值必须是字符串字面量，或者能展开成字面量的宏（比如 `env!`、`concat!`）。同一个 crate 里 `#[no_mangle]` 符号不能重复，所以别把 `module_info!` 和单项宏混着用。

## 返回值与数据

`Hook::invoke` / `Hook::invoke_raw` 返回 `HookResult`：

```rust
pub enum HookResult {
    /// 所有 hook 都调用了，可能包含 Pass 或 Fail，由调用方决定是否接受
    Finished(HookReport),
    /// 某个 hook 返回 Fatal，后面的 hook 没有调用
    Fatal(HookReport),
    NotRegistered(String),
    LoadFailed(String),
    SymbolNotFound(String),
    InvalidPosition(String),
    InvalidReturn { hook: String, message: String },
}
```

`HookReport` 和 `HookOutput`：

```rust
pub struct HookReport {
    /// key = "<模块 id>::<函数名>"
    pub outputs: HashMap<String, HookOutput>,
    /// 实际调用顺序
    pub order: Vec<String>,
    /// 只有 Fatal 时才有值，记录触发终止的 hook
    pub fatal_hook: Option<String>,
}

pub struct HookOutput {
    pub status: HookStatus, // Pass / Fail / Fatal
    pub code: i32,
    pub data: Vec<u8>,
}
```

`HookReport` 的几个方法：

- `output(hook_name)`：按 hook 全名取 `HookOutput`；
- `data(hook_name)`：按 hook 全名取数据；
- `iter_in_order()`：按实际调用顺序遍历；
- `has_failure()`：是否有 hook 返回了 `Fail` 或 `Fatal`。

举几个例子：

| 调用过程 | 结果 |
|----------|------|
| A=Pass, B=Pass | `Finished`，哈希表里有 A、B，顺序 `[A, B]` |
| A=Fail, B=Pass | `Finished`，两个 hook 都调用了，调用方能看到 A 失败 |
| A=Fail, B=Fatal, C=Pass | `Fatal`，只调用了 A、B，C 没执行 |
| 加载失败 / 符号缺失 / 返回值非法 | 返回对应错误，后面的 hook 不执行 |

注意 `Finished` 只表示所有 hook 都执行完了，不代表整体通过；框架不会替调用方把 `Fail` 自动当成拒绝。

## 位置与命名

hook 按“位置”组织，不按模块路径调用：

```rust
use dynamic_module::hook::Hook;

// 宿主声明支持的位置，顺序和模块加载顺序无关
Hook::register("auth.check");

// 模块加载后，hook 注册为 "<模块 id>::<函数名>"
let hooks = Hook::list_hooks();
// [("auth.check", ["demo.plugin::check_a", ...])]

// 撤销位置：立即从 hook 表移除该位置下的 hook，模块声明保留
Hook::unregister("auth.check");

// 再注册：已加载模块里匹配的位置会恢复，顺序还是模块安装顺序
Hook::register("auth.check");
```

加载、卸载和位置注册之间的同步规则：

- `install_module` / `auto_register_dir` 会记录模块完整的 `get_all_hook` 声明，并挂载当前支持的位置。
- `Hook::register(position)` 随时都能调用，会扫描已登记模块并按安装顺序补挂。
- `Hook::unregister(position)` 撤销位置，同时从 hook 表移除。
- `uninstall_module` / `Hook::unload_hook` 会删掉模块声明、hook 表条目和库引用，之后再注册同名位置也不会恢复。
- `Hook::clear_supported_positions` 清空支持位置和 hook 表，但保留模块声明。
- 支持位置、hook 表和模块声明在同一把锁下更新；安装/卸载时 hook 表、模块登记表和 taint 也由生命周期锁一起更新。

模块路径就是安装和卸载时的身份，两边都会先规范化路径。目标文件删掉后，框架仍会解析已存在父目录里的符号链接再把剩余路径拼回去。对于已经从文件系统上看不出来的符号链接别名，卸载时直接传 `DiscoveredModule::path` 比较稳妥。

## 许可证与污染标记

兼容列表和 Linux 内核的 `gpl_compatible[]` 一致（忽略 ASCII 大小写），下面这些许可证不会污染：

```
GPL
GPL v2
GPL and additional rights
Dual BSD/GPL
Dual MIT/GPL
Dual MPL/GPL
```

这是内核 taint 白名单，不是 FSF 口径的“GPL 兼容”。比如 MIT、BSD 在 FSF 看来和 GPL 兼容，但不在这里面，会被标成污染。

```rust
use dynamic_module::discover::{
    LicensePolicy, clear_taint, clear_taint_for, install_module_with_policy,
    is_kernel_gpl_compatible, is_tainted, tainted_modules,
};

is_kernel_gpl_compatible("GPL");          // true
is_kernel_gpl_compatible("Proprietary");  // false
is_kernel_gpl_compatible("MIT");          // false（不在内核白名单）

// 非白名单模块：Permissive 安装并标记污染；StrictGpl 拒绝安装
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

// 只影响之后调用 install_module / auto_register_dir 的代码
let report = dynamic_module::discover::auto_register_dir("./plugins")?;
```

同一路径换成白名单模块重新安装时，之前的 taint 会自动清掉。不想受全局状态影响的话，用带 `_with_policy` 的接口显式传策略。

## 卸载模块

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

    // 软卸载：不等在途调用，返回移除的 hook 数
    uninstall_module(&module.path);

    // 或者硬卸载：等在途调用结束
    // uninstall_module_blocking(&module.path, 5_000);
}
```

`uninstall_module` / `uninstall_module_blocking` 会同时清掉 hook、模块声明、登记表项和污染标记。直接调 `Hook::unload_hook` 只会移除 hook 和模块声明，不会动 `discover` 里的登记表和 taint。

## API 列表

### `hook`

| API | 说明 |
|-----|------|
| `Hook::register(position)` | 声明位置，已加载模块按安装顺序补挂（幂等） |
| `Hook::unregister(position)` | 撤销位置并从 hook 表移除 |
| `Hook::supported_positions()` | 当前支持的位置 |
| `Hook::clear_supported_positions()` | 清空位置和 hook 表，保留模块声明 |
| `Hook::invoke(position, &mut data)` | 安全入口，返回 `HookResult` |
| `Hook::invoke_raw(position, ptr)` | `unsafe` 裸指针入口 |
| `Hook::unload_hook(path)` | 软卸载该模块的 hook 和声明，返回移除数 |
| `Hook::unload_hook_blocking(path, timeout_ms)` | 硬卸载，等待在途调用 |
| `Hook::list_hooks()` / `Hook::list_loaded_libs()` | 诊断用 |

相关的类型和常量：`HookDecl`、`HookStatus`、`HookReturnAbi`、`HookOutput`、`HookReport`、`HookResult`、`UnloadResult`、`HookFn`、`MAX_RETURN_DATA_LEN`。

### `discover`

| API | 说明 |
|-----|------|
| `scan_dir(dir)` | 扫描当前平台的动态库，返回规范化绝对路径 |
| `scan_dir_detailed(dir)` | 同上，另外返回被跳过的条目 |
| `discover_module(path)` | 识别模块并读取元数据和 `get_all_hook`，不注册 |
| `discover_hooks(path)` | 只返回 `HookDecl`，同样要求元数据齐全 |
| `is_module(path)` | 判断是否是有效模块 |
| `install_module(path)` | 识别 + 默认策略 + 挂载支持的位置 |
| `install_module_with_policy(path, policy)` | 识别 + 指定策略 + 挂载支持的位置 |
| `auto_register_dir(dir)` | 扫描目录，按默认策略批量安装 |
| `auto_register_dir_with_policy(dir, policy)` | 扫描目录，按指定策略批量安装 |
| `registered_modules()` | 当前已安装模块，按路径排序 |
| `uninstall_module(path)` | 软卸载，清理 hook / 声明 / 登记表 / taint |
| `uninstall_module_blocking(path, timeout_ms)` | 硬卸载，清理内容同上 |
| `is_kernel_gpl_compatible(license)` | 判断是否在内核 taint 白名单 |
| `set_strict_gpl` / `strict_gpl` / `current_policy` | 进程级默认策略 |
| `is_tainted` / `tainted_modules` | 污染状态 |
| `clear_taint` / `clear_taint_for` | 清除污染标记 |

数据类型：`ModuleMeta`（`id`、`kernel_gpl_compatible`）、`DiscoveredModule`（`hooks: Vec<HookDecl>`）、`SkippedModule`、`ScanReport`、`LicensePolicy`。

错误类型 `dynamic_module::Error` 包括 `InvalidModuleId`、`InvalidHookName`、`HookSymbolNotFound`、`PolicyRejected`、`DuplicateModuleId` 等。

## 跨平台

- 动态库扩展名取自标准库的 `std::env::consts::DLL_EXTENSION` / `DLL_SUFFIX`（`so` / `dylib` / `dll`）。
- Unix 带版本号的库名也能识别，比如 `libfoo.so.1`、`libfoo.so.1.2.3`；`foo.so.txt` 不行。
- 路径统一用 `Path` / `PathBuf`，模块路径键支持非 UTF-8。
- 插件符号使用 C ABI：C 里默认可见或 `__declspec(dllexport)`，返回 `dynamic_module_hook_return_t`；Rust 里用 `#[unsafe(no_mangle)] pub extern "C"`，返回 `HookReturnAbi`。
- 最低 Rust 1.85（Edition 2024）。

## 注意事项

- 插件和宿主在同一个进程里跑，权限也一样。扫描目录时会对每个动态库执行 `dlopen`，也就是会运行插件的构造/析构函数，所以只扫描可信目录，这个框架不是沙箱。
- `discover_module` 和目录扫描读完元数据后会 `dlclose`，第一次调 hook 时才真正加载。插件静态状态在“识别”和“调用”之间会重新初始化，别依赖跨阶段的全局状态。
- 数据指针和 `data_len` 由插件提供，框架只能按约定复制。恶意插件仍可以伪造指针破坏进程；框架只校验状态值、空指针和长度上限，然后把数据复制走。
- 许可证策略读的是插件自己报的许可证字符串，只能做策略提示，不能当安全边界。
- 插件函数要线程安全，同一个库可能被并发调用。
- Rust 1.81+ 里跨 `extern "C"` 的 panic 会直接 abort，插件不要 panic。
- `*mut c_void` 的数据布局由宿主和插件自己约定，建议用 `#[repr(C)]` 结构并做版本校验。
- `Hook::unregister` 和模块逻辑卸载是快照语义：已经拿到 hook 快照并进入调用的线程仍可能执行被摘掉的符号，需要等的话用 `unload_hook_blocking`。
- 严格/污染策略只在模块识别和安装时检查，`Hook::register` 只声明位置，不看许可证。
- 全局策略、污染标记、支持位置、hook 表和模块登记表都是进程级状态。安装卸载本身是线程安全的，但同一个进程里如果有多个互不相关的宿主逻辑，尽量别共用这些全局状态。

## 开发

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo doc --no-deps
cargo package --allow-dirty --no-verify
```

`tests/integration.rs` 会按需构建 `tests/fixtures/*` 里的 Rust `cdylib` 插件，跑真实动态库的端到端测试，包括发现、位置过滤、同位置多模块顺序调用、Pass/Fail 不短路、Fatal 短路、返回数据哈希表、重复模块 id、taint 清理、路径规范化、在途硬卸载、GPL 污染和严格策略、扫描过滤和符号链接去重。CI 在 Ubuntu、macOS、Windows 上跑这些检查。

## 许可证

GPL-2.0-only，见 [LICENSE](LICENSE)。
