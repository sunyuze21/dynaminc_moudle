//! 宿主示例：声明支持的位置、扫描插件目录，并按位置调用 hook。
//!
//! 运行：
//!
//! ```bash
//! cargo build --manifest-path examples/plugin/Cargo.toml
//! mkdir -p plugins
//! cp examples/plugin/target/debug/libdemo_plugin.so plugins/          # Linux
//! cp examples/plugin/target/debug/libdemo_plugin.dylib plugins/       # macOS
//! cp examples/plugin/target/debug/demo_plugin.dll plugins/            # Windows
//! cargo run --example host -- plugins
//! cargo run --example host -- plugins --strict
//! ```

use dynamic_module::discover::{
    LicensePolicy, auto_register_dir_with_policy, current_policy, is_tainted,
};
use dynamic_module::hook::{Hook, HookResult};
use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let dir = args.next().unwrap_or_else(|| "plugins".to_string());
    let strict = args.any(|arg| arg == "--strict");
    let policy = if strict {
        LicensePolicy::StrictGpl
    } else {
        current_policy()
    };

    // 先声明应用支持哪些位置：模块加载时只会挂载这些位置。
    Hook::register("demo.check");

    let report = auto_register_dir_with_policy(&dir, policy)?;
    println!(
        "策略: {policy:?}，注册模块 {} 个，跳过 {} 个文件，hook 总数 {}",
        report.registered.len(),
        report.skipped.len(),
        report.total_hooks()
    );

    for module in &report.registered {
        println!(
            "- {} (id={}) v{} by {} [{}] {}",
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

    // 应用按位置触发，框架会按注册顺序调用该位置下所有模块的 hook。
    let mut payload = 0u8;
    match Hook::invoke("demo.check", &mut payload) {
        HookResult::Ok => println!("demo.check 校验通过"),
        HookResult::Rejected { hook, code } => {
            eprintln!("  {hook} 拒绝，code={code}");
        }
        other => eprintln!("  调用异常: {other}"),
    }

    for skipped in &report.skipped {
        eprintln!("跳过 {}: {}", skipped.path.display(), skipped.reason);
    }

    if is_tainted() {
        eprintln!("警告：已加载非 GPL 内核白名单模块，进程状态已被污染");
    }

    Ok(())
}
