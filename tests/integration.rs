//! 用真实动态库跑的端到端测试。
//!
//! 测试插件是单独的 crate，第一次测试时用 `cargo build` 编译到
//! `target/test-fixtures`，所以宏、符号导出、位置注册、调用和卸载都是真跑一遍。

use dynamic_module::Error;
use dynamic_module::discover::{
    LicensePolicy, auto_register_dir_with_policy, clear_taint, discover_module,
    install_module_with_policy, is_tainted, registered_modules, scan_dir, tainted_modules,
    uninstall_module, uninstall_module_blocking,
};
use dynamic_module::hook::{Hook, HookDecl, HookResult, HookStatus, UnloadResult};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());

/// 这些测试共享进程级 hook / taint 状态，必须串行执行。
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fixture_available(manifest_relative: &str) -> bool {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(manifest_relative)
        .is_file()
}

/// 发布包不包含嵌套的 fixture crate，此时端到端用例自动跳过。
macro_rules! require_fixture {
    ($manifest:literal) => {
        if !fixture_available($manifest) {
            eprintln!("跳过：发布包不包含 {}", $manifest);
            return;
        }
    };
}

fn build_fixture(manifest_relative: &str, crate_name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = root.join(manifest_relative);
    let target_dir = root.join("target").join("test-fixtures");
    let release = !cfg!(debug_assertions);

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = std::process::Command::new(cargo);
    command
        .arg("build")
        .arg("--quiet")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir);
    if release {
        command.arg("--release");
    }

    let status = command.status().expect("无法运行 cargo 构建测试插件");
    assert!(status.success(), "测试插件构建失败: {}", manifest.display());

    target_dir
        .join(if release { "release" } else { "debug" })
        .join(format!(
            "{}{}{}",
            std::env::consts::DLL_PREFIX,
            crate_name,
            std::env::consts::DLL_SUFFIX
        ))
}

fn gpl_plugin() -> &'static Path {
    static PLUGIN: OnceLock<PathBuf> = OnceLock::new();
    PLUGIN
        .get_or_init(|| build_fixture("tests/fixtures/gpl-plugin/Cargo.toml", "fixture_gpl_plugin"))
}

fn second_plugin() -> &'static Path {
    static PLUGIN: OnceLock<PathBuf> = OnceLock::new();
    PLUGIN.get_or_init(|| {
        build_fixture(
            "tests/fixtures/second-plugin/Cargo.toml",
            "fixture_second_plugin",
        )
    })
}

fn proprietary_plugin() -> &'static Path {
    static PLUGIN: OnceLock<PathBuf> = OnceLock::new();
    PLUGIN.get_or_init(|| {
        build_fixture(
            "tests/fixtures/proprietary-plugin/Cargo.toml",
            "fixture_proprietary_plugin",
        )
    })
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dynamic_module_it_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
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

fn decl(position: &str, function: &str) -> HookDecl {
    HookDecl {
        position: position.to_string(),
        function: function.to_string(),
    }
}

/// 声明 gpl fixture 的全部位置。
fn support_gpl() {
    Hook::clear_supported_positions();
    Hook::register("auth.check");
    Hook::register("request.filter");
    Hook::register("request.slow");
}

/// 只声明 gpl fixture 的 auth.check 位置。
fn support_auth_check() {
    Hook::clear_supported_positions();
    Hook::register("auth.check");
}

fn finished_report(result: HookResult) -> dynamic_module::hook::HookReport {
    match result {
        HookResult::Finished(report) => report,
        other => panic!("expected Finished, got {other:?}"),
    }
}

#[test]
fn discovers_invokes_and_uninstalls_gpl_plugin() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_gpl();

    let plugin = gpl_plugin();
    let module = discover_module(plugin).expect("discover_module");
    assert_eq!(module.meta.id, "fixture.gpl");
    assert_eq!(module.meta.author, "Fixture");
    assert_eq!(module.meta.version, "0.1.0");
    assert_eq!(module.meta.license, "GPL");
    assert_eq!(module.meta.description, "integration fixture");
    assert!(module.meta.kernel_gpl_compatible);
    assert_eq!(
        module.hooks,
        vec![
            decl("auth.check", "check_a"),
            decl("auth.check", "check_b"),
            decl("request.filter", "check_reject"),
            decl("request.slow", "check_slow"),
        ]
    );

    let installed = install_module_with_policy(plugin, LicensePolicy::Permissive).expect("install");
    assert_eq!(installed.path, module.path);
    assert!(registered_modules().iter().any(|m| m.path == module.path));
    assert_eq!(
        Hook::list_hooks(),
        vec![
            (
                "auth.check".to_string(),
                vec![
                    "fixture.gpl::check_a".to_string(),
                    "fixture.gpl::check_b".to_string()
                ]
            ),
            (
                "request.filter".to_string(),
                vec!["fixture.gpl::check_reject".to_string()]
            ),
            (
                "request.slow".to_string(),
                vec!["fixture.gpl::check_slow".to_string()]
            ),
        ]
    );

    // 位置被正确传给插件：fixture 内位置不匹配会返回 Fatal。
    let report = finished_report(Hook::invoke("auth.check", &mut 0u8));
    assert_eq!(
        report.order,
        vec![
            "fixture.gpl::check_a".to_string(),
            "fixture.gpl::check_b".to_string()
        ]
    );
    assert!(!report.has_failure());
    let a = report.output("fixture.gpl::check_a").unwrap();
    assert_eq!(a.status, HookStatus::Pass);
    assert_eq!(a.code, 0);
    assert_eq!(a.data, b"a-ok");
    let b_data = report.data("fixture.gpl::check_b").unwrap();
    assert_eq!(b_data, b"b-ok");
    assert_eq!(report.fatal_hook, None);

    // Fail 不短路：check_a 失败后 check_b 仍执行，最终交给调用方决定。
    let report = finished_report(Hook::invoke("auth.check", &mut 4u8));
    assert_eq!(
        report.order,
        vec![
            "fixture.gpl::check_a".to_string(),
            "fixture.gpl::check_b".to_string()
        ]
    );
    assert!(report.has_failure());
    let a = report.output("fixture.gpl::check_a").unwrap();
    assert_eq!(a.status, HookStatus::Fail);
    assert_eq!(a.code, 3);
    assert_eq!(a.data, b"a-fail");
    let b = report.output("fixture.gpl::check_b").unwrap();
    assert_eq!(b.status, HookStatus::Pass);
    assert_eq!(b.data, b"b-ok");

    let report = finished_report(Hook::invoke("request.filter", &mut 2u8));
    let filter = report.output("fixture.gpl::check_reject").unwrap();
    assert_eq!(filter.status, HookStatus::Fail);
    assert_eq!(filter.code, 7);
    assert_eq!(filter.data, b"filter-fail");

    assert_eq!(uninstall_module(plugin), 4);
    assert!(!registered_modules().iter().any(|m| m.path == module.path));
    assert!(matches!(
        Hook::invoke("auth.check", &mut 0u8),
        HookResult::NotRegistered(_)
    ));
    Hook::clear_supported_positions();
}

#[test]
fn path_variants_resolve_to_the_same_module() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_auth_check();

    let plugin = gpl_plugin();
    install_module_with_policy(plugin, LicensePolicy::Permissive).expect("install");

    let parent = plugin.parent().unwrap();
    let dotted = parent.join(".").join(plugin.file_name().unwrap());
    let _ = finished_report(Hook::invoke("auth.check", &mut 0u8));

    // 用带 `.` 的路径卸载，仍应命中同一个模块。
    assert_eq!(uninstall_module(&dotted), 2);
    assert!(matches!(
        Hook::invoke("auth.check", &mut 0u8),
        HookResult::NotRegistered(_)
    ));
    Hook::clear_supported_positions();
}

#[test]
fn blocking_uninstall_waits_for_in_flight_call() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_gpl();

    let plugin = gpl_plugin();
    install_module_with_policy(plugin, LicensePolicy::Permissive).expect("install");

    let worker = std::thread::spawn(|| Hook::invoke("request.slow", &mut 1u8));

    // 等待调用真正进入插件，避免依赖固定的 sleep 时间。
    let mut in_flight = false;
    for _ in 0..400 {
        if Hook::list_loaded_libs().iter().any(|(_, count)| *count > 0) {
            in_flight = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(in_flight, "调用未进入在途状态");

    let started = Instant::now();
    let result = uninstall_module_blocking(plugin, 5_000);
    let elapsed = started.elapsed();

    assert!(
        matches!(
            result,
            UnloadResult::Unloaded(4) | UnloadResult::Deferred(4)
        ),
        "unexpected unload result: {result:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(100),
        "卸载未等待在途调用: {elapsed:?}"
    );
    let report = finished_report(worker.join().unwrap());
    assert_eq!(
        report.output("fixture.gpl::check_slow").unwrap().status,
        HookStatus::Pass
    );
    assert_eq!(
        report.output("fixture.gpl::check_slow").unwrap().data,
        b"slow-ok"
    );
    assert!(matches!(
        Hook::invoke("auth.check", &mut 0u8),
        HookResult::NotRegistered(_)
    ));
    Hook::clear_supported_positions();
}

#[test]
fn proprietary_policy_taints_and_strict_rejects() {
    require_fixture!("tests/fixtures/proprietary-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    Hook::clear_supported_positions();
    Hook::register("proprietary.check");

    let plugin = proprietary_plugin();
    let module = discover_module(plugin).expect("discover_module");
    assert_eq!(module.meta.id, "fixture.proprietary");
    assert!(!module.meta.kernel_gpl_compatible);
    assert_eq!(module.meta.description, "");
    assert_eq!(module.hooks, vec![decl("proprietary.check", "hook_check")]);

    let installed =
        install_module_with_policy(plugin, LicensePolicy::Permissive).expect("permissive install");
    assert!(is_tainted());
    assert!(tainted_modules().contains(&installed.path));
    let report = finished_report(Hook::invoke("proprietary.check", &mut 0u8));
    let output = report.output("fixture.proprietary::hook_check").unwrap();
    assert_eq!(output.status, HookStatus::Pass);
    assert!(output.data.is_empty());

    uninstall_module(plugin);
    assert!(!is_tainted());
    assert!(
        !registered_modules()
            .iter()
            .any(|m| m.path == installed.path)
    );

    let error = install_module_with_policy(plugin, LicensePolicy::StrictGpl).unwrap_err();
    assert!(
        matches!(error, Error::PolicyRejected { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!is_tainted());
    assert!(matches!(
        Hook::invoke("proprietary.check", &mut 0u8),
        HookResult::NotRegistered(_)
    ));
    Hook::clear_supported_positions();
}

#[test]
fn scan_filters_text_files_follows_symlinks_and_reports_broken_libraries() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_gpl();

    let dir = temp_dir("scan");
    let source = gpl_plugin();
    let real = dir.join(lib_name("scanned"));
    std::fs::copy(source, &real).unwrap();
    std::fs::write(dir.join("note.so.txt"), b"not a library").unwrap();
    std::fs::write(dir.join(lib_name("broken")), b"broken").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, dir.join(lib_name("alias"))).unwrap();

    let canonical_real = std::fs::canonicalize(&real).unwrap();
    let scanned = scan_dir(&dir).unwrap();
    assert!(scanned.contains(&canonical_real));
    assert_eq!(
        scanned.len(),
        2,
        "应包含真实库和损坏库，且符号链接去重: {scanned:?}"
    );
    assert!(
        !scanned
            .iter()
            .any(|path| path.to_string_lossy().ends_with("note.so.txt"))
    );

    let report =
        auto_register_dir_with_policy(&dir, LicensePolicy::Permissive).expect("auto register");
    assert_eq!(report.registered.len(), 1);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.registered[0].path, canonical_real);

    for module in &report.registered {
        uninstall_module(&module.path);
    }
    std::fs::remove_dir_all(&dir).unwrap();
    Hook::clear_supported_positions();
}

#[test]
fn only_supported_positions_are_attached() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_auth_check();

    let plugin = gpl_plugin();
    install_module_with_policy(plugin, LicensePolicy::Permissive).expect("install");

    assert_eq!(
        Hook::list_hooks(),
        vec![(
            "auth.check".to_string(),
            vec![
                "fixture.gpl::check_a".to_string(),
                "fixture.gpl::check_b".to_string()
            ]
        )]
    );
    assert!(matches!(
        Hook::invoke("request.filter", &mut 0u8),
        HookResult::NotRegistered(_)
    ));
    // 未挂载 check_reject，因此 data=2 不会触发拒绝。
    let report = finished_report(Hook::invoke("auth.check", &mut 2u8));
    assert!(!report.has_failure());
    assert_eq!(report.order.len(), 2);

    assert_eq!(uninstall_module(plugin), 2);
    Hook::clear_supported_positions();
}

#[test]
fn position_registration_and_module_unload_update_hook_table_at_any_time() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    Hook::clear_supported_positions();

    let plugin = gpl_plugin();
    // 先加载模块，此时没有任何受支持位置。
    install_module_with_policy(plugin, LicensePolicy::Permissive).expect("install");
    assert!(Hook::list_hooks().is_empty());

    // 后注册位置：追溯挂载。
    assert!(Hook::register("auth.check"));
    assert_eq!(
        Hook::list_hooks(),
        vec![(
            "auth.check".to_string(),
            vec![
                "fixture.gpl::check_a".to_string(),
                "fixture.gpl::check_b".to_string()
            ]
        )]
    );
    let _ = finished_report(Hook::invoke("auth.check", &mut 0u8));

    // 再注册一个位置：继续追溯挂载。
    assert!(Hook::register("request.filter"));
    assert_eq!(Hook::list_hooks().len(), 2);

    // 撤销位置：立刻从 hook 表移除，但模块声明保留。
    assert!(Hook::unregister("auth.check"));
    assert_eq!(
        Hook::list_hooks(),
        vec![(
            "request.filter".to_string(),
            vec!["fixture.gpl::check_reject".to_string()]
        )]
    );
    assert!(matches!(
        Hook::invoke("auth.check", &mut 0u8),
        HookResult::NotRegistered(_)
    ));

    // 撤销后再注册：从保留的模块声明恢复。
    assert!(Hook::register("auth.check"));
    assert_eq!(Hook::list_hooks().len(), 2);

    // 卸载模块：剩余 hook 与模块声明都删除。
    assert_eq!(uninstall_module(plugin), 3);
    assert!(Hook::list_hooks().is_empty());

    // 声明已删除，之后重新注册位置也不会复活。
    Hook::unregister("auth.check");
    Hook::unregister("request.filter");
    Hook::register("request.filter");
    assert!(Hook::list_hooks().is_empty());

    Hook::clear_supported_positions();
}

#[test]
fn same_position_runs_modules_in_registration_order_and_handles_all_statuses() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    require_fixture!("tests/fixtures/second-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_auth_check();

    let first = gpl_plugin();
    let second = second_plugin();
    install_module_with_policy(first, LicensePolicy::Permissive).expect("install first");
    install_module_with_policy(second, LicensePolicy::Permissive).expect("install second");

    assert_eq!(
        Hook::list_hooks(),
        vec![(
            "auth.check".to_string(),
            vec![
                "fixture.gpl::check_a".to_string(),
                "fixture.gpl::check_b".to_string(),
                "fixture.second::check_second".to_string()
            ]
        )]
    );

    let report = finished_report(Hook::invoke("auth.check", &mut 0u8));
    assert_eq!(report.order.len(), 3);
    assert!(!report.has_failure());

    // 第一个模块 Fail 后，后续模块仍全部执行。
    let report = finished_report(Hook::invoke("auth.check", &mut 4u8));
    assert_eq!(
        report.order,
        vec![
            "fixture.gpl::check_a".to_string(),
            "fixture.gpl::check_b".to_string(),
            "fixture.second::check_second".to_string()
        ]
    );
    assert_eq!(
        report.output("fixture.gpl::check_a").unwrap().status,
        HookStatus::Fail
    );
    assert_eq!(
        report.output("fixture.gpl::check_b").unwrap().status,
        HookStatus::Pass
    );
    assert_eq!(
        report
            .output("fixture.second::check_second")
            .unwrap()
            .status,
        HookStatus::Pass
    );

    // 第一个模块通过后，第二个模块仍然会执行并返回 Fail。
    let report = finished_report(Hook::invoke("auth.check", &mut 5u8));
    assert_eq!(report.order.len(), 3);
    let second_output = report.output("fixture.second::check_second").unwrap();
    assert_eq!(second_output.status, HookStatus::Fail);
    assert_eq!(second_output.code, 5);
    assert_eq!(second_output.data, b"second-fail");

    // Fatal 立即停止后续 hook，只返回已经执行过的结果。
    let fatal = Hook::invoke("auth.check", &mut 6u8);
    let report = match fatal {
        HookResult::Fatal(report) => report,
        other => panic!("expected Fatal, got {other:?}"),
    };
    assert_eq!(report.order, vec!["fixture.gpl::check_a".to_string()]);
    assert_eq!(report.outputs.len(), 1);
    assert_eq!(report.fatal_hook.as_deref(), Some("fixture.gpl::check_a"));
    let output = report.output("fixture.gpl::check_a").unwrap();
    assert_eq!(output.status, HookStatus::Fatal);
    assert_eq!(output.code, 99);
    assert_eq!(output.data, b"a-fatal");
    assert!(!report.outputs.contains_key("fixture.gpl::check_b"));
    assert!(!report.outputs.contains_key("fixture.second::check_second"));

    // 第二个 hook 返回 Fatal：保留此前已执行 hook 的结果，并停止后续 hook。
    let fatal = Hook::invoke("auth.check", &mut 7u8);
    let report = match fatal {
        HookResult::Fatal(report) => report,
        other => panic!("expected Fatal, got {other:?}"),
    };
    assert_eq!(
        report.order,
        vec![
            "fixture.gpl::check_a".to_string(),
            "fixture.gpl::check_b".to_string()
        ]
    );
    assert_eq!(report.fatal_hook.as_deref(), Some("fixture.gpl::check_b"));
    assert_eq!(
        report.output("fixture.gpl::check_a").unwrap().status,
        HookStatus::Pass
    );
    let b = report.output("fixture.gpl::check_b").unwrap();
    assert_eq!(b.status, HookStatus::Fatal);
    assert_eq!(b.code, 77);
    assert_eq!(b.data, b"b-fatal");
    assert!(!report.outputs.contains_key("fixture.second::check_second"));

    assert_eq!(uninstall_module(first), 2);
    assert_eq!(uninstall_module(second), 1);
    Hook::clear_supported_positions();
}

#[test]
fn duplicate_module_id_across_paths_is_rejected() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_auth_check();

    let source = gpl_plugin();
    let dir = temp_dir("duplicate-id");
    let copy = dir.join(lib_name("duplicate_copy"));
    std::fs::copy(source, &copy).unwrap();
    let canonical_copy = std::fs::canonicalize(&copy).unwrap();
    let canonical_source = std::fs::canonicalize(source).unwrap();

    install_module_with_policy(source, LicensePolicy::Permissive).expect("install first");
    let error = install_module_with_policy(&copy, LicensePolicy::Permissive).unwrap_err();
    match error {
        Error::DuplicateModuleId { path, id, existing } => {
            assert_eq!(path, canonical_copy);
            assert_eq!(id, "fixture.gpl");
            assert_eq!(existing, canonical_source);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 卸载第一个模块后，id 被释放，另一个路径可以安装。
    assert_eq!(uninstall_module(source), 2);
    install_module_with_policy(&copy, LicensePolicy::Permissive).expect("install second path");
    assert_eq!(uninstall_module(&copy), 2);

    std::fs::remove_dir_all(&dir).unwrap();
    Hook::clear_supported_positions();
}

#[test]
fn installing_gpl_module_clears_stale_taint_at_same_path() {
    require_fixture!("tests/fixtures/gpl-plugin/Cargo.toml");
    require_fixture!("tests/fixtures/proprietary-plugin/Cargo.toml");
    let _guard = serial();
    clear_taint();
    support_auth_check();

    let dir = temp_dir("taint-reinstall");
    let target = dir.join(lib_name("reinstalled"));
    std::fs::copy(proprietary_plugin(), &target).unwrap();

    install_module_with_policy(&target, LicensePolicy::Permissive).expect("install proprietary");
    assert!(is_tainted());

    // 同一路径替换为 GPL 模块并重装，应清除陈旧 taint。
    std::fs::copy(gpl_plugin(), &target).unwrap();
    let module =
        install_module_with_policy(&target, LicensePolicy::Permissive).expect("install gpl");
    assert!(module.meta.kernel_gpl_compatible);
    assert!(!is_tainted());

    uninstall_module(&target);
    std::fs::remove_dir_all(&dir).unwrap();
    Hook::clear_supported_positions();
}

#[test]
fn example_plugin_is_a_valid_module() {
    require_fixture!("examples/plugin/Cargo.toml");
    let _guard = serial();

    let plugin = build_fixture("examples/plugin/Cargo.toml", "demo_plugin");
    let module = discover_module(&plugin).expect("discover example plugin");
    assert_eq!(module.meta.id, "demo.plugin");
    assert_eq!(module.meta.author, "Example Author");
    assert_eq!(module.meta.license, "GPL");
    assert_eq!(
        module.hooks,
        vec![decl("demo.check", "check_a"), decl("demo.check", "check_b")]
    );
}
