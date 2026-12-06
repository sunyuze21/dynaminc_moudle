//! 路径规范化工具。
//!
//! 所有 hook 注册 / 调用 / 卸载都以规范化后的路径作为全局键，避免
//! `./plugin.so`、相对路径、绝对路径、符号链接被当成不同模块。

use std::path::{Path, PathBuf};

/// 将路径规范化为稳定的全局键。
///
/// - 路径存在时使用 [`std::fs::canonicalize`]，解析 `.`、`..` 与符号链接；
/// - 路径不存在时退回 [`std::path::absolute`]，保留“先注册、后放置文件”的用法；
/// - 两者都失败时原样返回，保证 API 不因路径问题 panic。
pub(crate) fn normalize(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relative_paths_without_touching_the_filesystem() {
        let normalized = normalize(Path::new("definitely-not-existing-12345.so"));
        assert!(normalized.is_absolute());
    }

    #[test]
    fn resolves_dot_components_for_existing_files() {
        let path = std::env::current_exe().unwrap();
        let parent = path.parent().unwrap();
        let with_dot = parent.join(".").join(path.file_name().unwrap());
        assert_eq!(normalize(&with_dot), normalize(&path));
    }
}
