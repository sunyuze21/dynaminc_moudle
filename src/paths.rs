//! 路径规范化工具。
//!
//! 注册、调用、卸载 hook 时都用规范化后的路径当全局键，免得 `./plugin.so`、
//! 相对路径、绝对路径和符号链接被当成不同的模块。

use std::path::{Path, PathBuf};

/// 把路径规范化为统一的全局键。
///
/// 路径存在时直接用 [`std::fs::canonicalize`] 解析 `.`、`..` 和符号链接。路径
/// 不存在时，从最近的已存在祖先目录开始规范化，再把剩下的部分拼回去，这样目标
/// 文件删掉之后父目录上的符号链接还能解析。实在不行就退回绝对路径或原路径，
/// 不会因为路径问题 panic。
pub(crate) fn normalize(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    normalize_missing(path)
}

fn normalize_missing(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut suffix = Vec::new();
    let mut ancestor = absolute.as_path();

    loop {
        if let Ok(mut canonical) = std::fs::canonicalize(ancestor) {
            for component in suffix.iter().rev() {
                canonical.push(component);
            }
            return canonical;
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                ancestor = parent;
            }
            _ => return absolute,
        }
    }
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

    #[cfg(unix)]
    #[test]
    fn resolves_existing_parent_symlink_after_target_file_is_deleted() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "dynamic_module_paths_{}_{}",
            std::process::id(),
            nanos
        ));
        let real_dir = root.join("real");
        let link_dir = root.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();

        let real_file = real_dir.join("plugin.so");
        fs::write(&real_file, b"x").unwrap();
        let via_link = link_dir.join("plugin.so");
        let expected = fs::canonicalize(&real_file).unwrap();
        assert_eq!(normalize(&via_link), expected);

        // 文件删除后，父目录符号链接仍可解析，键保持一致。
        fs::remove_file(&real_file).unwrap();
        assert_eq!(normalize(&via_link), expected);
        assert_eq!(normalize(&real_file), expected);

        fs::remove_dir_all(&root).unwrap();
    }
}
