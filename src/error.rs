//! 模块发现和安装阶段的错误类型。

use std::fmt;
use std::path::{Path, PathBuf};

/// 模块发现、识别或安装失败的原因。
///
/// 这些错误都发生在把动态库识别成模块的过程中，所以都带着库路径，方便批量扫描时
/// 定位是哪个文件出了问题。调用 hook 时返回的是
/// [`crate::hook::HookResult`]，不是这里。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// 动态库加载失败（路径不对、权限不足、依赖缺失等）。
    LoadFailed { path: PathBuf, message: String },
    /// 缺少必需的元数据符号。
    MissingSymbol { path: PathBuf, symbol: &'static str },
    /// 模块 id 不合法。
    InvalidModuleId {
        path: PathBuf,
        id: String,
        message: String,
    },
    /// 元数据函数返回了空指针。
    NullPointer { path: PathBuf, symbol: &'static str },
    /// 元数据字符串不是合法的 UTF-8。
    InvalidUtf8 {
        path: PathBuf,
        symbol: &'static str,
        message: String,
    },
    /// 元数据字符串为空。
    EmptyValue { path: PathBuf, symbol: &'static str },
    /// 缺少 `get_all_hook` 清单符号。
    MissingHookSymbol { path: PathBuf, symbol: &'static str },
    /// 清单为空。
    ManifestEmpty { path: PathBuf },
    /// 清单条目数超过上限。
    ManifestTooLong { path: PathBuf, limit: usize },
    /// 清单里的名称不合法（不是 UTF-8 或太长）。
    InvalidHookName { path: PathBuf, message: String },
    /// 清单里写的 hook 函数符号在库中不存在。
    HookSymbolNotFound { path: PathBuf, name: String },
    /// 严格 GPL 策略拒绝安装。
    PolicyRejected { path: PathBuf, license: String },
    /// 模块 id 已经被另一个路径的已安装模块占用。
    DuplicateModuleId {
        path: PathBuf,
        id: String,
        existing: PathBuf,
    },
}

impl Error {
    /// 出错的动态库路径。
    pub fn path(&self) -> &Path {
        match self {
            Error::LoadFailed { path, .. }
            | Error::MissingSymbol { path, .. }
            | Error::InvalidModuleId { path, .. }
            | Error::NullPointer { path, .. }
            | Error::InvalidUtf8 { path, .. }
            | Error::EmptyValue { path, .. }
            | Error::MissingHookSymbol { path, .. }
            | Error::ManifestEmpty { path }
            | Error::ManifestTooLong { path, .. }
            | Error::InvalidHookName { path, .. }
            | Error::HookSymbolNotFound { path, .. }
            | Error::PolicyRejected { path, .. }
            | Error::DuplicateModuleId { path, .. } => path,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::LoadFailed { path, message } => {
                write!(f, "加载 '{}' 失败: {message}", path.display())
            }
            Error::MissingSymbol { path, symbol } => write!(
                f,
                "不是有效模块：'{}' 缺少元数据符号 '{symbol}'",
                path.display()
            ),
            Error::InvalidModuleId { path, id, message } => {
                write!(f, "'{}' 的模块 id '{id}' 不合法: {message}", path.display())
            }
            Error::NullPointer { path, symbol } => {
                write!(f, "'{}' 的符号 '{symbol}' 返回空指针", path.display())
            }
            Error::InvalidUtf8 {
                path,
                symbol,
                message,
            } => write!(
                f,
                "'{}' 的符号 '{symbol}' 不是合法 UTF-8: {message}",
                path.display()
            ),
            Error::EmptyValue { path, symbol } => {
                write!(f, "'{}' 的符号 '{symbol}' 为空", path.display())
            }
            Error::MissingHookSymbol { path, symbol } => {
                write!(f, "'{}' 缺少 hook 清单符号 '{symbol}'", path.display())
            }
            Error::ManifestEmpty { path } => {
                write!(f, "'{}' 的 hook 清单为空", path.display())
            }
            Error::ManifestTooLong { path, limit } => {
                write!(f, "'{}' 的 hook 清单超过上限 {limit}", path.display())
            }
            Error::InvalidHookName { path, message } => {
                write!(f, "'{}' 的 hook 名称无效: {message}", path.display())
            }
            Error::HookSymbolNotFound { path, name } => {
                write!(f, "'{}' 的清单中符号不存在: '{name}'", path.display())
            }
            Error::PolicyRejected { path, license } => write!(
                f,
                "严格策略拒绝非 GPL 内核兼容模块（'{}', license = '{license}'）",
                path.display()
            ),
            Error::DuplicateModuleId { path, id, existing } => write!(
                f,
                "模块 id '{id}' 已被 '{}' 使用，拒绝安装 '{}'",
                existing.display(),
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {}
