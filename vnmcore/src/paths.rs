//! Where Venom keeps its local state (rollback baselines, key store).

use std::path::PathBuf;

/// Venom's configuration directory, by order of precedence:
///
/// 1. `$VENOM_CONFIG_DIR` (tests, portable installs);
/// 2. `$XDG_CONFIG_HOME/venom`;
/// 3. `$HOME/.config/venom`;
/// 4. `%APPDATA%\venom` (Windows);
/// 5. `.venom` in the current directory (last resort).
pub fn config_dir() -> PathBuf {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("VENOM_CONFIG_DIR") { return dir; }
    if let Some(dir) = var("XDG_CONFIG_HOME") { return dir.join("venom"); }
    if let Some(home) = var("HOME") { return home.join(".config").join("venom"); }
    if let Some(appdata) = var("APPDATA") { return appdata.join("venom"); }
    PathBuf::from(".venom")
}

/// Directory of the user's keypairs (`<config>/keys`).
pub fn keys_dir() -> PathBuf {
    config_dir().join("keys")
}
