use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Anchoring behavior when displaying the Quick Picker popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorMode {
    #[default]
    Center,
    Cursor,
    BottomRight,
}

/// Editable color palette tokens used when `theme == "custom"` (seeded from RustyFiles Graphite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomThemeColors {
    pub window_bg: String,
    pub content_bg: String,
    pub card_bg: String,
    pub accent: String,
    pub text: String,
    pub border: String,
}

impl Default for CustomThemeColors {
    fn default() -> Self {
        Self {
            window_bg: "#202226".to_string(),
            content_bg: "#1A1C1F".to_string(),
            card_bg: "#2A2C31".to_string(),
            accent: "#7CC4B8".to_string(),
            text: "#E6E8EB".to_string(),
            border: "#383B42".to_string(),
        }
    }
}

/// Persistent user configuration for Rusty Clips.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub max_items: usize,
    pub retention_days: u32,
    pub win_v_override: bool,
    pub fallback_hotkey: String,
    pub queue_hotkey: String,
    pub anchor_mode: AnchorMode,
    pub auto_start_windows: bool,
    pub privacy_auto_skip: bool,
    pub monitoring_paused: bool,
    pub queue_mode: bool,
    pub show_capture_toasts: bool,
    pub show_skipped_toasts: bool,
    pub link_preview_enabled: bool,
    pub plain_paste_shift_enter: bool,
    pub compact_mode: bool,
    pub theme: String,
    pub surface_mode: String,
    pub surface_opacity: u8,
    pub backdrop_material: String,
    pub custom_theme: CustomThemeColors,
    pub blacklisted_processes: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            max_items: 500,
            retention_days: 30,
            win_v_override: true,
            fallback_hotkey: "Ctrl+Shift+V".to_string(),
            queue_hotkey: "Ctrl+Shift+Q".to_string(),
            anchor_mode: AnchorMode::Center,
            auto_start_windows: true,
            privacy_auto_skip: true,
            monitoring_paused: false,
            queue_mode: false,
            show_capture_toasts: false,
            show_skipped_toasts: true,
            link_preview_enabled: true,
            plain_paste_shift_enter: true,
            compact_mode: false,
            theme: "graphite".to_string(),
            surface_mode: "transparent".to_string(),
            surface_opacity: 78,
            backdrop_material: "mica_alt".to_string(),
            custom_theme: CustomThemeColors::default(),
            blacklisted_processes: [
                "KeePass.exe",
                "KeePassXC.exe",
                "1Password.exe",
                "Bitwarden.exe",
                "LastPass.exe",
                "Dashlane.exe",
                "Enpass.exe",
                "mstsc.exe",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }
}

impl AppConfig {
    /// Roaming configuration and vault directory (`%APPDATA%\rusty-clips`).
    pub fn app_data_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("rusty-clips")
    }

    /// Local runtime data directory for lock files and logs (`%LOCALAPPDATA%\rusty-clips`).
    pub fn local_data_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("rusty-clips")
    }

    /// Path to `config.json`.
    pub fn config_path() -> PathBuf {
        Self::app_data_dir().join("config.json")
    }

    /// Path to the encrypted SQLite vault database (`clipboard.db`).
    pub fn db_path() -> PathBuf {
        Self::app_data_dir().join("clipboard.db")
    }

    /// Load configuration from disk, creating defaults if missing or unreadable.
    pub fn load() -> Self {
        let path = Self::config_path();
        Self::load_from_path(&path, true)
    }

    /// Persist configuration to `config_path()`.
    pub fn save(&self) {
        let path = Self::config_path();
        self.save_to_path(&path);
    }

    fn load_from_path(path: &Path, create_if_missing: bool) -> Self {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw)
        {
            if cfg.fallback_hotkey.trim().is_empty() {
                cfg.fallback_hotkey = "Ctrl+Shift+V".to_string();
            }
            if cfg.queue_hotkey.trim().is_empty() {
                cfg.queue_hotkey = "Ctrl+Shift+Q".to_string();
            }
            if cfg.max_items == 0 {
                cfg.max_items = 500;
            }
            if cfg.theme.trim().is_empty() {
                cfg.theme = "graphite".to_string();
            }
            if cfg.surface_mode != "opaque" && cfg.surface_mode != "transparent" {
                cfg.surface_mode = "transparent".to_string();
            }
            cfg.surface_opacity = cfg.surface_opacity.clamp(35, 100);
            if cfg.backdrop_material.trim().is_empty() {
                cfg.backdrop_material = "mica_alt".to_string();
            }
            return cfg;
        }
        let cfg = Self::default();
        if create_if_missing {
            cfg.save_to_path(path);
        }
        cfg
    }

    fn save_to_path(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }

    /// Return `true` if `proc_name` matches a blacklisted process (case-insensitive, full name or stem, trimmed).
    #[allow(dead_code)]
    pub fn is_process_blacklisted(&self, proc_name: &str) -> bool {
        let Some((p_full, p_stem)) = normalize_proc_parts(proc_name) else {
            return false;
        };
        self.blacklisted_processes.iter().any(|entry| {
            normalize_proc_parts(entry).is_some_and(|(b_full, b_stem)| {
                p_full == b_full || p_full == b_stem || p_stem == b_full
            })
        })
    }

    /// Enable or disable Windows startup entry under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\RustyClips`.
    pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;

            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
            const VALUE_NAME: &str = "RustyClips";

            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let val = format!("\"{}\" --tray", exe.to_string_lossy());

            let output = if enabled {
                std::process::Command::new("reg")
                    .args([
                        "add", RUN_KEY, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", &val, "/f",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
            } else {
                std::process::Command::new("reg")
                    .args(["delete", RUN_KEY, "/v", VALUE_NAME, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
            };

            match output {
                Ok(out) if out.status.success() || !enabled => Ok(()),
                Ok(out) => Err(format!("reg exited with {}", out.status)),
                Err(err) => Err(err.to_string()),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = enabled;
            Ok(())
        }
    }
}

#[allow(dead_code)]
fn normalize_proc_parts(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if base.is_empty() {
        return None;
    }
    let full = base.to_ascii_lowercase();
    let stem = Path::new(&full)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&full)
        .to_string();
    Some((full, stem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_values_and_paths_are_valid() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.max_items, 500);
        assert_eq!(cfg.retention_days, 30);
        assert!(cfg.win_v_override);
        assert_eq!(cfg.fallback_hotkey, "Ctrl+Shift+V");
        assert_eq!(cfg.queue_hotkey, "Ctrl+Shift+Q");
        assert_eq!(cfg.anchor_mode, AnchorMode::Center);
        assert!(cfg.auto_start_windows);
        assert!(cfg.privacy_auto_skip);
        assert!(!cfg.monitoring_paused);
        assert!(!cfg.queue_mode);
        assert!(!cfg.show_capture_toasts);
        assert!(cfg.show_skipped_toasts);
        assert!(cfg.link_preview_enabled);
        assert!(cfg.plain_paste_shift_enter);
        assert!(!cfg.compact_mode);
        assert_eq!(cfg.theme, "graphite");
        assert_eq!(cfg.surface_mode, "transparent");
        assert_eq!(cfg.surface_opacity, 78);
        assert_eq!(cfg.backdrop_material, "mica_alt");
        assert_eq!(cfg.custom_theme.accent, "#7CC4B8");
        assert!(cfg.blacklisted_processes.iter().any(|p| p == "Bitwarden.exe"));

        assert!(AppConfig::config_path().ends_with("config.json"));
        assert!(AppConfig::db_path().ends_with("clipboard.db"));
        assert!(AppConfig::app_data_dir().ends_with("rusty-clips"));
        assert!(AppConfig::local_data_dir().ends_with("rusty-clips"));
    }

    #[test]
    fn config_roundtrip_and_partial_deserialization() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rusty_clips_cfg_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        let path = temp_dir.join("config.json");

        let mut cfg = AppConfig::default();
        cfg.max_items = 1000;
        cfg.retention_days = 0;
        cfg.win_v_override = false;
        cfg.anchor_mode = AnchorMode::BottomRight;
        cfg.compact_mode = true;
        cfg.queue_mode = true;
        cfg.theme = "custom".to_string();
        cfg.surface_mode = "opaque".to_string();
        cfg.surface_opacity = 92;
        cfg.backdrop_material = "acrylic".to_string();
        cfg.custom_theme.accent = "#FF6B22".to_string();
        cfg.blacklisted_processes.push("CustomVault.exe".to_string());

        cfg.save_to_path(&path);
        let loaded = AppConfig::load_from_path(&path, false);

        assert_eq!(loaded.max_items, 1000);
        assert_eq!(loaded.retention_days, 0);
        assert!(!loaded.win_v_override);
        assert_eq!(loaded.anchor_mode, AnchorMode::BottomRight);
        assert!(loaded.compact_mode);
        assert!(loaded.queue_mode);
        assert_eq!(loaded.theme, "custom");
        assert_eq!(loaded.surface_mode, "opaque");
        assert_eq!(loaded.surface_opacity, 92);
        assert_eq!(loaded.backdrop_material, "acrylic");
        assert_eq!(loaded.custom_theme.accent, "#FF6B22");
        assert!(loaded.is_process_blacklisted("customvault"));

        // Partial JSON relies on #[serde(default)] for omitted fields.
        let partial: AppConfig =
            serde_json::from_str(r#"{"anchor_mode":"cursor","max_items":250}"#)
                .expect("partial JSON should deserialize");
        assert_eq!(partial.anchor_mode, AnchorMode::Cursor);
        assert_eq!(partial.max_items, 250);
        assert_eq!(partial.fallback_hotkey, "Ctrl+Shift+V");
        assert_eq!(partial.theme, "graphite");
        assert!(partial.privacy_auto_skip);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn process_blacklist_matches_case_insensitively_full_and_stem() {
        let mut cfg = AppConfig::default();
        cfg.blacklisted_processes.push("  my.secret.tool.exe  ".to_string());
        cfg.blacklisted_processes.push("VaultCli".to_string());

        assert!(cfg.is_process_blacklisted("keepass.exe"));
        assert!(cfg.is_process_blacklisted("KEEPASS.EXE"));
        assert!(cfg.is_process_blacklisted("  Bitwarden  "));
        assert!(cfg.is_process_blacklisted("1password"));
        assert!(cfg.is_process_blacklisted(r"C:\Program Files\KeePassXC\KeePassXC.exe"));
        assert!(cfg.is_process_blacklisted("MY.SECRET.TOOL"));
        assert!(cfg.is_process_blacklisted("vaultcli.exe"));

        assert!(!cfg.is_process_blacklisted(""));
        assert!(!cfg.is_process_blacklisted("   "));
        assert!(!cfg.is_process_blacklisted("KeePass2.exe"));
        assert!(!cfg.is_process_blacklisted("Code.exe"));
        assert!(!cfg.is_process_blacklisted("Bitwarden.com"));
    }
}
