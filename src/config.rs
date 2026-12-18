use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::constants::app_base_dir;
use crate::ui::{Log, UI};

pub const REQUIRED_CONFIG_KEYS: &[&str] = &[
    "version",
    "integrity",
    "file_protection",
    "process_protection",
    "self_protection",
];

pub struct Config {
    pub path: PathBuf,
    pub data: Value,
}

impl Config {
    pub fn default_path() -> PathBuf {
        app_base_dir().join("config.json")
    }

    pub fn load() -> Self {
        Self::load_from(Self::default_path())
    }

    pub fn load_from(path: PathBuf) -> Self {
        if path.exists() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if Self::is_valid(&val) {
                        return Self { path, data: val };
                    }
                    UI::x("Config tampered — restoring defaults");
                    Log::w("Config tampered — restoring defaults");
                }
            }
        }
        Self {
            path,
            data: Self::defaults(),
        }
    }

    pub fn is_valid(val: &Value) -> bool {
        let Some(obj) = val.as_object() else {
            return false;
        };
        Self::is_valid_map(obj)
    }

    fn is_valid_map(obj: &Map<String, Value>) -> bool {
        for &k in REQUIRED_CONFIG_KEYS {
            if !obj.contains_key(k) {
                return false;
            }
        }
        if obj.contains_key("ksch_is_here") {
            return false;
        }
        if let Some(ver) = obj.get("version") {
            if ver.as_i64() == Some(69420)
                || ver.as_u64() == Some(69420)
                || ver.as_str() == Some("69420")
            {
                return false;
            }
        }
        true
    }

    pub fn defaults() -> Value {
        json!({
            "version": "3.0.0",
            "integrity": true,
            "file_protection": true,
            "process_protection": true,
            "self_protection": true
        })
    }

    pub fn save(&self) {
        if let Ok(serialized) = serde_json::to_string_pretty(&self.data) {
            let _ = fs::write(&self.path, serialized);
        }
    }

    pub fn modified_time(path: &Path) -> Option<SystemTime> {
        fs::metadata(path).ok().and_then(|m| m.modified().ok())
    }
}
