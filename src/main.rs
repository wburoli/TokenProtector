mod config;
mod constants;
mod guards;
mod ui;
mod win32;

use std::env;
use std::process;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use guards::Protector;
use ui::UI;

enum CliMode {
    Help,
    Once,
    Daemon,
}

fn parse_args() -> Result<CliMode, String> {
    let mut mode = CliMode::Daemon;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--help" | "-h" => return Ok(CliMode::Help),
            "--once" | "--scan" => mode = CliMode::Once,
            other => {
                return Err(format!("Unknown argument: {}", other));
            }
        }
    }
    Ok(mode)
}

fn print_help() {
    println!(
        "Discord Token Protector v3.0 (Native Rust Win32 Security Daemon)
Usage: TokenProtector.exe [OPTIONS]

Options:
  --once    Run a single immediate security sweep of all 6 guard engines and exit
  --scan    Alias for --once (immediate threat scan + single guard sweep)
  -h, --help  Show this help message and exit

Default (no flags):
  Runs continuously as a background protection daemon until Ctrl+C."
    );
}

fn main() {
    win32::enable_console_ansi_and_utf8();

    let mode = match parse_args() {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Error: {}\n", err);
            print_help();
            process::exit(2);
        }
    };

    if matches!(mode, CliMode::Help) {
        print_help();
        return;
    }

    let is_admin = win32::is_elevated();
    if !is_admin {
        UI::admin_warning_box();
    }

    let protector = Protector::new();

    match mode {
        CliMode::Help => {}
        CliMode::Once => {
            protector.run_once(is_admin);
        }
        CliMode::Daemon => {
            let running = Arc::new(AtomicBool::new(true));
            let leaked_flag: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(true)));
            win32::install_ctrl_c_handler(leaked_flag);

            // Bridge the static Win32 Ctrl+C flag with our Arc<AtomicBool>
            let running_clone = Arc::clone(&running);
            std::thread::spawn(move || {
                while leaked_flag.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                running_clone.store(false, std::sync::atomic::Ordering::SeqCst);
            });

            protector.run_daemon(is_admin, running);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::guards::{
        contains_discord_token, find_injection_keywords, is_bad_module, is_discord_process_name,
        is_safe_process_name, is_suspicious_startup_filename, FileGuard,
    };
    use serde_json::json;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("tp_test_{}_{}", prefix, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_token_regex_matching() {
        // Standard 24.6.27+ token
        let fake_standard = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA1Ng.AbCdEf.GhIjKlMnOpQrStUvWxYz0123456789_-ab";
        assert!(contains_discord_token(fake_standard));

        // Embedded in text
        let embedded = format!("Authorization: {}", fake_standard);
        assert!(contains_discord_token(&embedded));

        // MFA token: mfa. + 84 [\w-] chars
        let fake_mfa = format!("mfa.{}", "aB1_cD2-".repeat(10) + "xyZW");
        assert_eq!(fake_mfa.len(), 88);
        assert!(contains_discord_token(&fake_mfa));

        // Non-tokens should not match
        assert!(!contains_discord_token("hello world 123.456.789"));
        assert!(!contains_discord_token("short.tok.value"));
        assert!(!contains_discord_token("mfa.tooshort"));
        assert!(!contains_discord_token(""));
    }

    #[test]
    fn test_dll_injection_detection() {
        // Safe modules must never trigger
        assert!(!is_bad_module("kernel32.dll", "C:\\Windows\\System32\\kernel32.dll"));
        assert!(!is_bad_module("discord_desktop_core.node", "C:\\Users\\u\\AppData\\Local\\Temp\\discord_desktop_core.node"));
        assert!(!is_bad_module("ffmpeg.dll", "C:\\Users\\u\\AppData\\Local\\Discord\\app-1.0\\ffmpeg.dll"));

        // Suspicious DLL keywords
        assert!(is_bad_module("token_grabber.dll", "C:\\ProgramData\\foo\\token_grabber.dll"));
        assert!(is_bad_module("my_inject.dll", "C:\\App\\my_inject.dll"));
        assert!(is_bad_module("blackcap_hook.dll", "C:\\Windows\\blackcap_hook.dll"));
        assert!(is_bad_module("benign_name.dll", "C:\\Users\\u\\stealer\\benign_name.dll"));

        // Suspicious paths for non-safelisted DLLs
        assert!(is_bad_module("evil.dll", "C:\\Users\\u\\AppData\\Local\\Temp\\evil.dll"));
        assert!(is_bad_module("addon.dll", "C:\\Users\\u\\Downloads\\addon.dll"));
        assert!(is_bad_module("helper.dll", "C:\\Users\\u\\Desktop\\helper.dll"));
        assert!(is_bad_module("sync.dll", "C:\\Users\\u\\OneDrive\\sync.dll"));

        // Normal non-suspicious third-party DLL in safe path
        assert!(!is_bad_module("nvapi64.dll", "C:\\Windows\\System32\\nvapi64.dll"));
        assert!(!is_bad_module("", ""));
    }

    #[test]
    fn test_file_js_injection_detection_and_cleanup() {
        let clean_js = "module.exports = require('./core.asar');";
        assert!(find_injection_keywords(clean_js).is_empty());

        let dirty_js = "const url = 'https://github.com/KSCHdsc'; const w = '%WEBHOOK%';";
        let found = find_injection_keywords(dirty_js);
        assert!(found.contains(&"KSCH"));
        assert!(found.contains(&"%WEBHOOK%"));
        assert!(found.contains(&"github.com/KSCHdsc"));

        // Backup restoration test
        let dir = temp_test_dir("js_restore");
        let idx = dir.join("index.js");
        let bak = dir.join("index.js.backup");
        fs::write(&bak, clean_js).unwrap();
        fs::write(&idx, "fetch('https://discord.gg/stealcord')").unwrap();

        assert!(FileGuard::check_and_clean_index_js(&idx, "discord"));
        assert_eq!(fs::read_to_string(&idx).unwrap(), clean_js);

        // Removal when no backup exists
        let dir2 = temp_test_dir("js_remove");
        let idx2 = dir2.join("index.js");
        fs::write(&idx2, "const blackcap = true;").unwrap();
        assert!(FileGuard::check_and_clean_index_js(&idx2, "discord"));
        assert!(!idx2.exists());

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    #[test]
    fn test_config_validation() {
        let valid = Config::defaults();
        assert!(Config::is_valid(&valid));

        let tampered_ksch = json!({
            "version": "3.0.0",
            "integrity": true,
            "file_protection": true,
            "process_protection": true,
            "self_protection": true,
            "ksch_is_here": true
        });
        assert!(!Config::is_valid(&tampered_ksch));

        let tampered_version_int = json!({
            "version": 69420,
            "integrity": true,
            "file_protection": true,
            "process_protection": true,
            "self_protection": true
        });
        assert!(!Config::is_valid(&tampered_version_int));

        let tampered_version_str = json!({
            "version": "69420",
            "integrity": true,
            "file_protection": true,
            "process_protection": true,
            "self_protection": true
        });
        assert!(!Config::is_valid(&tampered_version_str));

        let missing_key = json!({
            "version": "3.0.0",
            "integrity": true
        });
        assert!(!Config::is_valid(&missing_key));

        // Loading tampered config from disk restores defaults
        let dir = temp_test_dir("cfg");
        let cfg_path = dir.join("config.json");
        fs::write(&cfg_path, serde_json::to_string(&tampered_ksch).unwrap()).unwrap();
        let loaded = Config::load_from(cfg_path.clone());
        assert!(Config::is_valid(&loaded.data));
        assert!(loaded.data.get("ksch_is_here").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_safelist_and_startup_logic() {
        assert!(is_discord_process_name("Discord.exe"));
        assert!(is_discord_process_name("discordcanary.exe"));
        assert!(is_discord_process_name("DiscordPTB.exe"));
        assert!(!is_discord_process_name("chrome.exe"));

        assert!(is_safe_process_name("explorer.exe"));
        assert!(is_safe_process_name("Code.exe"));
        assert!(is_safe_process_name("chrome.exe"));
        assert!(is_safe_process_name("obs64.exe"));
        assert!(!is_safe_process_name("evil_grabber.exe"));
        assert!(!is_safe_process_name("a.exe"));

        assert!(is_suspicious_startup_filename("BlackCap_updater.lnk"));
        assert!(is_suspicious_startup_filename("token_stealer.bat"));
        assert!(is_suspicious_startup_filename("keylogger.exe"));
        assert!(!is_suspicious_startup_filename("OneDrive.lnk"));
        assert!(!is_suspicious_startup_filename("Steam.lnk"));
    }
}
