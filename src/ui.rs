use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use crate::constants::app_base_dir;

const RESET: &str = "\x1b[0m";
const BRIGHT: &str = "\x1b[1m";
const WHITE: &str = "\x1b[97m";
const RED: &str = "\x1b[91m";
const GREEN: &str = "\x1b[92m";
const YELLOW: &str = "\x1b[93m";
const CYAN: &str = "\x1b[96m";

struct LogState {
    log_dir: PathBuf,
    current_date: String,
    log_file: PathBuf,
}

static LOG_STATE: OnceLock<Mutex<LogState>> = OnceLock::new();
static UI_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn ui_lock() -> &'static Mutex<()> {
    UI_LOCK.get_or_init(|| Mutex::new(()))
}

pub struct Log;

impl Log {
    pub fn init() {
        let log_dir = app_base_dir().join("logs");
        let _ = fs::create_dir_all(&log_dir);
        Self::purge_old_logs(&log_dir, 30);

        let date_str = Local::now().format("%Y%m%d").to_string();
        let log_file = log_dir.join(format!("protector_{}.log", date_str));

        let state = LOG_STATE.get_or_init(|| {
            Mutex::new(LogState {
                log_dir: log_dir.clone(),
                current_date: date_str.clone(),
                log_file: log_file.clone(),
            })
        });

        if let Ok(mut guard) = state.lock() {
            guard.log_dir = log_dir;
            guard.current_date = date_str;
            guard.log_file = log_file;
        }
    }

    pub fn purge_old_logs(log_dir: &PathBuf, retention_days: u64) {
        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_secs(retention_days * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH);

        if let Ok(entries) = fs::read_dir(log_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Ok(meta) = entry.metadata() {
                        if let Ok(modified) = meta.modified() {
                            if modified < cutoff {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                }
            }
        }
    }

    fn write_entry(level: &str, message: &str, echo_stdout: bool) {
        let now = Local::now();
        let ts = now.format("%H:%M:%S").to_string();
        let date_str = now.format("%Y%m%d").to_string();
        let line = format!("[{}] [{}] {}", ts, level, message);

        if echo_stdout {
            let _ui = ui_lock().lock();
            println!("{}", line);
        }

        if let Some(state) = LOG_STATE.get() {
            if let Ok(mut guard) = state.lock() {
                if guard.current_date != date_str {
                    guard.current_date = date_str.clone();
                    guard.log_file = guard.log_dir.join(format!("protector_{}.log", date_str));
                    Self::purge_old_logs(&guard.log_dir, 30);
                }
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&guard.log_file)
                {
                    let _ = writeln!(f, "{}", line);
                }
            }
        }
    }

    pub fn i(msg: &str) {
        Self::write_entry("INFO", msg, false);
    }

    pub fn w(msg: &str) {
        Self::write_entry("WARN", msg, false);
    }

    pub fn e(msg: &str) {
        Self::write_entry("ERROR", msg, false);
    }
}

pub struct UI;

impl UI {
    fn print_line(color: &str, sym: &str, msg: &str) {
        let ts = Local::now().format("%H:%M:%S");
        let _guard = ui_lock().lock();
        println!(
            "{}[{}]{} {}[{}]{} {}{}{}",
            WHITE, ts, RESET, color, sym, RESET, color, msg, RESET
        );
    }

    pub fn x(msg: &str) {
        Self::print_line(RED, "x", msg);
    }

    pub fn ok(msg: &str) {
        Self::print_line(GREEN, "+", msg);
    }

    pub fn fail(msg: &str) {
        Self::print_line(RED, "-", msg);
    }

    pub fn info(msg: &str) {
        Self::print_line(CYAN, "i", msg);
    }

    pub fn warn(msg: &str) {
        Self::print_line(YELLOW, "!", msg);
    }

    pub fn banner() {
        let _guard = ui_lock().lock();
        println!(
            "{}\n   ╔══════════════════════════════════════════════════════════╗\n   ║             DISCORD TOKEN PROTECTOR v3.0                 ║\n   ║       Made by wburoli — https://guns.lol/wburoli         ║\n   ╚══════════════════════════════════════════════════════════╝{}",
            CYAN, RESET
        );
    }

    pub fn section(title: &str) {
        let bar = "─".repeat(60);
        let _guard = ui_lock().lock();
        println!("\n{}{}{}", CYAN, bar, RESET);
        println!("{}{}  {}{}", CYAN, BRIGHT, title, RESET);
        println!("{}{}{}", CYAN, bar, RESET);
    }

    pub fn admin_warning_box() {
        let eq = "=".repeat(62);
        let _guard = ui_lock().lock();
        println!(
            "{}\n  {}\n  {}{}   ⚠  WARNING: NOT RUNNING AS ADMINISTRATOR  ⚠{}\n{}   Some protection features are LIMITED without admin rights.\n{}   Run TokenProtector.exe as Administrator for FULL protection.\n{}  {}{}\n",
            YELLOW, eq, RED, BRIGHT, RESET, YELLOW, YELLOW, YELLOW, eq, RESET
        );
    }

    pub fn ready_prompt() {
        let _guard = ui_lock().lock();
        println!("{}  Press Ctrl+C to stop.{}\n", CYAN, RESET);
    }
}
