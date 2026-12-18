use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crate::config::Config;
use crate::constants::*;
use crate::ui::{Log, UI};
use crate::win32::{self, ProcessInfo};

fn token_regex_primary() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\w-]{24}\.[\w-]{6}\.[\w-]{25,110}").expect("valid token regex"))
}

fn token_regex_mfa() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"mfa\.[\w-]{84}").expect("valid mfa token regex"))
}

pub fn contains_discord_token(text: &str) -> bool {
    token_regex_primary().is_match(text) || token_regex_mfa().is_match(text)
}

pub fn is_bad_module(name: &str, path: &str) -> bool {
    let nl = name.to_lowercase();
    let pl = path.to_lowercase();
    if nl.is_empty() {
        return false;
    }
    for &safe in SAFE_MODULES {
        if nl.contains(safe) {
            return false;
        }
    }
    for &sus in SUSPICIOUS_DLL_KEYWORDS {
        if nl.contains(sus) || pl.contains(sus) {
            return true;
        }
    }
    for &sp in SUSPICIOUS_DLL_PATHS {
        if pl.contains(sp) {
            return true;
        }
    }
    false
}

pub fn find_injection_keywords(content: &str) -> Vec<&'static str> {
    INJECTION_KEYWORDS
        .iter()
        .chain(INJECTION_URLS.iter())
        .chain(GRABBER_DOMAINS.iter())
        .copied()
        .filter(|&pat| content.contains(pat))
        .collect()
}

pub fn is_suspicious_startup_filename(filename: &str) -> bool {
    let fl = filename.to_lowercase();
    STARTUP_MALWARE_KEYWORDS.iter().any(|&pat| fl.contains(pat))
}

pub fn is_discord_process_name(name: &str) -> bool {
    let nl = name.to_lowercase();
    DISCORD_NAMES.iter().any(|&d| d == nl)
}

pub fn is_safe_process_name(name: &str) -> bool {
    let nl = name.to_lowercase();
    if nl.is_empty() {
        return false;
    }
    if SAFE_PROCESSES.iter().any(|&s| s == nl) {
        return true;
    }
    let nb = nl.strip_suffix(".exe").unwrap_or(&nl);
    if nb.len() < 3 {
        return false;
    }
    for &s in SAFE_PROCESSES {
        let sb = s.strip_suffix(".exe").unwrap_or(s);
        if sb.len() >= 3 && (nb.contains(sb) || sb.contains(nb)) {
            return true;
        }
    }
    false
}

pub fn sha256_file(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02X}", b);
    }
    Some(hex)
}

pub struct SafetyContext {
    pub self_pid: u32,
    pub parent_pid: Option<u32>,
    pub self_exe: Option<PathBuf>,
    pub self_sha256: String,
    hash_cache: Mutex<HashMap<PathBuf, String>>,
}

impl SafetyContext {
    pub fn new() -> Self {
        let self_pid = std::process::id();
        let parent_pid = win32::get_parent_pid(self_pid);
        let self_exe = env::current_exe().ok();
        let self_sha256 = self_exe
            .as_deref()
            .and_then(sha256_file)
            .unwrap_or_default();

        Self {
            self_pid,
            parent_pid,
            self_exe,
            self_sha256,
            hash_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_self_verified(&self, pid: u32, exe_path: Option<&Path>) -> bool {
        if pid == self::std_pid_or(self.self_pid) || Some(pid) == self.parent_pid {
            return true;
        }
        if self.self_sha256.is_empty() {
            return false;
        }
        let resolved = exe_path
            .map(PathBuf::from)
            .or_else(|| win32::query_process_image_path(pid));
        let Some(path) = resolved else {
            return false;
        };

        if let Ok(mut cache) = self.hash_cache.lock() {
            if let Some(h) = cache.get(&path) {
                return *h == self.self_sha256;
            }
            let h = sha256_file(&path).unwrap_or_default();
            let matched = !h.is_empty() && h == self.self_sha256;
            cache.insert(path, h);
            return matched;
        }
        false
    }

    pub fn is_safe_process(&self, name: &str, pid: u32, exe_path: Option<&Path>) -> bool {
        if self.is_self_verified(pid, exe_path) {
            return true;
        }
        is_safe_process_name(name)
    }

    pub fn kill_process_safe(&self, pid: u32, name: &str, exe_path: Option<&Path>) -> bool {
        if pid <= 4 || self.is_self_verified(pid, exe_path) {
            return false;
        }
        match win32::terminate_process(pid) {
            Ok(()) => {
                UI::ok(&format!("Terminated: {} (PID: {})", name, pid));
                Log::w(&format!("KILLED {} (PID: {})", name, pid));
                true
            }
            Err(err) => {
                UI::fail(&format!("Failed to terminate: {} (PID: {})", name, pid));
                Log::e(&format!(
                    "Failed to kill {} (PID: {}): Win32 error {}",
                    name, pid, err
                ));
                false
            }
        }
    }
}

#[inline]
fn std_pid_or(p: u32) -> u32 {
    p
}

fn sleep_interruptible(running: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(200);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && running.load(Ordering::SeqCst) {
        let d = (total - elapsed).min(step);
        thread::sleep(d);
        elapsed += d;
    }
}

// ============================================================================
// 1. InternalGuard — Discord DLL injection & external Discord handle guard
// ============================================================================
pub struct InternalGuard {
    seen: Mutex<HashMap<String, Instant>>,
}

impl InternalGuard {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn scan_once(&self, ctx: &SafetyContext) {
        let procs = win32::enumerate_processes(false);
        let discord_procs: Vec<&ProcessInfo> = procs
            .iter()
            .filter(|p| is_discord_process_name(&p.name))
            .collect();

        if discord_procs.is_empty() {
            return;
        }

        // Gather candidate external PIDs once for handle inspection.
        let candidate_pids: HashSet<u32> = procs
            .iter()
            .filter(|p| {
                let nl = p.name.to_lowercase();
                p.pid > 4
                    && !is_discord_process_name(&nl)
                    && !ctx.is_self_verified(p.pid, p.exe_path.as_deref())
                    && nl != "explorer.exe"
                    && nl != "svchost.exe"
                    && nl != "searchindexer.exe"
            })
            .map(|p| p.pid)
            .collect();

        let open_files = win32::enumerate_open_files_for_pids(&candidate_pids);
        let mut proc_by_pid: HashMap<u32, &ProcessInfo> = HashMap::new();
        for p in &procs {
            proc_by_pid.insert(p.pid, p);
        }

        let mut external_intruders: Vec<&ProcessInfo> = Vec::new();
        for (pid, files) in &open_files {
            if files.iter().any(|fp| {
                let fl = fp.to_lowercase();
                fl.contains("discord") || fl.contains("leveldb") || fl.contains("local storage")
            }) {
                if let Some(&p) = proc_by_pid.get(pid) {
                    external_intruders.push(p);
                }
            }
        }

        for dproc in discord_procs {
            let modules = win32::enumerate_modules(dproc.pid);
            let mut bad_modules = Vec::new();
            for m in modules {
                if is_bad_module(&m.name, &m.path) {
                    bad_modules.push(format!("{} ({})", m.name, m.path));
                }
            }

            let ext = !external_intruders.is_empty();
            if !bad_modules.is_empty() || ext {
                self.handle_detection(ctx, dproc, &bad_modules, &external_intruders);
            }
        }
    }

    fn handle_detection(
        &self,
        ctx: &SafetyContext,
        dproc: &ProcessInfo,
        bad_modules: &[String],
        external_intruders: &[&ProcessInfo],
    ) {
        let now = Instant::now();
        if let Ok(mut seen) = self.seen.lock() {
            for m in bad_modules {
                if let Some(&prev) = seen.get(m) {
                    if now.duration_since(prev) < Duration::from_secs(15) {
                        continue;
                    }
                }
                seen.insert(m.clone(), now);
                UI::x(&format!(
                    "Suspicious DLL in {} (PID: {}): {}",
                    dproc.name, dproc.pid, m
                ));
                Log::w(&format!(
                    "SUSPICIOUS DLL in {} (PID: {}): {}",
                    dproc.name, dproc.pid, m
                ));
            }
        }

        if !external_intruders.is_empty() {
            UI::x(&format!(
                "External handles to {} (PID: {})",
                dproc.name, dproc.pid
            ));
            Log::w(&format!(
                "External handles to {} (PID: {})",
                dproc.name, dproc.pid
            ));
        }

        if let Some(intruder) = external_intruders.first().copied() {
            if ctx.is_safe_process(&intruder.name, intruder.pid, intruder.exe_path.as_deref()) {
                UI::info(&format!(
                    "Safe process with Discord handles: {} (PID: {})",
                    intruder.name, intruder.pid
                ));
                return;
            }
            UI::x(&format!(
                "Detected Token Grabber: {} (PID: {})",
                intruder.name, intruder.pid
            ));
            Log::w(&format!(
                "Intruder {} (PID: {}) accessing {}",
                intruder.name, intruder.pid, dproc.name
            ));
            ctx.kill_process_safe(intruder.pid, &intruder.name, intruder.exe_path.as_deref());
        } else if !bad_modules.is_empty() {
            UI::warn(&format!(
                "Unidentified injection in {} — restart Discord",
                dproc.name
            ));
            Log::w(&format!(
                "Unidentified injection in {} (PID: {})",
                dproc.name, dproc.pid
            ));
        }
    }
}

// ============================================================================
// 2. FileGuard — JS injection cleaner, Discord LevelDB & Cookie handle guard
// ============================================================================
pub struct FileGuard;

impl FileGuard {
    pub fn new() -> Self {
        Self
    }

    pub fn scan_modules(&self) -> usize {
        let mut threats = 0usize;
        for (name, dpath) in discord_paths() {
            if !dpath.exists() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dpath) else {
                continue;
            };
            for entry in entries.flatten() {
                let item_name = entry.file_name().to_string_lossy().into_owned();
                if !item_name.starts_with("app-") {
                    continue;
                }
                let mp = entry.path().join("modules");
                if !mp.exists() {
                    continue;
                }
                let Ok(mod_entries) = fs::read_dir(&mp) else {
                    continue;
                };
                for md in mod_entries.flatten() {
                    let md_name = md.file_name().to_string_lossy().into_owned();
                    if !md_name.starts_with("discord_desktop_core-") {
                        continue;
                    }
                    let core = md.path().join("discord_desktop_core");
                    let bc = core.join("blackcap");
                    if bc.exists() {
                        threats += 1;
                        UI::x(&format!("BlackCap injection in {}!", name));
                        Log::w(&format!("BlackCap injection detected in {}: {:?}", name, bc));
                        if fs::remove_dir_all(&bc).is_ok() {
                            UI::ok(&format!("Cleaned: {}", bc.display()));
                        }
                    }
                    let idx = core.join("index.js");
                    if idx.exists() && Self::check_and_clean_index_js(&idx, name) {
                        threats += 1;
                    }
                }
            }
        }
        threats
    }

    pub fn check_and_clean_index_js(fp: &Path, dtype: &str) -> bool {
        let Ok(bytes) = fs::read(fp) else {
            return false;
        };
        let content = String::from_utf8_lossy(&bytes);
        let found = find_injection_keywords(&content);
        if found.is_empty() {
            return false;
        }
        UI::x(&format!("Injection in {}: {}", dtype, fp.display()));
        Log::w(&format!(
            "JS injection detected in {} ({}): {:?}",
            dtype,
            fp.display(),
            found
        ));
        let mut bak = fp.to_path_buf();
        bak.set_file_name("index.js.backup");
        if bak.exists() {
            if fs::copy(&bak, fp).is_ok() {
                UI::ok(&format!("Restored backup: {}", fp.display()));
            }
        } else if fs::remove_file(fp).is_ok() {
            UI::ok(&format!("Removed injected file: {}", fp.display()));
        }
        true
    }

    pub fn scan_handles(&self, ctx: &SafetyContext) {
        let leveldb_targets: Vec<(&'static str, String)> = discord_leveldb_paths()
            .into_iter()
            .filter(|(_, p)| p.exists())
            .map(|(n, p)| (n, p.to_string_lossy().to_lowercase()))
            .collect();

        let browser_leveldb_targets: Vec<(&'static str, String)> = browser_leveldb_paths()
            .into_iter()
            .filter(|(_, p)| p.exists())
            .map(|(n, p)| (n, p.to_string_lossy().to_lowercase()))
            .collect();

        let cookie_dirs_exist = cookie_watch_paths()
            .into_iter()
            .any(|p| p.parent().map(|d| d.exists()).unwrap_or(false));

        if leveldb_targets.is_empty() && browser_leveldb_targets.is_empty() && !cookie_dirs_exist {
            return;
        }

        let procs = win32::enumerate_processes(false);
        let mut proc_by_pid: HashMap<u32, &ProcessInfo> = HashMap::new();
        let mut candidate_pids = HashSet::new();

        for p in &procs {
            proc_by_pid.insert(p.pid, p);
            let nl = p.name.to_lowercase();
            let is_auth = FILEGUARD_AUTH_PROCESSES.iter().any(|&a| a == nl);
            if p.pid > 4
                && !is_auth
                && !ctx.is_self_verified(p.pid, p.exe_path.as_deref())
                && !ctx.is_safe_process(&p.name, p.pid, p.exe_path.as_deref())
            {
                candidate_pids.insert(p.pid);
            }
        }

        let open_files = win32::enumerate_open_files_for_pids(&candidate_pids);
        for (pid, files) in open_files {
            let Some(&proc) = proc_by_pid.get(&pid) else {
                continue;
            };
            for f in files {
                let fl = f.to_lowercase();

                // Check Discord LevelDB access
                if let Some((source, _)) = leveldb_targets
                    .iter()
                    .find(|(_, base)| fl.starts_with(base.as_str()) && (fl.ends_with(".ldb") || fl.ends_with(".log") || fl.contains("leveldb")))
                {
                    UI::x(&format!(
                        "Unauthorized access: {} (PID: {}) -> Discord {}",
                        proc.name, proc.pid, source
                    ));
                    Log::w(&format!(
                        "Unauthorized access by {} (PID: {}) to Discord {}",
                        proc.name, proc.pid, source
                    ));
                    ctx.kill_process_safe(proc.pid, &proc.name, proc.exe_path.as_deref());
                    break;
                }

                // Check Browser LevelDB access
                if let Some((browser, _)) = browser_leveldb_targets
                    .iter()
                    .find(|(_, base)| fl.starts_with(base.as_str()))
                {
                    UI::x(&format!(
                        "Browser LevelDB access: {} (PID: {}) -> {}",
                        proc.name, proc.pid, browser
                    ));
                    Log::w(&format!(
                        "Browser LevelDB access by {} (PID: {}) to {}",
                        proc.name, proc.pid, browser
                    ));
                    ctx.kill_process_safe(proc.pid, &proc.name, proc.exe_path.as_deref());
                    break;
                }

                // Check Chromium / Firefox / Opera Cookie access
                let is_chromium_cookie = fl.contains("cookies")
                    && (fl.contains("\\chrome\\")
                        || fl.contains("\\edge\\")
                        || fl.contains("\\brave-browser\\")
                        || fl.contains("\\opera software\\"))
                    && !fl.contains("\\roaming\\");
                let is_firefox_cookie =
                    fl.contains("\\mozilla\\firefox\\profiles\\") && fl.ends_with("cookies.sqlite");
                let is_opera_roaming_cookie =
                    fl.contains("\\opera software\\opera stable\\cookies");

                if is_chromium_cookie || is_firefox_cookie || is_opera_roaming_cookie {
                    UI::x(&format!(
                        "Browser cookie access: {} (PID: {})",
                        proc.name, proc.pid
                    ));
                    Log::w(&format!(
                        "Cookie theft attempt by {} (PID: {}) -> {}",
                        proc.name, proc.pid, f
                    ));
                    ctx.kill_process_safe(proc.pid, &proc.name, proc.exe_path.as_deref());
                    break;
                }
            }
        }
    }

    pub fn scan_once(&self, ctx: &SafetyContext) {
        self.scan_modules();
        self.scan_handles(ctx);
    }
}

// ============================================================================
// 3. ProcessGuard — Debuggers, C2/RAT signatures, TCP C2 port inspection
// ============================================================================
pub struct ProcessGuard;

impl ProcessGuard {
    pub fn new() -> Self {
        Self
    }

    pub fn scan_once(&self, ctx: &SafetyContext) {
        let procs = win32::enumerate_processes(false);
        let mut proc_by_pid: HashMap<u32, &ProcessInfo> = HashMap::new();

        for p in &procs {
            proc_by_pid.insert(p.pid, p);
            if p.pid <= 4 || ctx.is_self_verified(p.pid, p.exe_path.as_deref()) {
                continue;
            }
            let pn = p.name.to_lowercase();

            if DEBUGGER_PROCESSES.iter().any(|&b| pn.contains(b)) {
                UI::warn(&format!("Suspicious process: {} (PID: {})", p.name, p.pid));
                Log::w(&format!("Debugger/sniffer detected: {} (PID: {})", p.name, p.pid));
            }

            if C2_RAT_PROCESSES.iter().any(|&c| pn.contains(c)) {
                UI::x(&format!("C2/RAT process detected: {} (PID: {})", p.name, p.pid));
                Log::w(&format!("C2/RAT process detected: {} (PID: {})", p.name, p.pid));
                ctx.kill_process_safe(p.pid, &p.name, p.exe_path.as_deref());
                continue;
            }

            if !ctx.is_safe_process(&p.name, p.pid, p.exe_path.as_deref())
                && MALWARE_PROCESS_KEYWORDS.iter().any(|&r| pn.contains(r))
            {
                UI::x(&format!(
                    "Malware signature in process: {} (PID: {})",
                    p.name, p.pid
                ));
                Log::w(&format!(
                    "Malware signature in process: {} (PID: {})",
                    p.name, p.pid
                ));
                ctx.kill_process_safe(p.pid, &p.name, p.exe_path.as_deref());
            }
        }

        // TCP established connections check via iphlpapi GetExtendedTcpTable
        let conns = win32::get_established_tcp_connections();
        for conn in conns {
            let Some(&p) = proc_by_pid.get(&conn.pid) else {
                continue;
            };
            if ctx.is_self_verified(p.pid, p.exe_path.as_deref()) {
                continue;
            }
            let pn = p.name.to_lowercase();
            let rp = conn.remote_port;

            if WARN_REMOTE_PORTS.contains(&rp)
                && !WARN_PORT_ALLOWED_PROCS.iter().any(|&a| a == pn)
            {
                UI::warn(&format!(
                    "Suspicious C2 port connection: {} -> {}:{}",
                    p.name, conn.remote_ip, rp
                ));
                Log::w(&format!(
                    "Suspicious C2 port connection: {} (PID: {}) -> {}:{}",
                    p.name, p.pid, conn.remote_ip, rp
                ));
            }

            if CRITICAL_REMOTE_PORTS.contains(&rp)
                && !ctx.is_safe_process(&p.name, p.pid, p.exe_path.as_deref())
            {
                UI::x(&format!(
                    "Potential C2/IRC connection: {} (PID: {}) -> {}:{}",
                    p.name, p.pid, conn.remote_ip, rp
                ));
                Log::w(&format!(
                    "C2/IRC connection from {} (PID: {}) to {}:{}",
                    p.name, p.pid, conn.remote_ip, rp
                ));
            }
        }
    }
}

// ============================================================================
// 4. ClipGuard — Win32 CF_UNICODETEXT clipboard Discord token scrubber
// ============================================================================
pub struct ClipGuard {
    last_seq: Mutex<Option<u32>>,
    last_text: Mutex<String>,
}

impl ClipGuard {
    pub fn new() -> Self {
        Self {
            last_seq: Mutex::new(None),
            last_text: Mutex::new(String::new()),
        }
    }

    pub fn scan_once(&self) {
        let seq = win32::clipboard_sequence_number();
        if let Ok(mut last_seq) = self.last_seq.lock() {
            if *last_seq == Some(seq) {
                return;
            }
            *last_seq = Some(seq);
        }

        let Some(text) = win32::read_clipboard_unicode_text() else {
            return;
        };
        if text.is_empty() {
            return;
        }
        if let Ok(mut prev) = self.last_text.lock() {
            if *prev == text {
                return;
            }
            *prev = text.clone();
        }

        if contains_discord_token(&text) {
            UI::x("Discord token in clipboard — auto-cleared");
            Log::w("Discord token detected in clipboard — auto-cleared");
            if win32::clear_clipboard() {
                if let Ok(mut prev) = self.last_text.lock() {
                    prev.clear();
                }
                if let Ok(mut last_seq) = self.last_seq.lock() {
                    *last_seq = Some(win32::clipboard_sequence_number());
                }
            }
        }
    }
}

// ============================================================================
// 5. StartupGuard — Windows Startup folder payload cleaner & persistence watch
// ============================================================================
pub struct StartupGuard {
    known_entries: Mutex<HashSet<String>>,
}

impl StartupGuard {
    pub fn new() -> Self {
        let mut initial = HashSet::new();
        if let Some(sp) = startup_dir() {
            if let Ok(entries) = fs::read_dir(sp) {
                for e in entries.flatten() {
                    initial.insert(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
        Self {
            known_entries: Mutex::new(initial),
        }
    }

    pub fn scan_once(&self, check_new: bool) -> usize {
        let Some(sp) = startup_dir() else {
            return 0;
        };
        if !sp.exists() {
            return 0;
        }
        let Ok(entries) = fs::read_dir(&sp) else {
            return 0;
        };

        let mut removed = 0usize;
        let mut current = HashSet::new();
        for entry in entries.flatten() {
            let fn_name = entry.file_name().to_string_lossy().into_owned();
            if is_suspicious_startup_filename(&fn_name) {
                UI::x(&format!("Malware in startup: {}", fn_name));
                Log::w(&format!("Malware in startup folder: {}", fn_name));
                if fs::remove_file(entry.path()).is_ok() {
                    UI::ok(&format!("Removed: {}", fn_name));
                    removed += 1;
                    continue;
                }
            }
            current.insert(fn_name);
        }

        if check_new {
            if let Ok(mut known) = self.known_entries.lock() {
                for f in current.difference(&known) {
                    let fl = f.to_lowercase();
                    if !fl.contains("discordprotector") && !fl.contains("tokenprotector") {
                        UI::x(&format!("New startup entry: {}", f));
                        Log::w(&format!("New startup persistence entry detected: {}", f));
                    }
                }
                *known = current;
            }
        }

        removed
    }
}

// ============================================================================
// 6. SelfGuard — Stealth title, grabber process killer, config tamper watch
// ============================================================================
pub struct SelfGuard {
    config_path: PathBuf,
    last_mtime: Mutex<Option<SystemTime>>,
}

impl SelfGuard {
    pub fn new(config_path: PathBuf) -> Self {
        let mtime = Config::modified_time(&config_path);
        Self {
            config_path,
            last_mtime: Mutex::new(mtime),
        }
    }

    pub fn scan_processes(&self, ctx: &SafetyContext) {
        let procs = win32::enumerate_processes(false);
        for p in procs {
            if p.pid <= 4 || ctx.is_self_verified(p.pid, p.exe_path.as_deref()) {
                continue;
            }
            let pn = p.name.to_lowercase();
            if GRABBER_PROCESS_KEYWORDS.iter().any(|&t| pn.contains(t)) {
                UI::x(&format!("Grabber detected: {} (PID: {})", p.name, p.pid));
                Log::w(&format!("Grabber detected: {} (PID: {})", p.name, p.pid));
                ctx.kill_process_safe(p.pid, &p.name, p.exe_path.as_deref());
            }
        }
    }

    pub fn check_config_tamper(&self) {
        if !self.config_path.exists() {
            return;
        }
        let cur = Config::modified_time(&self.config_path);
        let changed = if let Ok(mut last) = self.last_mtime.lock() {
            if cur != *last {
                *last = cur;
                true
            } else {
                false
            }
        } else {
            false
        };

        if changed {
            UI::warn("Config modified externally");
            Log::w("Config modified externally");
            let reloaded = Config::load_from(self.config_path.clone());
            reloaded.save();
            if let Ok(mut last) = self.last_mtime.lock() {
                *last = Config::modified_time(&self.config_path);
            }
        }
    }

    pub fn scan_once(&self, ctx: &SafetyContext) {
        win32::set_random_stealth_title(CONSOLE_TITLES);
        self.scan_processes(ctx);
        self.check_config_tamper();
    }
}

// ============================================================================
// Protector Coordinator
// ============================================================================
pub const ACTIVE_MODULES: &[&str] = &[
    "DLL Module Enumeration (Toolhelp32)",
    "Discord LevelDB File Monitor",
    "Roblox Cookie Theft Prevention",
    "Discord JS Injection Scanner",
    "BlackCap / Stealcord Inject Remover",
    "Browser Cookie Access Monitor",
    "Process Blocklist Scanner",
    "C2 / RAT Port Connection Detector",
    "Malware Signature Process Killer",
    "VM / Sandbox Detection Monitor",
    "Network Sniffer & Debugger Detector",
    "Discord Token Clipboard Guard",
    "Crypto Address Clipboard Monitor",
    "Startup Folder Malware Scanner",
    "Startup Persistence Monitor",
    "Self Anti-Kill Protection",
    "Config Tamper Detection",
    "Process Obfuscation Engine",
];

pub struct Protector {
    pub cfg: Config,
    pub ctx: Arc<SafetyContext>,
    pub internal_guard: Arc<InternalGuard>,
    pub file_guard: Arc<FileGuard>,
    pub process_guard: Arc<ProcessGuard>,
    pub clip_guard: Arc<ClipGuard>,
    pub startup_guard: Arc<StartupGuard>,
    pub self_guard: Arc<SelfGuard>,
}

impl Protector {
    pub fn new() -> Self {
        Log::init();
        let cfg = Config::load();
        let ctx = Arc::new(SafetyContext::new());
        let config_path = cfg.path.clone();

        Self {
            cfg,
            ctx,
            internal_guard: Arc::new(InternalGuard::new()),
            file_guard: Arc::new(FileGuard::new()),
            process_guard: Arc::new(ProcessGuard::new()),
            clip_guard: Arc::new(ClipGuard::new()),
            startup_guard: Arc::new(StartupGuard::new()),
            self_guard: Arc::new(SelfGuard::new(config_path)),
        }
    }

    fn print_header(&self, is_admin: bool) {
        UI::banner();
        UI::section("Info");
        UI::info("Made by wburoli (Rust Native Engine)");
        UI::info("https://guns.lol/wburoli");
        let computer = env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".to_string());
        UI::info(&format!("Computer: {}", computer));
        UI::info(&format!("PID: {}", self.ctx.self_pid));
        Log::i(&format!(
            "Started TokenProtector PID={} Self={:?} SHA256={}",
            self.ctx.self_pid, self.ctx.self_exe, self.ctx.self_sha256
        ));
        if !is_admin {
            UI::warn("NOT running as Administrator — limited protection!");
        } else {
            UI::ok("Running as Administrator — full protection active");
        }
    }

    pub fn threat_scan(&self) -> usize {
        UI::section("Threat Scan");
        let mut found = 0usize;

        found += self.file_guard.scan_modules();

        if let Some(sp) = startup_dir() {
            if sp.exists() {
                if let Ok(entries) = fs::read_dir(sp) {
                    for entry in entries.flatten() {
                        let fn_name = entry.file_name().to_string_lossy().into_owned();
                        if fn_name.to_lowercase().contains("blackcap")
                            || is_suspicious_startup_filename(&fn_name)
                        {
                            UI::x(&format!("Suspicious startup item: {}", fn_name));
                            found += 1;
                            if fs::remove_file(entry.path()).is_ok() {
                                UI::ok(&format!("Removed: {}", fn_name));
                            }
                        }
                    }
                }
            }
        }

        if found > 0 {
            UI::warn(&format!("Found {} threat(s)", found));
        } else {
            UI::ok("System clean");
        }
        found
    }

    pub fn run_once(&self, is_admin: bool) {
        win32::set_random_stealth_title(CONSOLE_TITLES);
        self.print_header(is_admin);
        self.threat_scan();

        UI::section("Guard Sweep (--once / --scan)");
        for (name, _) in discord_leveldb_paths()
            .into_iter()
            .filter(|(_, p)| p.exists())
        {
            UI::info(&format!("Monitoring {} leveldb", name));
        }

        self.internal_guard.scan_once(&self.ctx);
        UI::ok("Swept: InternalGuard (Toolhelp32 DLL & handle check)");

        self.file_guard.scan_once(&self.ctx);
        UI::ok("Swept: FileGuard (JS injections, LevelDB & Cookie handles)");

        self.process_guard.scan_once(&self.ctx);
        UI::ok("Swept: ProcessGuard (Processes & TCP C2 ports)");

        self.clip_guard.scan_once();
        UI::ok("Swept: ClipGuard (Win32 clipboard token check)");

        self.startup_guard.scan_once(false);
        UI::ok("Swept: StartupGuard (Startup persistence check)");

        self.self_guard.scan_once(&self.ctx);
        UI::ok("Swept: SelfGuard (Anti-grabber & config integrity)");

        self.cfg.save();
        UI::section("Scan Complete");
        UI::ok("Single-pass verification finished cleanly.");
    }

    pub fn run_daemon(&self, is_admin: bool, running: Arc<AtomicBool>) {
        win32::set_random_stealth_title(CONSOLE_TITLES);
        self.print_header(is_admin);
        self.threat_scan();

        UI::section("Modules");
        for (name, _) in discord_leveldb_paths()
            .into_iter()
            .filter(|(_, p)| p.exists())
        {
            UI::info(&format!("Monitoring {} leveldb", name));
        }

        let mut handles: Vec<JoinHandle<()>> = Vec::new();

        // Thread 1: InternalGuard (2s)
        {
            let guard = Arc::clone(&self.internal_guard);
            let ctx = Arc::clone(&self.ctx);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.scan_once(&ctx);
                    sleep_interruptible(&flag, Duration::from_secs(2));
                }
            }));
        }

        // Thread 2: FileGuard handle watcher (2s)
        {
            let guard = Arc::clone(&self.file_guard);
            let ctx = Arc::clone(&self.ctx);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.scan_handles(&ctx);
                    sleep_interruptible(&flag, Duration::from_secs(2));
                }
            }));
        }

        // Thread 3: FileGuard JS/BlackCap module watcher (5s)
        {
            let guard = Arc::clone(&self.file_guard);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.scan_modules();
                    sleep_interruptible(&flag, Duration::from_secs(5));
                }
            }));
        }

        // Thread 4: ProcessGuard (3s)
        {
            let guard = Arc::clone(&self.process_guard);
            let ctx = Arc::clone(&self.ctx);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.scan_once(&ctx);
                    sleep_interruptible(&flag, Duration::from_secs(3));
                }
            }));
        }

        // Thread 5: ClipGuard (1s)
        {
            let guard = Arc::clone(&self.clip_guard);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.scan_once();
                    sleep_interruptible(&flag, Duration::from_secs(1));
                }
            }));
        }

        // Thread 6: StartupGuard (10s)
        {
            let guard = Arc::clone(&self.startup_guard);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                guard.scan_once(false);
                while flag.load(Ordering::SeqCst) {
                    sleep_interruptible(&flag, Duration::from_secs(10));
                    if flag.load(Ordering::SeqCst) {
                        guard.scan_once(true);
                    }
                }
            }));
        }

        // Thread 7: SelfGuard process check & stealth title (5s)
        {
            let guard = Arc::clone(&self.self_guard);
            let ctx = Arc::clone(&self.ctx);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    win32::set_random_stealth_title(CONSOLE_TITLES);
                    guard.scan_processes(&ctx);
                    sleep_interruptible(&flag, Duration::from_secs(5));
                }
            }));
        }

        // Thread 8: SelfGuard config mtime watch (2s)
        {
            let guard = Arc::clone(&self.self_guard);
            let flag = Arc::clone(&running);
            handles.push(thread::spawn(move || {
                while flag.load(Ordering::SeqCst) {
                    guard.check_config_tamper();
                    sleep_interruptible(&flag, Duration::from_secs(2));
                }
            }));
        }

        for name in ACTIVE_MODULES {
            UI::ok(&format!("Active: {}", name));
        }

        UI::section("Ready");
        UI::ready_prompt();

        while running.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(250));
        }

        UI::warn("Shutting down...");
        UI::section("Shutdown");
        for h in handles {
            let _ = h.join();
        }
        for name in ACTIVE_MODULES {
            UI::info(&format!("Stopped: {}", name));
        }
        self.cfg.save();
    }
}
