use std::env;
use std::path::PathBuf;

pub const CONSOLE_TITLES: &[&str] = &[
    "WindowsHostManager",
    "ServiceHostManager",
    "SystemConfigurationHelper",
];

pub const DISCORD_NAMES: &[&str] = &[
    "discord.exe",
    "discordcanary.exe",
    "discordptb.exe",
    "discorddevelopment.exe",
];

pub const DISCORD_FOLDER_NAMES: &[&str] = &[
    "discord",
    "discordcanary",
    "discordptb",
    "discorddevelopment",
    "lightcord",
];

pub const INJECTION_URLS: &[&str] = &[
    "raw.githubusercontent.com/KSCHdsc/BlackCap-Inject",
    "raw.githubusercontent.com/lol1234501/asdadadsd1231",
];

pub const GRABBER_DOMAINS: &[&str] = &[
    "discord.gg/stealcord",
    "t.me/stealcord",
    "github.com/KSCHdsc",
    "guns.lol/stealcord",
];

pub const INJECTION_KEYWORDS: &[&str] = &[
    "webhook",
    "WEBHOOK",
    "%WEBHOOK%",
    "blackcap",
    "BlackCap",
    "KSCH",
    "github.com/KSCHdsc",
    "stealcord",
    "discord.gg/stealcord",
    "t.me/stealcord",
    "lol1234501",
];

pub const SUSPICIOUS_DLL_KEYWORDS: &[&str] = &[
    "inject",
    "hook",
    "grabber",
    "stealer",
    "token",
    "spy",
    "logger",
    "keylog",
    "dllmain",
    "bypass",
    "payload",
    "blackcap",
    "ksch",
];

pub const SUSPICIOUS_DLL_PATHS: &[&str] = &[
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\onedrive\\",
    "\\appdata\\local\\temp\\",
];

pub const SAFE_MODULES: &[&str] = &[
    "discord",
    "discord_",
    "electron",
    "ffmpeg",
    "vk_swiftshader",
    "libegl",
    "libglesv2",
    "windows.",
    "system32",
    "syswow64",
    "kernel32",
    "kernelbase",
    "ntdll",
    "user32",
    "gdi32",
    "shell32",
    "ole32",
    "combase",
    "comctl32",
    "msvcp",
    "msvcr",
    "vcruntime",
    "ucrtbase",
    "d3d",
    "dxgi",
    "d2d1",
    "dwrite",
    "dcomp",
    "opengl32",
    "glu32",
    "winmm",
    "dsound",
    "mmdevapi",
    "audioses",
    "setupapi",
    "advapi32",
    "crypt32",
    "secur32",
    "bcrypt",
    "ncrypt",
    "ws2_32",
    "winhttp",
    "dwmapi",
    "uxtheme",
    "msimg32",
    "gdiplus",
    "shlwapi",
    "propsys",
    "version",
    "iphlpapi",
    "powrprof",
    "profapi",
    "usp10",
    "win32u",
    "clbcatq",
    "dataexchange",
    "twinapi",
    "windows.storage",
    "windows.ui",
    "windows.shell",
    "sapi",
    "msctf",
    "textinputframework",
    "netapi32",
    "netutils",
    "srvcli",
    "wkscli",
    "wintrust",
    "msasn1",
    "cryptsp",
    "rsaenh",
    "webauthn",
    "schannel",
    "ncryptsslp",
    "dbghelp",
    "imagehlp",
    "wldp",
    "wtsapi32",
    "winsta",
    "discord_desktop_core",
    "discord_voice",
    "discord_utils",
    "discord_game_sdk",
    "discord_cloudsync",
];

pub const SAFE_PROCESSES: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "textinputhost.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "conhost.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "spoolsv.exe",
    "wininit.exe",
    "msedgewebview2.exe",
    "msedge.exe",
    "microsoftedge.exe",
    "microsoftedgecp.exe",
    "microsoftedgesh.exe",
    "nvcontainer.exe",
    "nvdisplay.container.exe",
    "nvidia share.exe",
    "nvidia overlay.exe",
    "nvsphelper64.exe",
    "nvspcaps.exe",
    "code.exe",
    "devenv.exe",
    "msbuild.exe",
    "pycharm64.exe",
    "idea64.exe",
    "webstorm64.exe",
    "rider64.exe",
    "clion64.exe",
    "goland64.exe",
    "sublime_text.exe",
    "notepad++.exe",
    "steam.exe",
    "steamservice.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "epicwebhelper.exe",
    "battle.net.exe",
    "ubisoftconnect.exe",
    "upc.exe",
    "origin.exe",
    "eadesktop.exe",
    "goggalaxy.exe",
    "riotclientservices.exe",
    "riotclientux.exe",
    "hydra.exe",
    "overwolf.exe",
    "overwolflauncher.exe",
    "curseforge.exe",
    "ftbapp.exe",
    "gdlauncher.exe",
    "techniclauncher.exe",
    "tlauncher.exe",
    "discordoverlay.exe",
    "obs64.exe",
    "obs32.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
    "spotify.exe",
    "slack.exe",
    "teams.exe",
    "skype.exe",
    "zoom.exe",
    "whatsapp.exe",
    "calculatorapp.exe",
    "notepad.exe",
    "mspaint.exe",
    "razer central.exe",
    "razersynapseservice.exe",
    "logitechgamingservices.exe",
    "lghub.exe",
    "lcore.exe",
    "ghub.exe",
    "corsair.service.exe",
    "icue.exe",
];

pub const FILEGUARD_AUTH_PROCESSES: &[&str] = &[
    "discord.exe",
    "discordcanary.exe",
    "discordptb.exe",
    "discorddevelopment.exe",
    "discordprotector.exe",
    "tokenprotector.exe",
    "python.exe",
    "pythonw.exe",
];

pub const DEBUGGER_PROCESSES: &[&str] = &[
    "httpdebuggerui",
    "wireshark",
    "fiddler",
    "processhacker",
    "ida64",
    "ollydbg",
    "pestudio",
    "x96dbg",
    "x32dbg",
    "ksdumper",
    "ksdumperclient",
    "charles",
    "http toolkit",
];

pub const C2_RAT_PROCESSES: &[&str] = &["meterpreter", "metasploit", "beacon", "cobalt"];

pub const MALWARE_PROCESS_KEYWORDS: &[&str] =
    &["rat", "backdoor", "trojan", "malware", "payload", "exploit"];

pub const GRABBER_PROCESS_KEYWORDS: &[&str] =
    &["blackcap", "token", "grabber", "stealer", "ksch"];

pub const STARTUP_MALWARE_KEYWORDS: &[&str] = &[
    "blackcap",
    "token",
    "grabber",
    "stealer",
    "keylogger",
    "rat",
    "trojan",
    "backdoor",
    "payload",
    "inject",
];

pub const WARN_REMOTE_PORTS: &[u16] = &[4444, 1337, 31337, 8080, 8443];
pub const WARN_PORT_ALLOWED_PROCS: &[&str] = &[
    "discord.exe",
    "discordcanary.exe",
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
];
pub const CRITICAL_REMOTE_PORTS: &[u16] = &[6667, 6697, 9999, 5555, 1177];

pub fn app_base_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub fn appdata_dir() -> Option<PathBuf> {
    env::var_os("APPDATA").map(PathBuf::from)
}

pub fn localappdata_dir() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

pub fn discord_paths() -> Vec<(&'static str, PathBuf)> {
    let Some(appdata) = appdata_dir() else {
        return Vec::new();
    };
    DISCORD_FOLDER_NAMES
        .iter()
        .map(|&name| (name, appdata.join(name)))
        .collect()
}

pub fn discord_leveldb_paths() -> Vec<(&'static str, PathBuf)> {
    discord_paths()
        .into_iter()
        .map(|(name, p)| (name, p.join("Local Storage").join("leveldb")))
        .collect()
}

pub fn browser_leveldb_paths() -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    if let Some(local) = localappdata_dir() {
        out.push((
            "chrome",
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Local Storage")
                .join("leveldb"),
        ));
        out.push((
            "brave",
            local
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Local Storage")
                .join("leveldb"),
        ));
        out.push((
            "edge",
            local
                .join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Local Storage")
                .join("leveldb"),
        ));
    }
    if let Some(appdata) = appdata_dir() {
        out.push((
            "opera",
            appdata
                .join("Opera Software")
                .join("Opera Stable")
                .join("Local Storage")
                .join("leveldb"),
        ));
        out.push((
            "operagx",
            appdata
                .join("Opera Software")
                .join("Opera GX Stable")
                .join("Local Storage")
                .join("leveldb"),
        ));
    }
    out
}

pub fn cookie_watch_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(local) = localappdata_dir() {
        out.push(
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Network")
                .join("Cookies"),
        );
        out.push(
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Cookies"),
        );
        out.push(
            local
                .join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Network")
                .join("Cookies"),
        );
        out.push(
            local
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Network")
                .join("Cookies"),
        );
    }
    if let Some(appdata) = appdata_dir() {
        out.push(appdata.join("Mozilla").join("Firefox").join("Profiles"));
        out.push(
            appdata
                .join("Opera Software")
                .join("Opera Stable")
                .join("Cookies"),
        );
    }
    out
}

pub fn startup_dir() -> Option<PathBuf> {
    appdata_dir().map(|a| {
        a.join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
    })
}
