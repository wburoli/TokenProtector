# 🛡️ TokenProtector

> **Lightweight native Rust Windows background guard protecting Discord installations, browser cookie stores, clipboard tokens, and Startup entries.**

![Rust](https://img.shields.io/badge/Built%20With-Rust-000000?style=flat-square&logo=rust)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-18181B?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-3F3F46?style=flat-square)

---

## 🚀 How to Use

1. **Run as Administrator (Recommended)**
   - Right-click **`TokenProtector.exe`** → **Run as administrator** (or run from an elevated terminal) so Windows allows inspecting open file handles and DLL modules across all processes.
2. **Choose Daemon Mode or One-Time Scan**
   - **Continuous Protection**: Double-click `TokenProtector.exe` (no flags) to run an immediate threat sweep and then watch in the background until you press **`Ctrl+C`**.
   - **Quick Check**: Run `TokenProtector.exe --scan` to inspect running Discord processes, `discord_desktop_core\index.js`, browser cookie handles, Startup folder, TCP ports, and clipboard once, then exit.
3. **What Happens Automatically While Running**
   - Cleans `blackcap` / webhook injections out of Discord's `discord_desktop_core` and restores `.backup` if found.
   - Alerts on or terminates suspicious DLL injectors, RAT/stealer process names, and unauthorized handles touching `leveldb` or browser `Cookies`.
   - Scrubs exposed Discord token patterns from your clipboard automatically.
   - Writes daily logs to `logs\protector_YYYYMMDD.log` (automatically pruning logs older than 30 days).

### CLI Options
```text
TokenProtector.exe [OPTIONS]
  (default)      Run continuous real-time protection daemon (Ctrl+C to stop)
  --scan         Perform immediate sweep across all 6 guards and exit
  --once         Run single sweep and exit
  --help, -h     Show CLI help
```

---

## 🛠️ Build From Source

```bash
cargo test
cargo build --release
```

---

## 📄 License

Open source under the [MIT License](LICENSE). Built by **wburoli**.
