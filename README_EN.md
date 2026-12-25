<div align="center">

<img src="icon.png" alt="Kiba Logo" width="128" height="128" />

# KIBA

### Local PE X-Ray Scanner, Static Installer Unpacker & AI Security Auditor for Windows

*Purpose-built for inspecting game folders, mods, repacks, patches, and third-party software — without uploading your files to the cloud.*

[![Version](https://img.shields.io/badge/version-1.2.0-3b82f6?style=for-the-badge)](https://github.com/Zawaaka/Kiba/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/Zawaaka/Kiba/releases/latest)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)

[Русская версия](README.md) · [Download Release](https://github.com/Zawaaka/Kiba/releases/latest) · [Screenshots](#screenshots) · [Report an Issue](https://github.com/Zawaaka/Kiba/issues) [sponsor](https://boosty.to/zawaka/donate) 

</div>

---

## Screenshots

### Main Scanner View

<img width="932" height="618" alt="image" src="https://github.com/user-attachments/assets/5844a63a-bd7d-45b1-ad5c-97015d2cb54f" /> 

---

### File Inspector & AI Analysis

<img width="653" height="595" alt="image" src="https://github.com/user-attachments/assets/0c8c9e76-036e-4b6b-87b8-e04a83949222" />

---

### Live System Audit

<img width="932" height="615" alt="image" src="https://github.com/user-attachments/assets/014f0624-a0ba-47de-b1ab-9f1986cc1595" />

---

### Settings & Quarantine

<img width="932" height="615" alt="image" src="https://github.com/user-attachments/assets/28a140c8-602f-4393-a16b-ddb25c3d5b40" />

---

<img width="932" height="615" alt="image" src="https://github.com/user-attachments/assets/0827bb16-3729-496e-8c83-881e719537f4" />

---

## Why Kiba?

Traditional antivirus suites either blindly quarantine harmless game cracks and engine runtimes (`UnityPlayer.dll`, `ISDone.dll`, `steam_api64.dll`), or miss info-stealers and miners buried inside installers and helper scripts. Uploading multi-gigabyte game directories to VirusTotal is impractical, and checking every binary by hand takes forever.

**Kiba solves this in a single pass:**
1. **Instantly filters out trusted software** using Windows cryptographic signatures (WinTrust API) and a customizable publisher whitelist.
2. **Statically unpacks installers and archives** — extracts nested executables and scripts from `.msi`, NSIS, Inno Setup, `.7z`, `.zip`, and `.cab` packages without running them.
3. **X-rays binaries and scripts locally** — computes Shannon entropy, scans for sensitive WinAPI imports, external IPs/domains, stealer/miner indicators, and obfuscated PowerShell commands.
4. **Queries VirusTotal smartly** — deduplicates files by SHA-256, rotates across a pool of multiple API keys, respects rate limits, and caches results in SQLite.
5. **Explains ambiguous detections with AI** — a built-in LLM malware analyst tells you in plain English what a file actually is, whether it poses a real threat, and whether you should quarantine it.

---

## Core Features

### 1. Multi-Stage Detection Pipeline
| Stage | Technology | What It Does |
| :--- | :--- | :--- |
| **Signature Check** | `WinTrust` + `Crypt32` | Verifies Authenticode certificate chains and publisher CNs. Files signed by Microsoft, Valve, NVIDIA, AMD, Unity, Epic Games, CD PROJEKT, etc. are marked **Clean** without spending VT quota. |
| **PE-Xray** | Static PE Analyzer | Computes Shannon entropy (`> 7.2` flags packers/crypters), detects dangerous WinAPI calls (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `SetWindowsHookEx`, etc.), extracts external URLs, and spots stealer/miner markers (`tdata`, `Login Data`, `Local State`, `stratum+tcp`, `Wallet`). |
| **Script Heuristics** | Regex / Token Engine | Inspects `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.py`, `.rpy`, `.lua`, `.reg`, and `.lnk` files for encoded PowerShell payloads (`-enc`), stealth downloaders, and Windows Defender exclusion tampering (`Add-MpPreference`). |
| **VirusTotal Pool** | VT API v3 + SQLite | Deduplicates identical files by SHA-256, load-balances requests across multiple API keys (4 req/min per key), and stores verdicts locally. |

### 2. Static Installer Unpacking (Zero Execution)
Kiba inspects what is inside an installer before you ever click *Next*:
* **MSI:** Two-pass extraction of both the package and embedded `MSCF` CAB archives via `7-Zip`.
* **NSIS:** Extracts bundled executables and scripts via `7-Zip`.
* **Inno Setup:** Full extraction of embedded binaries and `.iss` scripts via `innounp.exe`.
* **Archives:** `.7z`, `.zip`, and `.cab` filtered by executable/script extensions, protected against zip-bombs with a strict 500 MB extraction cap and timeout.

### 3. Live System Audit
A dedicated mode for auditing active processes and persistence mechanisms on your machine:
* **Running Processes:** Inspects executables behind every active PID with duplicate grouping.
* **Registry Autorun:** Scans `Run`, `RunOnce`, and `Policies\Explorer\Run` under both `HKCU` and `HKLM` (including `WOW6432Node` for 32-bit entries).
* **Startup Folders:** Inspects files and resolves target paths/arguments inside user and system `.lnk` shortcuts.
* **Task Scheduler:** Audits active third-party `schtasks` entries (skipping built-in Microsoft system tasks).

### 4. AI Inspector (OpenAI-Compatible API)
Click **Run AI analysis** on any suspicious binary, crack, or unknown file:
* The LLM receives the file name, anonymized path, byte size, signature status, VirusTotal detections, PE-Xray telemetry (entropy, imports, URLs), and up to 4 KB of extracted strings or script source.
* System instructions are tuned to recognize legitimate game engine runtimes (`UnityPlayer.dll`, `node.dll`, `nw.dll`, `mono-2.0-bdwgc.dll`) and repack decompressors (`ISDone.dll`, `unarc.dll`, `cls-lolz.exe`), avoiding false alarm panic while immediately flagging real stealers or miners.
* Works out of the box with **Groq API** (default `openai/gpt-oss-120b`), **Ollama / LM Studio** (`localhost`), or any OpenAI-compatible endpoint.

### 5. Windows Integration & Workflow
* **Explorer Context Menu:** One-click registration in Settings via `HKCU` (no administrator rights required).
* **Drag & Drop + Multi-Folder Scan:** Drop multiple game directories, standalone binaries, or installers at once and filter results by root folder.
* **Safe Quarantine:** Moves threats into an isolated vault with SHA-256 integrity checks and one-click restore back to the original path.
* **CSV Export:** Exports full scan reports with built-in CSV formula injection protection.
* **Bilingual UI:** Instant **EN / RU** toggle right in the title bar.

---

## Quick Start

### Option 1: Prebuilt Executable (Recommended)
1. Download the latest `Kiba.exe` from [Releases](https://github.com/Zawaaka/Kiba/releases/latest).
2. Run it directly — Kiba is fully portable and stores its SQLite cache, settings, and quarantine vault inside a local `data/` folder.
3. Open **Settings**:
   * Paste one or more free [VirusTotal](https://www.virustotal.com/) API keys.
   * *(Optional)* Add a [Groq](https://console.groq.com/) API key or point to a local LLM server to enable AI inspection.

### Option 2: Run from Source
Requires **Windows 10 / 11** and **Python 3.10+**.

```bash
git clone https://github.com/Zawaaka/Kiba.git
cd Kiba
pip install -r requirements.txt
python main.py
```
*(You can also launch it via `start.bat`)*

### Building a Standalone `.exe`
To package Kiba into a single executable using PyInstaller, run:
```bash
build.bat
```

---

## Optional External Tools

| Tool | Purpose | Setup |
| :--- | :--- | :--- |
| **7-Zip** (`7z.exe`) | Unpacking `.msi`, NSIS, `.7z`, `.zip`, and `.cab` files | Install to the default `Program Files-Zip` directory (Kiba locates it automatically via the Windows Registry or `PATH`). |
| **innounp** (`innounp.exe`) | Deep extraction of **Inno Setup** installers | Place `innounp.exe` next to `Kiba.exe` (or `main.py`), or add it to your system `PATH`. |

---

## Architecture & Security

Kiba is engineered around local-first privacy and defensive coding practices:
* **Zero File Uploads:** Your files never leave your machine. Only SHA-256 hashes are sent to VirusTotal.
* **AI Privacy & Prompt Injection Defense:** LLM requests are strictly manual. Your Windows username is stripped from paths (`~`), and file contents are sandboxed as untrusted data to prevent prompt injection.
* **Binary Hijacking Protection:** When resolving `7z.exe`, Kiba intentionally skips the current working directory next to the scanned installer.
* **Safe Shortcut Parsing:** Shortcut paths are passed via environment variables rather than interpolated into shell command strings.

### Project Structure
```text
Kiba/
├── backend/
│   ├── ai_inspector.py        # LLM integration (Groq / OpenAI-compatible)
│   ├── classifier.py          # Verdict classification & script signature matching
│   ├── context_menu.py        # HKCU Windows Explorer context menu integration
│   ├── database.py            # Thread-safe SQLite cache (VT, files, quarantine)
│   ├── installer_unpacker.py  # Static extraction for MSI, NSIS, Inno Setup, archives
│   ├── live_audit.py          # Running processes, registry, Startup & Task Scheduler audit
│   ├── pe_xray.py             # Shannon entropy, WinAPI imports, URL & marker scanner
│   ├── scanner.py             # Multi-threaded scan orchestrator & quarantine manager
│   ├── updater.py             # GitHub release checker & atomic .exe downloader
│   ├── vt_client.py           # VirusTotal API v3 client with key pool rotation
│   └── win_trust.py           # Direct WinVerifyTrust / Crypt32 bindings via ctypes
├── frontend/
│   ├── index.html             # Application layout
│   ├── style.css              # Dark theme & responsive grid
│   └── app.js                 # UI state, rendering & i18n (EN/RU)
├── main.py                    # Entry point & pywebview JS-Python bridge
├── build.bat                  # PyInstaller single-file build script
└── requirements.txt           # Python dependencies
```

---

## Support the Project

If Kiba helped you inspect a suspicious repack or saved you time, give the repository a star ⭐ on GitHub or support development via the **Donate** button inside the app.

---

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for full details.
