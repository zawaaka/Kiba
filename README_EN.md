[Русский](README.md) | [English](README_EN.md)

<div align="center">
  <img src="icon.png" alt="Kiba" width="96" />
  <h1>Kiba</h1>
  <p><b>Portable static auditor for game folders, installers, and active Windows processes.</b></p>
  <p>
    <a href="https://github.com/Zawaaka/Kiba/releases/latest">Download Kiba.exe</a> •
    <a href="#features">Features</a> •
    <a href="#screenshots">Screenshots</a> •
    <a href="#usage--build">Usage</a> •
    <a href="https://pay.cloudtips.ru/p/d640dfcb">Support</a>
  </p>
</div>

---

**Kiba** audits massive directories (100+ GB), offline installers, and live Windows processes without uploading your private files to the cloud. It filters out trusted system libraries locally via WinAPI and maximizes free VirusTotal API quotas.

## Screenshots

<!-- Put your screenshots into the screenshots/ folder and match the filenames below -->

### Main Scanner & File Inspector
<img width="999" height="317" alt="image" src="https://github.com/user-attachments/assets/0b6fab14-4492-4712-8a30-76d7d25b52f0" />


### Local PE X-Ray & AI Analyst
<img width="658" height="476" alt="image" src="https://github.com/user-attachments/assets/36faa2b2-ff45-429f-a89b-9327873f38a0" />


### Live System & Startup Audit
<img width="1005" height="389" alt="image" src="https://github.com/user-attachments/assets/a44dcd5b-810b-46a3-8cb6-eccd0ed2072d" />

## Features

- **Smart Filter & Magic Bytes (`MZ`)** - multi-threaded traversal (`os.scandir` + `ThreadPoolExecutor`) inspects file headers (`0x4D 0x5A`) regardless of extension to catch disguised executables, and scans system/game scripts (`.bat`, `.ps1`, `.vbs`, `.js`, `.py`, `.rpy`, `.lua`, `.reg`, `.lnk`) for malicious patterns locally without wasting API requests.
- **Local Signature Filtering (`WinVerifyTrust`)** - verifies digital certificates via native `wintrust.dll`. Valid binaries from trusted publishers (Microsoft, Valve, NVIDIA, AMD, Unity, Epic Games, etc.) are marked clean offline in milliseconds.
- **VirusTotal API v3 Quota Optimizer** - deduplicates identical `SHA-256` hashes (1 request per unique file), caches verdicts in SQLite, and rotates multiple free API keys with individual cooldown timers.
- **PE X-Ray for Unknown Binaries** - calculates Shannon entropy (to spot packers/crypters while recognizing PyInstaller builds) and scans for suspicious WinAPI imports (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `URLDownloadToFile`, `RegSetValueEx`) when a hash is missing from VT.
- **Installer Unpacker (No Execution)** - silently extracts service files from `setup.exe` (Inno Setup, NSIS) and `.msi` packages into `%TEMP%` via 7-Zip, audits the contents, and cleans up automatically.
- **Live System Audit** - scans active processes, registry startup keys (`Run` / `RunOnce`), Startup folders, and Windows Task Scheduler entries.
- **AI Inspector (RU / EN)** - one-click analysis of suspicious files, imports, and false positives via any OpenAI-compatible API (Groq, OpenRouter, DeepSeek, Ollama / LM Studio).
- **Explorer Context Menu** - optional `"Scan with Kiba"` right-click integration for files and folders (`HKCU`, no admin rights required) plus native Drag & Drop.

## Verdict Classification

| Status | Criteria |
| :--- | :--- |
| **Clean** | Valid digital signature from whitelist or `0` detections on VirusTotal |
| **Crack / Patch** | Unsigned binary flagged with crack tags (`SteamEmu`, `Goldberg`, `HackTool`, `Patcher`, `Riskware`) and no malware classes |
| **Suspicious** | `1–2` VT detections (filters out single-engine false positives) or suspicious script pattern |
| **Threat** | `3+` VT detections (non-crack), explicit malware labels (`Stealer`, `Miner`, `Ransom`, `Backdoor`), or critical script payloads |
| **Not Found** | Hash not present in VirusTotal database (triggers local PE X-Ray automatically) |

## Usage & Build

### Portable Release
Download `Kiba.exe` from [Releases](https://github.com/Zawaaka/Kiba/releases/latest) and run it directly. No installation required. [7-Zip](https://www.7-zip.org/) is recommended for unpacking `.exe` / `.msi` installers.

### Run from Source
Requires Windows 10/11 and Python 3.11–3.13:

- `start.bat` - creates a virtual environment, installs dependencies, and launches Kiba.
- `build.bat` - generates the icon and compiles a standalone `dist\Kiba.exe` via PyInstaller.

## Disclaimer

- A **Crack** verdict does not guarantee safety, and a **Clean** hash check does not rule out brand-new 0-day threats.
- Settings, SQLite cache `vt_cache.db`, quarantine files, and API keys are stored locally in the `data/` folder next to the executable.
