import csv, io, json, os, re, shutil, subprocess
import psutil
from .scanner import Scanner, local_check

PATH_RX = re.compile(r'[a-z]:\\[^"*?<>|\r\n]*?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr|com)(?![\w.])', re.I)
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CV = r"Software\Microsoft\Windows\CurrentVersion"
WOW = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion"


def paths_from(command):
    """Все файлы из командной строки: и интерпретатор, и запускаемый им скрипт."""
    command = os.path.expandvars(command or "").strip()
    found = PATH_RX.findall(command)
    first = command.split('"')[1] if command.startswith('"') else (command.split() or [""])[0]
    if first and "\\" not in first and (full := shutil.which(first)):
        found.append(full)
    return [p for p in found if os.path.isfile(p)]


class LiveAudit(Scanner):
    def _add(self, path, source):
        item = self.found.setdefault(os.path.normcase(os.path.normpath(path)), (path, []))
        if source not in item[1]:
            item[1].append(source)

    def _processes(self):
        for p in psutil.process_iter(["pid", "name", "exe"]):
            exe = p.info["exe"]
            if exe and os.path.isfile(exe):
                self._add(exe, f'Процесс (PID {p.info["pid"]})')

    def _registry(self):
        import winreg
        hives = (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE))
        for hive_name, hive in hives:
            for base in (CV, WOW):
                for sub in ("Run", "RunOnce", r"Policies\Explorer\Run"):
                    try:
                        with winreg.OpenKey(hive, f"{base}\\{sub}", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                            for i in range(winreg.QueryInfoKey(key)[1]):
                                value = winreg.EnumValue(key, i)[1]
                                wow = " 32-bit" if base == WOW else ""
                                for path in paths_from(str(value)):
                                    self._add(path, f"Автозагрузка ({hive_name} {sub}{wow})")
                    except FileNotFoundError:
                        pass

    def _startup(self):
        tail = r"Microsoft\Windows\Start Menu\Programs\Startup"
        for var, label in (("APPDATA", "пользователя"), ("PROGRAMDATA", "системы")):
            folder = os.path.join(os.environ.get(var, ""), tail)
            if not os.path.isdir(folder):
                continue
            source = f"Папка автозагрузки {label}"
            for entry in os.scandir(folder):
                if not entry.is_file() or entry.name.lower() == "desktop.ini":
                    continue
                if not entry.name.lower().endswith(".lnk"):
                    self._add(entry.path, source)
                    continue
                # путь передаётся через окружение, а не вставляется в код PowerShell
                script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                          "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:VTA_LNK);"
                          "@($s.TargetPath,$s.Arguments)|ConvertTo-Json")
                out = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True,
                                     encoding="utf-8", timeout=20, creationflags=FLAGS,
                                     env={**os.environ, "VTA_LNK": entry.path}, check=True).stdout
                target, args = json.loads(out)
                if os.path.isfile(target):
                    self._add(target, source)
                for path in paths_from(args):
                    self._add(path, source)
                if local_check(entry.path):  # подозрительные аргументы в самом ярлыке
                    self._add(entry.path, source)

    def _tasks(self):
        out = subprocess.run(["schtasks", "/query", "/fo", "CSV", "/v"], capture_output=True, encoding="oem",
                             errors="replace", timeout=120, creationflags=FLAGS, check=True).stdout
        # заголовки локализованы, поэтому берём столбцы по номерам
        for row in csv.reader(io.StringIO(out)):
            if len(row) < 12 or not row[1].startswith("\\") or row[1].lower().startswith("\\microsoft\\windows\\"):
                continue
            if row[11].strip().lower().startswith(("disabled", "отключ")):
                continue
            for path in paths_from(row[8]):
                self._add(path, f"Планировщик задач ({row[1].lstrip(chr(92))})")

    def _collect(self, target, owners=None):
        self.found, self.warnings = {}, []
        steps = (("процессы", self._processes), ("реестр", self._registry),
                 ("папки автозагрузки", self._startup), ("планировщик", self._tasks))
        for i, (title, step) in enumerate(steps):
            if self.stop.is_set():
                break
            self._progress("Сбор объектов", i, len(steps), title)
            try:
                step()
            except Exception as e:  # сбой одного источника не должен прерывать аудит
                self.warnings.append(f"{title}: {type(e).__name__}")
        for path, src in self.found.values():
            pids = [s[13:-1] for s in src if s.startswith("Процесс (")]
            other = [s for s in src if not s.startswith("Процесс (")]
            if pids:
                other.insert(0, f'Процесс (PID {", ".join(pids[:5])}{"…" if len(pids) > 5 else ""})')
            self.sources[path] = "; ".join(other)
        paths = [p for p, _ in self.found.values()]
        if owners is not None:
            owners.update(dict.fromkeys(paths, target))
        return paths, 0
