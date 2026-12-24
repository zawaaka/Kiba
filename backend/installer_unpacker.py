"""Статическая распаковка инсталляторов: MSI, NSIS, CAB/7z/ZIP через 7-Zip; Inno Setup через innounp."""
import glob, os, shutil, stat, subprocess, sys, tempfile, time, winreg
from pathlib import Path

LIMIT = 500 * (1 << 20)
TIMEOUT = 600
PREFIX = "vt_unpack_"
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
EXCLUDE = ("*.bin", "*.pak", "*.ogg", "*.mp4")
CODE_MASKS = tuple("*." + e for e in ("iss exe dll sys scr com cpl ocx asi jar msi bat cmd ps1 vbs vbe js "
                                      "jse wsf wsh hta lnk reg rb py rpy lua asar").split())
SIGNATURES = ((b"NullsoftInst", "nsis"), (b"Nullsoft.NSIS", "nsis"), (b"Inno Setup Setup Data", "inno"),
              (b"JR.Inno.Setup", "inno"), (b"InnoSetupLdr", "inno"))
ARCHIVES = (".cab", ".7z", ".zip")
NEED_7Z = "Для распаковки инсталляторов и архивов нужен установленный 7-Zip"
INNO_PARTIAL = ("7-Zip не открывает Inno Setup: вложенные файлы НЕ проверены. "
                "Положите innounp.exe рядом с Kiba или в PATH")


def detect(path):
    if str(path).lower().endswith(".msi"):
        return "msi"
    if str(path).lower().endswith(ARCHIVES):
        return "archive"
    with open(path, "rb") as f:
        if f.read(2) != b"MZ":
            return None
        tail = b"MZ"
        for _ in range(32):
            chunk = f.read(1 << 20)
            if not chunk:
                break
            data = tail + chunk
            for signature, kind in SIGNATURES:
                if signature in data:
                    return kind
            tail = data[-32:]
    return None


def app_dir():
    return Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]


def find_tool(name, extra):
    # текущую папку не смотрим: рядом с инсталлятором может лежать подменный 7z.exe
    folders = [*extra, *(p for p in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(p))]
    for folder in folders:
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return None


def registry_7z_dirs():
    """Папки установки 7-Zip из реестра (обе разрядности)."""
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, r"SOFTWARE\7-Zip", 0, winreg.KEY_READ | view) as key:
                    folder = winreg.QueryValueEx(key, "Path")[0]
            except OSError:
                continue
            if isinstance(folder, str) and os.path.isabs(folder):
                yield folder


def find_7z():
    roots = (os.environ.get(v) for v in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"))
    found = find_tool("7z.exe", [os.path.join(r, "7-Zip") for r in roots if r])
    if found:
        return found
    for folder in registry_7z_dirs():
        path = os.path.join(folder, "7z.exe")
        if os.path.isfile(path):
            return path
    return None


def tree_size(folder):
    total = 0
    for root, _, files in os.walk(folder):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def _run(cmd, out, stop):
    """Запускает распаковщик и следит за объёмом. Возвращает текст проблемы или ""."""
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=FLAGS)
    started, problem = time.monotonic(), ""
    while proc.poll() is None and not problem:
        if stop.is_set():
            problem = "Распаковка остановлена"
        elif tree_size(out) > LIMIT:
            problem = "Достигнут лимит 500 МБ, проверена только часть содержимого"
        elif time.monotonic() - started > TIMEOUT:
            problem = "Распаковка прервана по таймауту, проверена только часть содержимого"
        else:
            time.sleep(0.1)
    if problem:
        proc.kill()
        proc.wait()
        files = [p for p in Path(out).rglob("*") if p.is_file()]
        if files:  # последний файл мог записаться не полностью
            try:
                max(files, key=lambda p: p.stat().st_mtime_ns).unlink()
            except OSError:
                pass
        return problem
    if tree_size(out) > LIMIT:
        return "Распаковано больше 500 МБ"
    return "" if proc.returncode in (0, 1) else f"Распаковщик вернул код {proc.returncode}, часть файлов могла не извлечься"


def _7z(tool, path, out, stop, target=None, only=()):
    # лимит считается по всей папке out, даже если распаковываем во вложенную
    cmd = [tool, "x", "-y", "-p", "-bd", f"-o{target or out}", *(f"-xr!{m}" for m in EXCLUDE),
           *(f"-ir!{m}" for m in only), "--", str(path)]
    return _run(cmd, out, stop)


def _unpack_cabs(tool, out, stop):
    """MSI хранит файлы во встроенных CAB: распаковываем их вторым проходом."""
    note = ""
    for i, cab in enumerate([p for p in Path(out).rglob("*") if p.is_file()]):
        if stop.is_set() or tree_size(out) > LIMIT:
            break
        try:
            with open(cab, "rb") as f:
                if f.read(4) != b"MSCF":
                    continue
        except OSError:
            continue
        note = _7z(tool, cab, out, stop, os.path.join(out, f"_cab{i}")) or note
    return note


def unpack(path, kind, out, stop):
    """Извлекает содержимое в out. Возвращает предупреждение для интерфейса или ""."""
    path = os.path.abspath(path)
    if kind not in ("msi", "nsis", "inno", "archive"):
        return "Тип инсталлятора не распознан, проверен только сам файл"
    bins = [str(app_dir()), *( [sys._MEIPASS] if getattr(sys, "_MEIPASS", None) else [] )]
    innounp = find_tool("innounp.exe", bins) if kind == "inno" else None
    if innounp:
        note = _run([innounp, "-x", "-y", "-b", f"-d{out}", path, *CODE_MASKS], out, stop)
    else:
        tool = find_7z()
        if not tool:
            return NEED_7Z
        note = _7z(tool, path, out, stop, only=() if kind == "msi" else CODE_MASKS)
        if kind == "msi":
            note = _unpack_cabs(tool, out, stop) or note
        elif kind == "inno":
            note = INNO_PARTIAL
    if not any(files for _, _, files in os.walk(out)):
        return note or "Из инсталлятора ничего не извлечено, содержимое не проверено"
    return note


def make_temp():
    return tempfile.mkdtemp(prefix=PREFIX)


def cleanup(folder):
    def retry(func, path, _):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except OSError:
            pass

    shutil.rmtree(folder, onerror=retry)
    return not os.path.exists(folder)


def cleanup_stale():
    """Папки, оставшиеся после аварийного закрытия. Свежие не трогаем: их может использовать другое окно."""
    for folder in glob.glob(os.path.join(tempfile.gettempdir(), PREFIX + "*")):
        try:
            if time.time() - os.path.getmtime(folder) > 86400:
                cleanup(folder)
        except OSError:
            pass
