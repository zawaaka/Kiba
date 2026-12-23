"""Пункт «Проверить через VT-Auditor» в Проводнике (только HKCU, без прав администратора)."""
import ctypes, sys, winreg
from pathlib import Path

LABEL = "Проверить через VT-Auditor"
CLASSES = ("*", "Directory", "exefile", "Msi.Package")
KEYS = tuple(rf"Software\Classes\{c}\shell\VTAuditor" for c in CLASSES)


def _command():
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        icon = exe.with_name("icon.ico")
        return f'"{exe}" "%1"', str(icon if icon.is_file() else exe)
    root = Path(__file__).resolve().parents[1]
    python = Path(sys.executable).with_name("pythonw.exe")
    python = python if python.is_file() else Path(sys.executable)
    icon = root / "icon.ico"
    return f'"{python}" "{root / "main.py"}" "%1"', str(icon if icon.is_file() else python)


def state():
    """on: включено; stale: прописан старый путь; off: выключено."""
    found = []
    for key in KEYS:
        try:
            found.append(winreg.QueryValue(winreg.HKEY_CURRENT_USER, key + r"\command"))
        except OSError:
            found.append(None)
    if not any(found):
        return "off"
    return "on" if all(v == _command()[0] for v in found) else "stale"


def _refresh():
    """Сообщает Проводнику, что ассоциации изменились (SHCNE_ASSOCCHANGED)."""
    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)


def add():
    command, icon = _command()
    for key in KEYS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, LABEL)
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, command)
    _refresh()


def _delete_if_empty(key):
    """Убирает пустой родительский ключ, не трогая чужие значения и подключи."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
            subkeys, values, _ = winreg.QueryInfoKey(k)
        if not subkeys and not values:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    except FileNotFoundError:
        pass


def remove():
    for key in KEYS:
        for sub in (key + r"\command", key):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except FileNotFoundError:
                pass
        shell = key.rsplit("\\", 1)[0]
        _delete_if_empty(shell)
        _delete_if_empty(shell.rsplit("\\", 1)[0])
    _refresh()
