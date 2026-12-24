import base64, ctypes, io, json, os, subprocess, sys, webbrowser
from ctypes import wintypes
from pathlib import Path
import qrcode
import webview
from webview.dom import DOMEventHandler
from backend import context_menu, installer_unpacker, updater
from backend.database import DB
from backend.live_audit import LiveAudit
from backend.scanner import Scanner

REPO = "Zawaaka/Kiba"  # адрес обновлений не настраивается
DONATE = "https://pay.cloudtips.ru/p/d640dfcb"


class Api:
    def __init__(self):
        self._db = DB()
        self._scan = Scanner(self._db)
        self._live = LiveAudit(self._db)
        self._window = None
        self._target = []  # пути из аргументов запуска
        self._max = False

    def window_control(self, cmd):
        if cmd == "min":
            self._window.minimize()
        elif cmd == "close":
            self._window.destroy()
        else:
            # окно могли развернуть жестом Windows: спрашиваем систему, а не только свой флаг
            if os.name == "nt" and self._window.native:
                self._max = bool(ctypes.windll.user32.IsZoomed(wintypes.HWND(self._window.native.Handle.ToInt64())))
            self._window.restore() if self._max else self._window.maximize()
            self._max = not self._max

    def start_drag(self):
        """Системное перетаскивание безрамочного окна за заголовок."""
        if os.name != "nt" or not self._window or not self._window.native:
            return
        from System import Action  # pythonnet, ставится вместе с pywebview
        form = self._window.native
        user32 = ctypes.windll.user32
        hwnd = wintypes.HWND(form.Handle.ToInt64())

        def move():
            # кнопку могли отпустить, пока шёл вызов из JS (учитываем мышь для левшей)
            button = 0x02 if user32.GetSystemMetrics(23) else 0x01
            if user32.GetAsyncKeyState(button) & 0x8000:
                user32.ReleaseCapture()
                user32.SendMessageW(hwnd, 0x00A1, 2, 0)  # WM_NCLBUTTONDOWN, HTCAPTION

        # захват мыши принадлежит потоку окна, а JS-API работает в другом потоке
        form.BeginInvoke(Action(move))

    def open_donate(self):
        webbrowser.open(DONATE)

    def telemetry(self):
        return {"sevenzip": bool(installer_unpacker.find_7z())}

    def drop(self, paths):
        paths = [paths] if isinstance(paths, str) else paths
        if len(paths) != 1:
            return self.start(paths)
        path = paths[0]
        if os.path.isfile(path) and installer_unpacker.detect(path):
            return self.start_installer(path)
        return self.start(path)

    def pick_folder(self):
        r = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        return r[0] if r else ""

    def pick_folders(self):
        r = self._window.create_file_dialog(webview.FOLDER_DIALOG, allow_multiple=True)
        return list(r or [])

    def start(self, target):
        paths = target if isinstance(target, list) else [target]
        return bool(paths) and all(map(os.path.exists, paths)) and not self._live.busy and self._scan.start(target)

    def pick_installer(self):
        r = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=True, file_types=("Инсталляторы и архивы (*.exe;*.msi;*.cab;*.7z;*.zip)",))
        return list(r or [])

    def start_installer(self, path):
        if isinstance(path, list):
            if len(path) != 1:
                return self.start(path)
            path = path[0]
        return os.path.isfile(path) and not self._live.busy and self._scan.start(path, installer=True)

    def autostart(self):
        targets, self._target = self._target, []
        if not targets:
            return None
        if len(targets) > 1:
            return targets if self.start(targets) else None
        target = targets[0]
        try:
            installer = os.path.isfile(target) and installer_unpacker.detect(target)
        except OSError:
            installer = None
        started = self.start_installer(target) if installer else self.start(target)
        return target if started else None

    def context_menu_state(self):
        return context_menu.state()

    def context_menu_toggle(self):
        """Включает или выключает пункт меню. Возвращает текст результата для интерфейса."""
        try:
            if context_menu.state() == "on":
                context_menu.remove()
                return "Пункт удалён из контекстного меню"
            context_menu.add()
            if context_menu.state() != "on":
                return "Ошибка: записи в реестре не сохранились"
            return ("Пункт добавлен в контекстное меню. В Windows 11 пункт отображается в меню "
                    "«Показать дополнительные параметры» (или Shift + ПКМ)")
        except OSError as e:
            return f"Не удалось изменить реестр: {e}"

    def live_start(self):
        return not self._scan.busy and self._live.start(None)

    def live_stop(self):
        self._live.stop.set()

    def live_state(self, since):
        n = len(self._live.log)
        rows = list(self._live.rows)
        return {"status": self._live.status, "busy": self._live.busy, "rows": self._live.log[since:n], "next": n,
                "total": len(rows), "signed": sum(r["note"] == "Чисто (Подпись)" for r in rows), "sent": self._live.sent}

    def stop(self):
        self._scan.stop.set()

    def state(self, since):
        n = len(self._scan.log)
        return {"status": self._scan.status, "busy": self._scan.busy, "rows": self._scan.log[since:n], "next": n}

    def action(self, kind, row_id, live=False):
        try:
            scan = self._live if live else self._scan
            busy = self._scan.busy or self._live.busy
            row = scan.rows[row_id]
            if row.get("inner") and kind != "vt":
                return "Временный файл из инсталлятора: доступен только отчёт VT"
            if kind == "explorer":
                subprocess.Popen(f'explorer /select,"{os.path.normpath(row["path"])}"')
            elif kind == "vt":
                webbrowser.open(f'https://www.virustotal.com/gui/file/{row["sha"]}')
            elif kind == "force":
                return "" if not busy and scan.start(None, row_id) else "Дождитесь конца сканирования"
            elif kind == "quarantine":
                if busy:
                    return "Дождитесь конца сканирования"
                scan.quarantine(row)
                return "Перемещено в карантин"
            return ""
        except (OSError, ValueError) as e:
            return str(e)

    def ai(self, row_id, live=False, lang="ru"):
        return (self._live if live else self._scan).ai_inspect(row_id, "en" if lang == "en" else "ru")

    def quarantined(self):
        return [r[0] for r in self._db.run("SELECT path FROM quarantine")]

    def restore(self, path):
        try:
            self._scan.restore(path)
            return "Восстановлено"
        except (OSError, ValueError) as e:
            return str(e)

    def export(self):
        try:
            return "Отчёт сохранён: " + self._scan.export()
        except OSError as e:
            return str(e)

    def get_settings(self):
        return self._db.settings()

    def save_settings(self, s):
        self._db.save_settings(s)
        return "Настройки сохранены"

    def check_update(self):
        try:
            return updater.check(REPO)
        except Exception as e:
            return {"message": f"Ошибка: {e}"}

    def download_update(self, tag):
        try:
            return "Скачано: " + updater.download(REPO, tag)
        except Exception as e:
            return f"Ошибка: {e}"

    def donate(self):
        buf = io.BytesIO()
        qrcode.make(DONATE, box_size=7, border=2).save(buf, format="PNG")
        return {"url": DONATE, "qr": "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()}


def enable_resize(window):
    """Возвращает безрамочному окну системные рамки изменения размера."""
    if os.name != "nt":
        return
    user32 = ctypes.windll.user32
    user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.LONG]
    user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND] + [ctypes.c_int] * 4 + [wintypes.UINT]
    hwnd = wintypes.HWND(window.native.Handle.ToInt64())
    # WS_THICKFRAME | WS_MAXIMIZEBOX | WS_MINIMIZEBOX
    style = user32.GetWindowLongW(hwnd, -16) | 0x00040000 | 0x00010000 | 0x00020000
    user32.SetWindowLongW(hwnd, -16, style)
    # SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
    user32.SetWindowPos(hwnd, None, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020)
    # тёмная рамка (DWMWA_USE_IMMERSIVE_DARK_MODE)
    dark = ctypes.c_int(1)
    ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark), ctypes.sizeof(dark))


def bind_drop(window):
    def on_drop(e):
        files = e.get("dataTransfer", {}).get("files") or []
        if files:
            # None, если WebView2 не передал путь: интерфейс покажет сообщение
            paths = [f.get("pywebviewFullPath") for f in files]
            window.evaluate_js(f"dropped({json.dumps(paths if all(paths) else None)})")

    window.dom.document.events.drop += DOMEventHandler(on_drop, True, True)


if __name__ == "__main__":
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    targets = [os.path.abspath(a) for a in sys.argv[1:] if os.path.exists(a)]
    # из Проводника рабочая папка чужая: возвращаемся в свою
    os.chdir(installer_unpacker.app_dir())
    installer_unpacker.cleanup_stale()
    api = Api()
    api._target = targets
    api._window = webview.create_window("Kiba", str(base / "frontend" / "index.html"), js_api=api,
                                        width=1240, height=800, frameless=True, easy_drag=False, resizable=True, min_size=(860, 560), background_color="#0e0e11")
    api._window.events.shown += lambda: enable_resize(api._window)
    # подписка только после загрузки: при загрузке pywebview сбрасывает обработчики DOM
    api._window.events.loaded += bind_drop
    webview.start(private_mode=False)  # иначе выбор языка в localStorage не сохраняется
    api._scan.stop.set()  # даём удалить временную папку инсталлятора
    if api._scan.thread:
        api._scan.thread.join(15)
