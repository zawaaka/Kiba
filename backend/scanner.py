import csv, hashlib, os, re, shutil, threading
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
from pathlib import Path
from . import ai_inspector, installer_unpacker, pe_xray, win_trust
from .classifier import RANK, classify, find_signature, trusted, worst
from .database import DATA
from .vt_client import VTClient, VTError

TEXT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".reg", ".rb", ".py", ".rpy", ".lua", ".iss", ".nsi"}
SCAN_EXTS = TEXT_EXTS | {".lnk", ".asar"}
EXTS = SCAN_EXTS | {".exe", ".dll", ".sys", ".scr", ".msi", ".asi", ".jar", ".ocx", ".cpl", ".com",
                    ".vbe", ".jse", ".wsf", ".wsh", ".hta"}
INNER = "[Внутри инсталлятора]"
# крупные медиа и текстуры отсеиваются по метаданным, без open()
MEDIA_EXTS = {".mp4", ".bik", ".bk2", ".webm", ".mkv", ".avi", ".ogg", ".wem", ".wav", ".mp3", ".flac",
              ".dds", ".tga", ".png", ".jpg", ".uasset", ".ubulk", ".cas", ".sb", ".toc"}
MEDIA_LIMIT = 150 * (1 << 20)
WORKERS = 8
SCAN_LIMIT = 5 * (1 << 20)
ENGINE_FILES = ("rmmz_*.js", "rpg_*.js", "pixi*.js")  # ядро RPG Maker и Pixi
NO_EVAL_EXTS = {".js", ".py", ".rpy", ".lua", ".rb"}  # здесь eval( — обычный код
PS_ENCODED_LNK = re.compile(r"powershell(?:\.exe)?[\s\S]{0,600}?-(?:e|en|enc)[ \t]", re.I)  # аргументы лежат отдельно


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(4 << 20):
            h.update(chunk)
    return h.hexdigest()


def has_mz(path):
    with open(path, "rb") as f:
        return f.read(2) == b"MZ"


def unique_paths(target):
    #Строка или список путей -> абсолютные пути без повторов, порядок сохраняется.
    items = [] if target is None else ([target] if isinstance(target, (str, os.PathLike)) else target)

    found = {}
    for p in (os.path.abspath(x) for x in items if x):
        found.setdefault(os.path.normcase(p), p)
    return list(found.values())


def root_labels(targets):
    """Имя корневой папки или файла; при совпадении имён (и для корня диска) полный путь."""
    names = [os.path.normcase(os.path.basename(os.path.normpath(t))) for t in targets]
    return {t: os.path.basename(os.path.normpath(t)) if n and names.count(n) == 1 else t for t, n in zip(targets, names)}


def local_check(path):
    name = os.path.basename(path).lower()
    if any(fnmatch(name, p) for p in ENGINE_FILES):
        return None
    with open(path, "rb") as f:
        data = f.read(SCAN_LIMIT)
    # удаление нулевых байтов позволяет читать и UTF-16 (.reg, .ps1, .lnk)
    text = data.replace(b"\0", b"").decode("utf-8", "ignore")
    ext = os.path.splitext(name)[1]
    if ext == ".lnk" and PS_ENCODED_LNK.search(text):
        return "threat", "Закодированная команда PowerShell"
    if ext in NO_EVAL_EXTS:
        text = re.sub(r"eval\s*\(", "(", text, flags=re.I)
    return find_signature(text)


class Scanner:
    def __init__(self, db):
        self.db, self.stop, self.thread = db, threading.Event(), None
        self.rows, self.log = [], []
        self.hints, self.need_vt = {}, set()  # по SHA-256
        self.sources, self.warnings, self.sent = {}, [], 0
        self.roots = {}  # путь файла -> корневая папка
        self.status = {"phase": "idle", "done": 0, "total": 0, "message": ""}

    @property
    def busy(self):
        return bool(self.thread and self.thread.is_alive())

    def start(self, target, force_id=None, installer=False):
        if self.busy:
            return False
        self.stop.clear()
        if force_id is None:
            job, args = self._scan, (target,)
            if isinstance(target, (list, tuple)):
                job, args = self._batch, (unique_paths(target),)
                if not args[0]:
                    return False
            elif installer:
                job, args = self._batch, ([target], True)
            self.rows, self.log = [], []
            self.hints, self.need_vt = {}, set()
            self.sources, self.warnings, self.sent = {}, [], 0
            self.roots = {}
            self.thread = threading.Thread(target=job, args=args, daemon=True)
        else:
            self.thread = threading.Thread(target=self._force, args=(self.rows[force_id],), daemon=True)
        self.thread.start()
        return True

    def _progress(self, phase, done, total, message=""):
        self.status = {"phase": phase, "done": done, "total": total, "message": message}

    def _push(self, row):
        # рентген не кэшируется в БД: он пересчитывается при каждом сканировании
        self.db.put_file({k: v for k, v in row.items() if k not in ("xray", "inner", "root", "excerpt", "size")})
        self.log.append(self._public(row))

    @staticmethod
    def _public(row):
        # выжимка нужна только ИИ-инспектору: в интерфейс её не отправляем
        return {k: v for k, v in row.items() if k not in ("excerpt", "size")}

    def _keep_excerpts(self):
        """Пока временные файлы на месте, запоминаем то, что понадобится ИИ-инспектору."""
        for row in self.rows:  # подписи из белого списка дают clean и сюда не попадают
            if row["inner"] and row["verdict"] in ("threat", "suspicious", "crack", "notfound"):
                try:
                    row["size"] = os.path.getsize(row["path"])
                    row["excerpt"] = ai_inspector.excerpt(row["path"], TEXT_EXTS)
                except OSError:
                    pass  # файл мог забрать антивирус

    def _client(self):
        s = self.db.settings()
        return VTClient(s["keys"], s["delay"], self.stop, lambda m: self.status.update(message=m))

    def _apply(self, rows, verdict, ratio, note):
        hint = self.hints.get(rows[0]["sha"])
        if hint:
            verdict = worst(verdict, hint)
            note = " | ".join(filter(None, [f"Локально: {hint[1]}", note]))
        xray = self._xray(rows) if verdict in ("notfound", "suspicious") else ""
        for row in rows:
            row.update(verdict=verdict, ratio=ratio, note=note, xray=xray)
            self._push(row)

    def _xray(self, rows):
        for row in rows:  # копии одинаковы: достаточно одной читаемой
            try:
                return pe_xray.describe(row["path"]) if has_mz(row["path"]) else ""
            except OSError:
                pass
        return ""

    def _check(self, rows, client, force=False):
        sha = rows[0]["sha"]
        vt = None if force else self.db.get_vt(sha)
        # чистый скрипт с локальной находкой не тратит квоту VT
        local_only = not force and sha in self.hints and sha not in self.need_vt
        verdict, ratio, note = "unchecked", "", ""
        try:
            if vt is None and not local_only:
                if not client.next:
                    raise VTError("Нет рабочего API-ключа")
                vt = client.lookup(sha)
                self.sent += 1
                self.db.put_vt(sha, vt)
            if vt is not None:
                signs = {r["sign"] for r in rows}
                verdict = classify("valid" if "valid" in signs else rows[0]["sign"], vt)
                ratio = f'{vt["hits"]}/{vt["total"]}' if vt["found"] else ""
                note = ", ".join(vt["names"][:4])
        except VTError as e:
            note = str(e)
        self._apply(rows, verdict, ratio, note)

    def _walk(self, folder):
        """Обход через scandir: (путь, нужна ли проверка MZ)."""
        data, stack = os.path.normcase(str(DATA)), [os.path.normpath(folder)]
        if DATA in (Path(folder), *Path(folder).parents):
            return
        while stack and not self.stop.is_set():
            root = stack.pop()
            self._progress("Поиск файлов", 0, 0, os.path.basename(root))
            try:
                with os.scandir(root) as it:
                    entries = list(it)
            except OSError:
                continue
            dirs = []
            for e in entries:
                try:
                    if e.is_dir():
                        if not e.is_symlink() and os.path.normcase(e.path) != data:
                            dirs.append(e.path)
                        continue
                    ext = os.path.splitext(e.name)[1].lower()
                    if ext in MEDIA_EXTS and e.stat().st_size > MEDIA_LIMIT:
                        continue
                except OSError:
                    pass  # ошибку учтёт проверка MZ
                    ext = ""
                yield e.path, ext not in EXTS
            stack.extend(reversed(dirs))

    def _sniff(self, item):
        path, check = item
        if not check or self.stop.is_set():
            return path, not check, 0
        try:
            return path, has_mz(path), 0
        except OSError:
            return path, False, 1

    def _collect(self, target, owners=None):
        paths, skipped = {}, 0  # ключ убирает повторы из вложенных друг в друга папок
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for item in unique_paths(target):
                if self.stop.is_set():
                    break
                if os.path.isfile(item):
                    found = [(item, True, 0)]
                else:
                    found = pool.map(self._sniff, self._walk(item))
                for path, take, failed in found:
                    skipped += failed
                    if take:
                        path = paths.setdefault(os.path.normcase(path), path)
                        if owners is not None:
                            owners.setdefault(path, item)
        return list(paths.values()), skipped

    def _scan(self, folder):
        self._progress("Поиск файлов", 0, 0)
        owners = {}
        paths, skipped = self._collect(folder, owners)
        labels = root_labels(unique_paths(folder))
        self.roots = {p: labels.get(owners.get(p), "") for p in paths}
        self._process(paths, skipped)

    def _batch(self, targets, forced=False):
        """Один проход по всем объектам; инсталляторы из списка дополнительно распаковываются."""
        works, notes = {}, []  # временная папка -> (что удалять, подпись инсталлятора)
        try:
            self._progress("Поиск файлов", 0, 0)
            targets, owners = unique_paths(targets), {}
            outer, skipped = self._collect(targets, owners)
            labels = root_labels(targets)
            self.roots = {p: labels[owners[p]] for p in outer}
            inner = []
            for path in targets:
                if self.stop.is_set():
                    break
                if not os.path.isfile(path):
                    continue
                name = os.path.basename(path)
                try:
                    kind = installer_unpacker.detect(path)
                    if not (kind or forced):
                        continue
                    self._progress("Распаковка", 0, 0, name)
                    work = installer_unpacker.make_temp()
                    # в пакете одноимённые setup.exe различаем по полному пути
                    works[os.path.abspath(work)] = work, name if len(targets) == 1 else path
                    notes.append(installer_unpacker.unpack(path, kind, work, self.stop))
                    found, failed = self._collect(work)
                    inner += found
                    self.roots.update(dict.fromkeys(found, self.roots.get(path, labels[path])))
                    skipped += failed
                except OSError as e:
                    if forced:
                        raise
                    self.warnings.append(f"{name} ({e.strerror or type(e).__name__})")
            self.sources = {p: INNER for p in inner}
            self._process([*outer, *inner], skipped, ". ".join(dict.fromkeys(filter(None, notes))))
        except OSError as e:
            self._progress("idle", 1, 1, f"Не удалось разобрать инсталлятор: {e.strerror or type(e).__name__}")
        finally:
            self._keep_excerpts()
            failed = [work for work, _ in works.values() if not installer_unpacker.cleanup(work)]
            for row in self.rows:  # временных файлов больше нет: показываем путь внутри инсталлятора
                if row["inner"]:
                    for root, (_, label) in works.items():
                        if row["path"].startswith(os.path.join(root, "")):
                            row["path"] = f"{label} › {os.path.relpath(row['path'], root)}"
                            self.log.append(self._public(row))
                            break
            if failed:
                self.status["message"] += f". Не удалось удалить временную папку {', '.join(map(str, failed))}"

    def _inspect_file(self, path, whitelist):
        info = {"sha": "", "sign": "unknown", "publisher": "", "error": "", "trusted": False, "need_vt": False, "hint": None}
        if self.stop.is_set():
            return info
        try:
            info["sha"] = sha256(path)
            info["sign"], info["publisher"] = win_trust.verify(path)
        except OSError as e:
            info["error"] = f"Не удалось прочитать: {e.strerror}"
        if not info["sha"]:
            return info
        info["trusted"] = bool(trusted(info["sign"], info["publisher"], whitelist))
        if not info["trusted"]:
            ext = os.path.splitext(path)[1].lower()
            try:
                info["need_vt"] = ext not in TEXT_EXTS or has_mz(path)
                info["hint"] = local_check(path) if ext in SCAN_EXTS else None
            except OSError:
                info["need_vt"] = True
        return info

    def _process(self, paths, skipped, notice=""):
        whitelist, groups = self.db.settings()["whitelist"], {}
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            results = pool.map(lambda p: self._inspect_file(p, whitelist), paths)
            for i, (path, info) in enumerate(zip(paths, results)):
                if self.stop.is_set():
                    break
                self._progress("Хэши и подписи", i, len(paths), os.path.basename(path))
                row = {"id": len(self.rows), "path": path, "name": os.path.basename(path), "source": self.sources.get(path, ""), "root": self.roots.get(path, ""), "sha": info["sha"], "sign": info["sign"],
                       "publisher": info["publisher"], "verdict": "unchecked", "ratio": "", "note": info["error"] or "Ожидает VirusTotal", "xray": "", "inner": self.sources.get(path) == INNER}
                self.rows.append(row)
                sha, hint = row["sha"], info["hint"]
                if info["trusted"]:
                    row.update(verdict="clean", note="Чисто (Подпись)")
                elif sha:
                    groups.setdefault(sha, []).append(row)
                    if info["need_vt"]:
                        self.need_vt.add(sha)
                    if hint and RANK[hint[0]] > RANK.get(self.hints.get(sha, ("",))[0], 0):
                        self.hints[sha] = hint
                    if sha in self.hints:
                        row.update(verdict=self.hints[sha][0], note=f"Локально: {self.hints[sha][1]}")
                self._push(row)
        client = self._client()
        for i, rows in enumerate(groups.values()):
            if self.stop.is_set():
                break
            self._progress("VirusTotal", i, len(groups), rows[0]["name"])
            self._check(rows, client)
        done = "Остановлено" if self.stop.is_set() else "Готово"
        tail = f". Не прочитано: {skipped}" if skipped else ""
        if self.warnings:
            tail += ". Не проверены источники: " + ", ".join(self.warnings)
        if notice:
            tail += f". {notice}"
        self._progress("idle", 1, 1, f"{done}. Файлов: {len(self.rows)}{tail}")
        self.status["notice"] = notice

    def _force(self, row):
        self._progress("VirusTotal", 0, 1, row["name"])
        try:
            if sha256(row["path"]) != row["sha"]:
                self._progress("idle", 1, 1, "Файл изменился, запустите сканирование заново")
                return
            same = [r for r in self.rows if r["sha"] == row["sha"]]
            self._check(same, self._client(), force=True)
            self._progress("idle", 1, 1, "Проверка завершена")
        except OSError:
            self._progress("idle", 1, 1, "Файл недоступен")

    def ai_inspect(self, row_id, lang="ru"):
        if not 0 <= row_id < len(self.rows):
            return {"ok": False, "text": "File not found, scan again" if lang == "en" else "Файл не найден, повторите сканирование"}
        row, s = self.rows[row_id], self.db.settings()
        vt = self.db.get_vt(row["sha"]) if row["sha"] else None
        if row.get("xray"):  # ИИ получает энтропию и WinAPI вместе с пометкой
            row = {**row, "note": " | ".join(filter(None, [row["note"], row["xray"]]))}
        return ai_inspector.inspect(row, vt, s["groq_key"], s["groq_model"], TEXT_EXTS, lang=lang)

    def quarantine(self, row):
        src = Path(row["path"])
        if sha256(src) != row["sha"]:
            raise ValueError("Файл изменился после сканирования")
        store = DATA / "quarantine"
        store.mkdir(exist_ok=True)
        dst = store / f'{row["sha"]}_{hashlib.sha256(row["path"].encode()).hexdigest()[:8]}.quar'
        if dst.exists():
            raise ValueError("Копия уже в карантине")
        try:
            shutil.move(src, dst)
        except OSError:
            if src.exists():
                dst.unlink(missing_ok=True)  # файл занят: не оставляем лишнюю копию
            raise
        self.db.run("REPLACE INTO quarantine VALUES(?,?,?)", (row["sha"], row["path"], str(dst)))

    def restore(self, path):
        r = self.db.run("SELECT stored FROM quarantine WHERE path=?", (path,))
        if not r or os.path.exists(path):
            raise ValueError("Нечего восстанавливать или файл уже существует")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shutil.move(r[0][0], path)
        self.db.run("DELETE FROM quarantine WHERE path=?", (path,))

    def export(self):
        out = DATA / "report.csv"
        keys = ["verdict", "name", "path", "sha", "sign", "publisher", "ratio", "note", "xray"]
        with open(out, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, keys, extrasaction="ignore", delimiter=";")
            w.writeheader()
            for r in self.rows:
                w.writerow({k: "'" + v if (v := str(r[k])).startswith(("=", "+", "-", "@")) else v for k in keys})
        return str(out)
