import re
from pathlib import Path
import requests

VERSION = "1.0.0"
REPO = "Zawaaka/VT-Auditor"


def _num(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def check(repo):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        return {"message": "Укажите репозиторий owner/repo в настройках"}
    r = requests.head(f"https://github.com/{repo}/releases/latest", allow_redirects=False, timeout=15)
    location = r.headers.get("Location", "")
    if "/releases/tag/" not in location:
        return {"message": "Релизы не найдены"}
    tag = location.rsplit("/", 1)[1]
    if _num(tag) <= _num(VERSION):
        return {"message": f"Установлена свежая версия {VERSION}"}
    return {"message": f"Доступна версия {tag}", "tag": tag}


def download(repo, tag):
    if not re.fullmatch(r"v?\d+(\.\d+)*", tag):
        raise ValueError("Некорректный тег версии")
    out = Path.home() / "Downloads" / f"VT-Auditor-{tag}.exe"
    out.parent.mkdir(exist_ok=True)
    part = out.with_suffix(".part")
    with requests.get(f"https://github.com/{repo}/releases/download/{tag}/VT-Auditor.exe", stream=True, timeout=30) as r:
        r.raise_for_status()
        with open(part, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
    part.replace(out)
    return str(out)
