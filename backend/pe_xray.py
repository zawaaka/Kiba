"""Локальный «рентген» PE: энтропия Шеннона, опасные WinAPI, внешние URL и маркёры стилеров/майнеров."""
import ipaddress, math, re
from collections import Counter
from urllib.parse import urlsplit

LIMIT = 64 * (1 << 20)  # больше не читаем, чтобы крупные файлы не тормозили скан
HIGH_ENTROPY = 7.2
APIS = ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx",
        "URLDownloadToFile", "InternetOpenUrl", "WinHttpOpen", "RegSetValueEx",
        "IsDebuggerPresent", "CryptEncrypt")
API_RX = re.compile("|".join(APIS).encode())
SHOWN = 5  # сколько URL и маркёров выводить в строке результата
URL_LEN = 200
OVERLAP = 1024  # больше самой длинной находки в UTF-16LE


def wide(text):
    """Шаблон той же ASCII-строки в UTF-16LE."""
    return b"".join(re.escape(bytes([c])) + rb"\x00" for c in text.encode())


URL_CHAR = rb"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]"
URL_RXS = (
    (re.compile(rb"https?://" + URL_CHAR + rb"{4,%d}" % URL_LEN), "ascii"),
    (re.compile(wide("http") + rb"(?:s\x00)?" + wide("://") + rb"(?:" + URL_CHAR + rb"\x00){4,%d}" % URL_LEN), "utf-16le"),
)
# границы слова нужны, чтобы tdata не находилась внутри getdata, а Wallet — внутри чужих идентификаторов
MARKERS = {"tdata": "", "Login Data": "", "Local State": "", "stratum+tcp": "", "Wallet": "s?"}
# шаблон начинается с самой строки (так поиск быстрый), начало слова проверяется отдельно в starts_word
MARKER_RXS = [(name, ((re.compile(re.escape(name.encode()) + suffix.encode() + rb"(?![a-z0-9])"), 1),
                      (re.compile(wide(name) + (rb"(?:s\x00)?" if suffix else b"") + rb"(?![a-z0-9]\x00)"), 2)))
              for name, suffix in MARKERS.items()]

NOISE = ("microsoft.com", "w3.org", "schemas.xmlsoap.org", "unity3d.com",
         # адреса из сертификатов подписи
         "digicert.com", "sectigo.com", "verisign.com", "globalsign.com", "symantec.com",
         "comodoca.com", "usertrust.com", "thawte.com")
# в сертификатах после адреса без пути прилипает байт DER: «ocsp.digicert.com0A»
NOISE_RX = re.compile(r"(?:^|\.)(?:%s)(?:\d\w{0,2})?$" % "|".join(map(re.escape, NOISE)))


def external(url):
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    if NOISE_RX.search(host) or (parts.scheme == "https" and re.fullmatch(r"github\.com(\d\w{0,2})?", host)):
        return False
    try:
        return ipaddress.ip_address(host).is_global  # localhost и адреса локальной сети не интересны
    except ValueError:  # домен; шаблоны вроде http://%s отсеиваются
        return re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+", host) is not None


def starts_word(data, i, width):
    """Перед позицией i нет буквы или цифры; width: байт на символ (1 или 2)."""
    prev = data[max(i - width, 0):i]
    return not (len(prev) == width and prev[:1].isalnum() and (width == 1 or prev[1] == 0))


def search_strings(data, urls, markers, clipped, last):
    """clipped: начало data обрезано; last: дальше данных нет."""
    def whole(m):  # обрезанную границей блока находку разберём на следующем шаге целиком
        return (not clipped or m.start() >= 2) and (last or m.end() < len(data) - 1)

    for rx, encoding in URL_RXS:
        for m in rx.finditer(data):
            if whole(m):
                url = m[0].decode(encoding).rstrip(".,;:!?'()[]&")
                if external(url):
                    urls[url] = None  # dict: без повторов и в порядке появления
    for name, rxs in MARKER_RXS:
        if name not in markers and any(whole(m) and starts_word(data, m.start(), width)
                                       for rx, width in rxs for m in rx.finditer(data)):
            markers.add(name)


def scan(path):
    """Энтропия, опасные WinAPI, внешние URL, маркёры."""
    counts, found, tail, size = Counter(), set(), b"", 0
    urls, markers = {}, set()
    with open(path, "rb") as f:
        while size < LIMIT and (chunk := f.read(min(1 << 20, LIMIT - size))):
            clipped = size > len(tail)
            size += len(chunk)
            counts.update(chunk)
            data = tail + chunk  # имя может лежать на стыке блоков
            found.update(API_RX.findall(data))
            search_strings(data, urls, markers, clipped, last=False)
            tail = data[-OVERLAP:]
    search_strings(tail, urls, markers, size > len(tail), last=True)  # находки у самого конца
    entropy = -sum(n / size * math.log2(n / size) for n in counts.values()) if size else 0.0
    return entropy, [a for a in APIS if a.encode() in found], list(urls), [m for m in MARKERS if m in markers]


def analyze(path):
    return scan(path)[:2]


def brief(items):
    more = f" (+{len(items) - SHOWN})" if len(items) > SHOWN else ""
    return ", ".join(x if len(x) <= 80 else x[:79] + "…" for x in items[:SHOWN]) + more


def describe(path):
    entropy, apis, urls, markers = scan(path)
    text = f"Рентген: Энтропия {entropy:.1f} | Импорты: {', '.join(apis) or 'не найдены'}"
    if urls:
        text += f" | URL: {brief(urls)}"
    if markers:
        text += f" | Маркёры: {brief(markers)}"
    if entropy > HIGH_ENTROPY:
        text += " | Высокая энтропия (возможно, упакован криптором/протектором)"
    return text
