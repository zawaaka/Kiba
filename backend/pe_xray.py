"""Локальный «рентген» PE: энтропия Шеннона и имена опасных WinAPI."""
import math, re
from collections import Counter

LIMIT = 64 * (1 << 20)  # больше не читаем, чтобы крупные файлы не тормозили скан
HIGH_ENTROPY = 7.2
APIS = ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx",
        "URLDownloadToFile", "InternetOpenUrl", "WinHttpOpen", "RegSetValueEx",
        "IsDebuggerPresent", "CryptEncrypt")
API_RX = re.compile("|".join(APIS).encode())


def analyze(path):
    counts, found, tail, size = Counter(), set(), b"", 0
    with open(path, "rb") as f:
        while size < LIMIT and (chunk := f.read(min(1 << 20, LIMIT - size))):
            size += len(chunk)
            counts.update(chunk)
            data = tail + chunk  # имя может лежать на стыке блоков
            found.update(API_RX.findall(data))
            tail = data[-32:]
    entropy = -sum(n / size * math.log2(n / size) for n in counts.values()) if size else 0.0
    return entropy, [a for a in APIS if a.encode() in found]


def describe(path):
    entropy, apis = analyze(path)
    text = f"Рентген: Энтропия {entropy:.1f} | Импорты: {', '.join(apis) or 'не найдены'}"
    if entropy > HIGH_ENTROPY:
        text += " | Высокая энтропия (возможно, упакован криптором/протектором)"
    return text
