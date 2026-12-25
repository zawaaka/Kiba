import re

# вызов PowerShell с ключом: дальше в сигнатуре указывается сам ключ
_PS = r"""powershell(?:\.exe)?[\"']?[^\r\n|&;]{0,200}?\s[-/]"""

SIGNATURES = [(verdict, re.compile(rx, re.I)) for verdict, rx in (
    ("threat", r"Add-MpPreference|ExclusionPath"),
    ("threat", _PS + r"(?:e|ec|en[a-z]*)(?![\w-])"),
    ("suspicious", r"Invoke-WebRequest|\b(?:curl|wget)(?:\.exe)? |bitsadmin|schtasks|rundll32"),
    ("suspicious", r"child_process|Win32API|os\.system|\bsubprocess\b|\beval\(|WScript\.Shell"))]

RANK = {"suspicious": 1, "crack": 1, "threat": 2}


def find_signature(text):
    for verdict, rx in SIGNATURES:
        if m := rx.search(text):
            start = max(text.rfind("\n", 0, m.start()) + 1, m.start() - 60)
            line = text[start:start + 160].split("\n")[0].strip()
            # символы HTML заменяем, чтобы строка из файла не стала разметкой
            return verdict, line.translate(str.maketrans('<>"', "‹›”"))
    return None


def worst(vt_verdict, hint):
    if hint and RANK.get(hint[0], 0) > RANK.get(vt_verdict, 0):
        return hint[0]
    return vt_verdict


SEVERE = ("stealer", "miner", "ransom", "backdoor", "spyware", "rootkit", "neshta")
TROJAN = ("troj", "trj")
CRACK = ("hacktool", "crack", "keygen", "patcher", "steamemu", "goldberg", "empress", "codex", "rune", "gamehack", "pup", "riskware")


def trusted(sign, publisher, whitelist):
    return sign == "valid" and publisher.casefold() in {w.strip().casefold() for w in whitelist}


def classify(sign, vt):
    if not vt["found"]:
        return "notfound"
    names = " ".join(vt["names"]).lower()
    if not vt["hits"]:
        return "clean"
    if any(k in names for k in SEVERE):
        return "threat"
    if any(k in names for k in CRACK) and sign != "valid":
        trojans = [n.lower() for n in vt["names"] if any(k in n.lower() for k in TROJAN)]
        if not trojans:
            return "crack"
        # общие троянские ярлыки часто вешают и на кряки; конкретные семейства считаем угрозой
        if all("generic" in n or ".gen" in n for n in trojans):
            return "suspicious"
    return "threat" if vt["hits"] >= 3 else "suspicious"
