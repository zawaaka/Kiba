import time
import requests

API = "https://www.virustotal.com/api/v3/files/"


class VTError(Exception):
    pass


class VTClient:
    def __init__(self, keys, delay, stop, notify):
        self.next = {k.strip(): 0.0 for k in keys if k.strip()}
        self.delay, self.stop, self.notify = max(15.0, float(delay)), stop, notify

    def lookup(self, sha):
        for _ in range(len(self.next) * 3):
            if not self.next:
                break
            key = min(self.next, key=self.next.get)
            if self.stop.wait(max(0, self.next[key] - time.monotonic())):
                raise VTError("Остановлено")
            self.next[key] = time.monotonic() + self.delay
            try:
                r = requests.get(API + sha, headers={"x-apikey": key}, timeout=30)
                if r.status_code == 404:
                    return {"found": False, "hits": 0, "total": 0, "names": []}
                if r.status_code == 429:
                    self.next[key] = time.monotonic() + 65
                    self.notify("Лимит ключа, пауза. Дневная квота: 500 запросов")
                    continue
                if r.status_code in (401, 403):
                    del self.next[key]
                    self.notify("Ключ отклонён VirusTotal")
                    continue
                r.raise_for_status()
                a = r.json()["data"]["attributes"]
                s = a["last_analysis_stats"]
                hits = s.get("malicious", 0) + s.get("suspicious", 0)
                names = [x["result"] for x in a["last_analysis_results"].values()
                         if x.get("result") and x["category"] in ("malicious", "suspicious")]
                total = hits + s.get("undetected", 0) + s.get("harmless", 0)
                if not total:
                    raise VTError("Анализ VT ещё не готов")
                return {"found": True, "hits": hits, "total": total, "names": names}
            except (requests.RequestException, KeyError, ValueError) as e:
                self.notify(f"Ошибка сети/API: {type(e).__name__}")
        raise VTError("Не удалось получить ответ VT")
