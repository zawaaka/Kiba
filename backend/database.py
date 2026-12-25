import json, sqlite3, sys, threading, time
from pathlib import Path

ROOT = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DEFAULTS = {
    "keys": [], "delay": 15.5, "repo": "",
    "api_base": "https://api.groq.com/openai/v1", "groq_key": "", "groq_model": "openai/gpt-oss-120b",
    "whitelist": ["Microsoft Corporation", "Microsoft Windows", "Valve Corp.", "Valve", "NVIDIA Corporation",
                  "Advanced Micro Devices, Inc.", "Advanced Micro Devices Inc.", "Electronic Arts, Inc.",
                  "Ubisoft Entertainment", "CD PROJEKT S.A.", "Unity Technologies ApS", "Unity Technologies SF", "Epic Games Inc."],
}


class DB:
    def __init__(self):
        DATA.mkdir(exist_ok=True)
        self.lock = threading.Lock()
        self.con = sqlite3.connect(DATA / "vt_cache.db", check_same_thread=False)
        self.con.executescript(
            "CREATE TABLE IF NOT EXISTS vt(sha TEXT PRIMARY KEY, data TEXT, ts REAL);"
            "CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, data TEXT);"
            "CREATE TABLE IF NOT EXISTS quarantine(sha TEXT, path TEXT PRIMARY KEY, stored TEXT);"
            "CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, data TEXT);")

    def run(self, sql, args=()):
        with self.lock, self.con:
            return self.con.execute(sql, args).fetchall()

    def settings(self):
        r = self.run("SELECT data FROM settings WHERE id=1")
        return DEFAULTS | (json.loads(r[0][0]) if r else {})

    def save_settings(self, s):
        self.run("REPLACE INTO settings VALUES(1,?)", (json.dumps(s),))

    def get_vt(self, sha):
        r = self.run("SELECT data,ts FROM vt WHERE sha=?", (sha,))
        if not r:
            return None
        data = json.loads(r[0][0])
        if not data["found"] and time.time() - r[0][1] > 86400:
            return None
        return data

    def put_vt(self, sha, data):
        self.run("REPLACE INTO vt VALUES(?,?,?)", (sha, json.dumps(data), time.time()))

    def put_file(self, row):
        self.run("REPLACE INTO files VALUES(?,?)", (row["path"], json.dumps(row)))
