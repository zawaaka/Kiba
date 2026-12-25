import ctypes, sys
from ctypes import wintypes as W

NO_SIGNATURE = {0x800B0100, 0x800B0001, 0x800B0003}


class GUID(ctypes.Structure):
    _fields_ = [("d1", W.DWORD), ("d2", W.WORD), ("d3", W.WORD), ("d4", ctypes.c_ubyte * 8)]


class FileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", W.DWORD), ("path", W.LPCWSTR), ("hFile", W.HANDLE), ("subject", ctypes.c_void_p)]


class TrustData(ctypes.Structure):
    _fields_ = [("cbStruct", W.DWORD), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p), ("ui", W.DWORD),
                ("revocation", W.DWORD), ("union", W.DWORD), ("file", ctypes.POINTER(FileInfo)),
                ("action", W.DWORD), ("state", W.HANDLE), ("url", W.LPCWSTR), ("flags", W.DWORD),
                ("context", W.DWORD), ("sigsettings", ctypes.c_void_p)]


class ProvCert(ctypes.Structure):
    _fields_ = [("cbStruct", W.DWORD), ("cert", ctypes.c_void_p)]


ACTION = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))

if sys.platform == "win32":
    wt, crypt = ctypes.WinDLL("wintrust"), ctypes.WinDLL("crypt32")
    wt.WinVerifyTrust.argtypes = [W.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wt.WinVerifyTrust.restype = W.LONG
    wt.WTHelperProvDataFromStateData.argtypes = [W.HANDLE]
    wt.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wt.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, W.DWORD, W.BOOL, W.DWORD]
    wt.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
    wt.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, W.DWORD]
    wt.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(ProvCert)
    crypt.CertGetNameStringW.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.c_void_p, W.LPWSTR, W.DWORD]


def _publisher(state):
    data = wt.WTHelperProvDataFromStateData(state)
    signer = data and wt.WTHelperGetProvSignerFromChain(data, 0, False, 0)
    cert = signer and wt.WTHelperGetProvCertFromChain(signer, 0)
    if not cert:
        return ""
    buf = ctypes.create_unicode_buffer(512)
    oid = ctypes.create_string_buffer(b"2.5.4.3")
    crypt.CertGetNameStringW(cert.contents.cert, 3, 0, oid, buf, len(buf))
    return buf.value


def verify(path):
    """-> (valid | none | bad | unknown, publisher)"""
    if sys.platform != "win32":
        return "unknown", ""
    info = FileInfo(ctypes.sizeof(FileInfo), str(path), None, None)
    data = TrustData(cbStruct=ctypes.sizeof(TrustData), ui=2, union=1, file=ctypes.pointer(info), action=1, flags=0x1000)
    code = wt.WinVerifyTrust(None, ctypes.byref(ACTION), ctypes.byref(data)) & 0xFFFFFFFF
    try:
        name = _publisher(data.state) if data.state else ""
    finally:
        data.action = 2
        wt.WinVerifyTrust(None, ctypes.byref(ACTION), ctypes.byref(data))
    return ("valid" if code == 0 else "none" if code in NO_SIGNATURE else "bad"), name
