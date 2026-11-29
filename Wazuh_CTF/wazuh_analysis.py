import sys, re, json, base64, binascii, codecs
from urllib.parse import unquote
from pathlib import Path

FLAG = re.compile(r"Wazuh\{[^{}\n]{1,200}\}", re.I)
found = {}

def read(path):
    p = Path(path)
    if p.suffix.lower() == ".pdf":
        try:
            from pypdf import PdfReader
            t = "\n".join(pg.extract_text() or "" for pg in PdfReader(str(p)).pages)
        except ImportError:
            sys.exit("Installer pypdf :  py -m pip install pypdf")
        return t.replace("-\n", "-").replace("\n", " ")
    return p.read_text(encoding="utf-8", errors="replace")

def decoders(s):
    out = []
    for m in re.findall(r"[A-Za-z0-9+/_-]{8,}={0,2}", s):
        try:
            raw = base64.b64decode(m.replace("-", "+").replace("_", "/") + "=" * (-len(m) % 4))
        except Exception:
            continue
        for enc in ("utf-8", "utf-16-le"):
            try:
                r = raw.decode(enc)
                if r and all(c.isprintable() for c in r):
                    out.append(r)
            except UnicodeDecodeError:
                pass
    for m in re.findall(r"(?:[0-9a-fA-F]{2}){6,}", s):
        try:
            r = binascii.unhexlify(m).decode("utf-8")
            if r.isprintable():
                out.append(r)
        except Exception:
            pass
    if "%" in s:
        out.append(unquote(s))
    out.append(codecs.decode(s, "rot_13"))
    out.append(s[::-1])
    return out

def scan(s, src, depth=3):
    for m in FLAG.findall(s):
        found.setdefault(m, src)
    if depth and len(s) >= 6:
        for d in decoders(s):
            if d != s:
                scan(d, src, depth - 1)

def walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            scan(str(k), path + "/" + k)
            walk(v, path + "/" + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, f"{path}[{i}]")
    else:
        scan(str(o), path)

def load_alerts(text):
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        j = text.find("{", i)
        if j < 0:
            return out
        try:
            o, e = dec.raw_decode(text, j)
            out.append(o)
            i = e
        except json.JSONDecodeError:
            i = j + 1

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a not in ("-v",)]
    if "-i" in args:
        args = [args[args.index("-i") + 1]]
    if not args:
        sys.exit("Usage : py wazuh_analysis.py -i DEVOIR__wazuh_alerts_1000.pdf")
    text = read(args[0])
    scan(text, "texte brut")
    alerts = load_alerts(text)
    print(f"[+] {len(alerts)} alertes chargees")
    for i, a in enumerate(alerts):
        walk(a, f"alert[{i}]")
    if found:
        for f, s in found.items():
            print("[FLAG]", f, "<-", s)
    else:
        print("[-] Aucun flag Wazuh{...} trouve")