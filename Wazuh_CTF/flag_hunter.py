#!/usr/bin/env python3
"""
flag_hunter.py - Wazuh Advanced Analysis CTF : retrouver le flag Wazuh{...} automatiquement

Usage :
    py flag_hunter.py -i wazuh_alerts_advanced_ctf.json
    py flag_hunter.py -i wazuh_alerts_advanced_ctf.json -v      (plus de détails)

Démarche automatisée (étapes) :
  1. Charger le fichier (NDJSON / JSON / PDF) et compter les alertes
  2. Trier : niveau de sévérité + fréquence des règles (bruit vs rare)
  3. Écarter les leurres (même valeur base64 répétée sur plusieurs hôtes)
  4. Isoler les règles rares (ID >= 100000) et la chronologie de la chaîne
  5. Pivoter : IP attaquante (brute force) et IP C2 (téléchargement / beacon)
  6. Extraire les fragments base64, dédoublonner, concaténer, décoder
  7. Valider le format Wazuh{...} et écrire reports/flag_result.json
"""
import argparse, base64, json, re, sys
from collections import Counter, defaultdict
from pathlib import Path

FLAG_RE = re.compile(r"Wazuh\{[^{}\n]{1,200}\}")
# Marqueurs où se cachent les fragments (nom de fichier, argument, données réseau...)
FRAG_RE = re.compile(
    r"(?:\.cache_|\.systemd-|--stage[ =]+|--beacon[ =]+|beacon data:\s*|beacon=)([A-Za-z0-9+/=]{6,})")
B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")


# ---------------------------------------------------------------- étape 1
def read_text(path):
    p = Path(path)
    if p.suffix.lower() == ".pdf":
        from pypdf import PdfReader                      # py -m pip install pypdf
        t = "\n".join(pg.extract_text() or "" for pg in PdfReader(str(p)).pages)
        return t.replace("-\n", "-").replace("\n", " ")
    return p.read_text(encoding="utf-8", errors="replace")


def load_alerts(text):
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        j = text.find('{"timestamp"', i)
        if j < 0:
            return out
        try:
            o, e = dec.raw_decode(text, j)
            out.append(o)
            i = e
        except json.JSONDecodeError:
            i = j + 1


def g(a, *path):
    for k in path:
        a = a.get(k) if isinstance(a, dict) else None
    return a


def searchable(a):
    """Tout le texte utile d'une alerte (là où un fragment peut se cacher)."""
    parts = [str(a.get("full_log", "")), str(g(a, "data", "command") or ""),
             str(g(a, "data", "beacon") or ""), str(g(a, "syscheck", "path") or ""),
             str(g(a, "data", "url") or "")]
    return " ".join(parts)


def b64decode_safe(s):
    s = s.strip()
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        t = raw.decode("utf-8")
        return t if t and all(c.isprintable() for c in t) else None
    except Exception:
        return None


# ---------------------------------------------------------------- étape 2
def step2_triage(alerts, verbose):
    print("\n[2] Tri par niveau et par fréquence")
    lv = Counter(g(a, "rule", "level") for a in alerts)
    print("    niveaux :", ", ".join(f"{k}:{v}" for k, v in sorted(lv.items())))
    cnt = Counter((str(g(a, "rule", "id")), g(a, "rule", "description")) for a in alerts)
    high = Counter((str(g(a, "rule", "id")), g(a, "rule", "description"))
                   for a in alerts if (g(a, "rule", "level") or 0) >= 10)
    print("    règles graves (niveau >= 10) les plus fréquentes = souvent du bruit :")
    for (rid, d), n in high.most_common(5 if not verbose else 12):
        print(f"      {n:>3}x  {rid}  {d}")
    return cnt


# ---------------------------------------------------------------- étape 3
def step3_decoys(alerts):
    print("\n[3] Détection des leurres (même valeur répétée sur plusieurs hôtes)")
    by_tok = defaultdict(lambda: {"hosts": set(), "ids": set()})
    for a in alerts:
        cmd = str(g(a, "data", "command") or "")
        if "base64" in cmd or "encoded" in str(g(a, "rule", "description") or "").lower():
            for tok in B64_TOKEN.findall(cmd + " " + str(a.get("full_log", ""))):
                by_tok[tok]["hosts"].add(g(a, "agent", "name"))
                by_tok[tok]["ids"].add(a.get("id"))
    decoys = set()
    for tok, v in by_tok.items():
        dec = b64decode_safe(tok)
        if len(v["hosts"]) >= 3 and dec:
            decoys |= v["ids"]
            print(f"    LEURRE : {tok} -> '{dec}' sur {len(v['hosts'])} hôtes ({len(v['ids'])} alertes) : ignoré")
    # filet de sécurité : commentaire explicite du jeu de données
    for a in alerts:
        if "red herring" in str(a.get("comment", "")).lower():
            decoys.add(a.get("id"))
    return decoys


# ---------------------------------------------------------------- étape 4
def step4_chain(alerts, decoys, cnt, verbose):
    print("\n[4] Règles rares (ID >= 100000) et chaîne d'attaque")
    rare = []
    for a in alerts:
        rid = str(g(a, "rule", "id"))
        if a.get("id") in decoys:
            continue
        if a.get("chain_id") or (rid.isdigit() and int(rid) >= 100200 and int(rid) < 100300):
            rare.append(a)
    rare.sort(key=lambda a: a.get("timestamp", ""))
    ids = Counter(str(g(a, "rule", "id")) for a in rare)
    print("    règles rares retenues :", dict(ids))
    chain_ids = Counter(a.get("chain_id") for a in rare if a.get("chain_id"))
    if chain_ids:
        print("    chain_id présents :", dict(chain_ids))
    show = [a for a in rare if (g(a, "rule", "level") or 0) >= 7]
    print("    chronologie (niveau >= 7) :")
    for a in show[: (60 if verbose else 25)]:
        ts = a["timestamp"][5:19].replace("T", " ")
        print(f"      {ts}  {g(a,'agent','name'):<12} {str(g(a,'rule','id')):<7} {str(a.get('full_log',''))[:70]}")
    return rare


# ---------------------------------------------------------------- étape 5
def step5_pivot(alerts):
    print("\n[5] Pivot : IP attaquante et IP C2")
    att = Counter(g(a, "data", "srcip") for a in alerts if str(g(a, "rule", "id")) == "5712")
    c2 = Counter(g(a, "data", "dstip") for a in alerts if str(g(a, "rule", "id")) in ("100210", "100230"))
    print("    IP brute force (règle 5712) :", dict(att) or "-")
    print("    IP C2 (règles 100210 / 100230) :", dict(c2) or "-")
    return att, c2


# ---------------------------------------------------------------- étape 6
def step6_fragments(alerts, decoys, verbose):
    print("\n[6] Extraction des fragments base64 (ordre chronologique, sans doublons)")
    frags, rows = [], []
    for a in sorted(alerts, key=lambda a: a.get("timestamp", "")):
        if a.get("id") in decoys:
            continue
        seen_here = set()
        for m in FRAG_RE.finditer(searchable(a)):
            tok = m.group(1)
            if tok in seen_here:                      # même valeur dans full_log ET command
                continue
            seen_here.add(tok)
            rows.append((a["timestamp"][11:19], g(a, "agent", "name"), str(g(a, "rule", "id")), tok))
            if tok not in frags:                      # dédoublonnage (même fichier vu 3 fois)
                frags.append(tok)
    for r in rows:
        print(f"      {r[0]}  {r[1]:<12} règle {r[2]:<7} {r[3]}")
    print(f"    -> {len(frags)} fragments uniques")
    return frags


# ---------------------------------------------------------------- étape 7
def step7_decode(frags):
    print("\n[7] Décodage et validation")
    for f in frags:
        d = b64decode_safe(f)
        print(f"    seul     : {f:<16} -> {d if d else '(invalide : fragment incomplet)'}")
    joined = "".join(frags)
    print(f"    concaténé: {len(joined)} caractères (multiple de 4 : {len(joined) % 4 == 0})")
    dec = b64decode_safe(joined)
    m = FLAG_RE.search(dec) if dec else None
    return joined, dec, (m.group(0) if m else None)


def main():
    ap = argparse.ArgumentParser(description="CTF Wazuh : retrouver le flag")
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("-o", "--out", default="reports")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    text = read_text(args.input)
    alerts = load_alerts(text)
    print(f"[1] {len(alerts)} alertes chargées")
    if not alerts:
        sys.exit("Aucune alerte lue : vérifier le fichier (JSON/NDJSON complet, pas un aperçu).")

    cnt = step2_triage(alerts, args.verbose)
    decoys = step3_decoys(alerts)
    rare = step4_chain(alerts, decoys, cnt, args.verbose)
    att, c2 = step5_pivot(alerts)
    frags = step6_fragments(alerts, decoys, args.verbose)
    joined, decoded, flag = step7_decode(frags)

    Path(args.out).mkdir(exist_ok=True)
    result = {"flag": flag, "fragments": frags, "concatenated": joined, "decoded": decoded,
              "decoys_ignored": len(decoys), "attacker_ips": dict(att), "c2_ips": dict(c2)}
    Path(args.out, "flag_result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if flag:
        print(f"[FLAG] {flag}")
        print(f"       résultat écrit dans {args.out}/flag_result.json")
    else:
        print("[-] Flag non trouvé.")
        print("    Vérifier : fichier complet ? fragments dans d'autres champs ? essayer -v")


if __name__ == "__main__":
    main()