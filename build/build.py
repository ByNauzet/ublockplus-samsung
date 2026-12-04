#!/usr/bin/env python3
"""
uBlock Plus para Samsung - generador de la lista de filtros.

Descarga listas de uBlock Origin, AdGuard, HaGeZi y EasyList, las adapta al
formato clásico de Adblock Plus (el único que entiende Samsung Internet) y
escribe ublockplus-samsung.txt. Lo ejecuta GitHub Actions cada día.
"""
import datetime
import os
import re
import sys
import urllib.request

UBO = "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/"
AG = "https://filters.adtidy.org/extension/ublock/filters/"
# Versiones de AdGuard optimizadas para bloqueadores de Samsung Internet
AGCB = "https://filters.adtidy.org/extension/android-content-blocker/filters/"

# (nombre, url, modo)  modo: "all" = todas las reglas válidas,
#                            "hosts" = solo se usa para sacar dominios de publicidad
SOURCES = [
    ("AdGuard Base (Samsung)", AGCB + "2_optimized.txt", "all"),
    ("AdGuard Annoyances (Samsung)", AGCB + "14_optimized.txt", "all"),
    ("AdGuard Mobile Ads (Samsung)", AGCB + "11_optimized.txt", "all"),
    ("AdGuard Español (Samsung)", AGCB + "9_optimized.txt", "all"),
    ("HaGeZi Pop-Up Ads", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt", "all"),
    ("AdGuard Popups", AG + "19.txt", "all"),
    ("AdGuard Español/Portugués", AG + "9.txt", "all"),
    ("AdGuard Mobile Ads", AG + "11.txt", "all"),
    ("AdGuard Cookie Notices", AG + "18.txt", "all"),
    ("uBO filters", UBO + "filters.txt", "all"),
    ("uBO filters 2026", UBO + "filters-2026.txt", "all"),
    ("uBO filters 2025", UBO + "filters-2025.txt", "all"),
    ("uBO filters 2024", UBO + "filters-2024.txt", "all"),
    ("uBO filters general", UBO + "filters-general.txt", "all"),
    ("uBO filters mobile", UBO + "filters-mobile.txt", "all"),
    ("uBO badware", UBO + "badware.txt", "all"),
    ("uBO privacy", UBO + "privacy.txt", "all"),
    ("uBO quick fixes", UBO + "quick-fixes.txt", "all"),
    ("uBO unbreak", UBO + "unbreak.txt", "all"),
    ("uBO annoyances cookies", UBO + "annoyances-cookies.txt", "all"),
    ("uBO annoyances others", UBO + "annoyances-others.txt", "all"),
]

# Reglas propias: build/reglas-propias.txt (una por línea, se añaden tal cual)
OWN_RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reglas-propias.txt")


def own_rules():
    try:
        with open(OWN_RULES_FILE, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("!")]
    except OSError:
        return []


BAD_MARKERS = [
    "##+js(", "#@#+js(", "#%#", "#@%#", "#$#", "#@$#", "#?#", "#@?#",
    "$$", "$@$", "##^", "#@#^",
    ":has-text(", ":-abp-", ":matches-", ":upward(", ":xpath(",
    ":style(", ":remove(", ":remove-attr(", ":remove-class(",
    ":watch-attr(", ":min-text-length(", ":others(", ":has(",
    ":contains(", ":if(", ":if-not(", ":nth-ancestor(",
]
ABP_OPTIONS = {
    "script", "image", "stylesheet", "object", "xmlhttprequest",
    "subdocument", "ping", "websocket", "webrtc", "document",
    "elemhide", "generichide", "genericblock", "popup", "font",
    "media", "other", "third-party", "match-case", "domain", "important",
}
ALIASES = {
    "3p": "third-party", "1p": "~third-party", "first-party": "~third-party",
    "xhr": "xmlhttprequest", "css": "stylesheet", "frame": "subdocument",
    "doc": "document", "ghide": "generichide", "ehide": "elemhide",
    "from": "domain", "object-subrequest": "object",
}
NEVER_BLOCK = [
    "google.com", "google.es", "youtube.com", "facebook.com", "instagram.com",
    "twitter.com", "x.com", "microsoft.com", "apple.com", "amazon.com",
    "amazon.es", "samsung.com", "github.com", "githubusercontent.com",
    "wikipedia.org", "whatsapp.com", "tiktok.com", "reddit.com", "twitch.tv",
    "paypal.com", "cloudflare.com", "movistar.es",
]
HOST_RULE = re.compile(r"^\|\|([a-z0-9][a-z0-9.-]*\.[a-z0-9-]{2,})\^(?:\$(.*))?$")


def sanitize_rule(line):
    if len(line) > 2048:
        return None
    if any(m in line for m in BAD_MARKERS):
        return None
    cos = line.find("##")
    cos_ex = line.find("#@#")
    if cos >= 0 or cos_ex >= 0:
        idx = cos if cos >= 0 else cos_ex
        dollar = line.find("$")
        if dollar < 0 or dollar > idx:
            sel = line[idx + (2 if cos >= 0 else 3):]
            return line if sel else None
    dollar = line.rfind("$")
    if dollar < 0 or (line.startswith("/") and line.find("/", 1) > dollar):
        return line if plausible(line) else None
    pattern, opts_str = line[:dollar], line[dollar + 1:]
    if not opts_str:
        return None
    out = []
    for raw in opts_str.split(","):
        opt = raw.strip()
        if not opt:
            return None
        neg = opt.startswith("~")
        name = opt[1:] if neg else opt
        value = None
        if "=" in name:
            name, value = name.split("=", 1)
        alias = ALIASES.get(name)
        if alias:
            if alias.startswith("~"):
                neg = not neg
                name = alias[1:]
            else:
                name = alias
        if name not in ABP_OPTIONS:
            return None
        if value is not None and name != "domain":
            return None
        if name == "domain" and not value:
            return None
        out.append(("~" if neg else "") + name + ("=" + value if value is not None else ""))
    opts = ",".join(out)
    if not pattern and "domain=" not in opts:
        return None
    return pattern + "$" + opts


def plausible(p):
    core = p[2:] if p.startswith("@@") else p
    core = core.replace("|", "").replace("*", "").replace("^", "")
    return len(core) >= 4


def ad_host(rule):
    if rule.startswith("@@"):
        return None
    m = HOST_RULE.match(rule)
    if not m:
        return None
    if m.group(2):
        for o in m.group(2).split(","):
            if o not in ("third-party", "popup", "important"):
                return None
    host = m.group(1)
    for safe in NEVER_BLOCK:
        if host == safe or host.endswith("." + safe):
            return None
    return host


def parse(text):
    depth = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("!#if"):
            depth += 1
            continue
        if line.startswith("!#endif"):
            depth = max(0, depth - 1)
            continue
        if depth or line[0] in "![":
            continue
        rule = sanitize_rule(line)
        if rule:
            yield rule


def fetch(url):
    local = os.environ.get("UBP_LOCAL_DIR")
    if local:
        path = os.path.join(local, url.rsplit("/", 1)[-1])
        if os.path.exists(path):
            return open(path, encoding="utf-8", errors="replace").read()
    req = urllib.request.Request(url, headers={"User-Agent": "uBlockPlusSamsung-builder"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", errors="replace")


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "ublockplus-samsung.txt"
    rules = {r: None for r in own_rules()}  # dict: mantiene orden y quita duplicados
    hosts = {}
    report = []
    for name, url, mode in SOURCES:
        try:
            text = fetch(url)
        except Exception as e:
            report.append(f"! - {name}: ERROR ({e.__class__.__name__})")
            print(f"[x] {name}: {e}", file=sys.stderr)
            continue
        n = 0
        for rule in parse(text):
            h = ad_host(rule)
            if h:
                hosts[h] = None
            if mode == "all" and rule not in rules:
                rules[rule] = None
                n += 1
        report.append(f"! - {name}: {n} reglas" if mode == "all" else f"! - {name}: solo dominios")
        print(f"[ok] {name}: +{n}", file=sys.stderr)

    # Nota: las reglas $document (bloquear la página entera) no llegan a
    # Samsung a través de ABP, así que no se generan; los pop-ups se cortan
    # bloqueando los scripts que los abren.

    if len(rules) < 50000:
        print(f"Lista sospechosamente pequeña ({len(rules)}); no se sobrescribe.", file=sys.stderr)
        sys.exit(1)

    now = datetime.datetime.now(datetime.timezone.utc)
    header = [
        "[Adblock Plus 2.0]",
        "! Title: uBlock Plus para Samsung",
        "! Description: Anuncios, pop-ups y molestias. Generada a partir de AdGuard, uBlock Origin y HaGeZi.",
        "! Expires: 1 days",
        f"! Version: {now:%Y%m%d%H%M}",
        f"! Last modified: {now:%d %b %Y %H:%M} UTC",
        f"! Reglas: {len(rules)}",
        "! Fuentes:",
        *report,
        "!",
    ]
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(header) + "\n")
        f.write("\n".join(rules) + "\n")
    print(f"Escritas {len(rules)} reglas en {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
