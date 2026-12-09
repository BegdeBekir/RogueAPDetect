"""RogueAPDetect — access points that should not be there.

From a monitor-mode capture (or a pcap) RogueAPDetect compares every access point with the corporate networks — given
as an allowlist (--known: SSIDs with their BSSIDs, vendor prefixes, security and channels) or just their names (--ssid) —
and flags what an attacker or a careless employee adds to the air: a twin of a corporate SSID with weaker or no
security (evil twin), a corporate name from an unknown BSSID or vendor, look-alike names (CORP-WIFl, Corp_WiFi, CORP-WIFI-5G),
one radio answering probes for many different names (karma / MANA), mobile hotspots and Wi-Fi Direct devices,
ad-hoc networks, and unexpected channels. Listening only: it never transmits or disconnects anyone."""
from __future__ import annotations

import asyncio
import csv
import json
import re
import unicodedata

from . import __version__
from . import _core as core
from . import _dot11 as d11
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("channel", "CH"), ("security", "SECURITY"), ("vendor", "VENDOR"),
           ("signal", "DBM"), ("verdict", "VERDICT"), ("reason", "WHY")]

HOTSPOT = re.compile(r"^(iphone|ipad|androidap|android[ _-]?ap|galaxy|redmi|xiaomi|pixel|oneplus|huawei[ _-]?(p|mate|nova|y)|honor|oppo|"
                     r"vivo|realme|moto|nokia|samsung|direct-|hp-print|my ?wifi|mifi|jetpack|portable|hotspot|4g|5g[ _-]|lte|"
                     r"tp-link_m|d-link_dwr)", re.I)
HOMO = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "$": "s", "3": "e", "4": "a", "@": "a", "7": "t",
                      "8": "b", "9": "g", "_": "-", " ": "-", ".": "-"})
SUFFIX = re.compile(r"[-_ .]*(guest|free|5g|5ghz|2\.?4g?|2\.?4ghz|ext|extender|repeater|plus|new|backup|test|2|1)$", re.I)


def norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower().replace("rn", "m")
    return s.translate(HOMO).strip("-")


def distance(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


def lookalike(name: str, corp: str) -> str:
    """'' when unrelated, else why the name imitates ``corp``."""
    if not name or name == corp:
        return ""
    if name.lower() == corp.lower():
        return "same name, different case"
    if norm(name) == norm(corp):
        return "same name with look-alike characters"
    base = SUFFIX.sub("", name)
    if base and base != name and (base == corp or norm(base) == norm(corp)):
        return "corporate name plus suffix '%s'" % name[len(base):].strip("-_ .")
    if len(corp) >= 5 and distance(norm(name), norm(corp)) <= (1 if len(corp) < 9 else 2):
        return "differs from the corporate name by %d character(s)" % distance(norm(name), norm(corp))
    return ""


# --------------------------------------------------------------------------- allowlist

def load_known(path: str) -> dict:
    """--known FILE -> {ssid: {'bssids': set, 'ouis': set, 'security': set, 'channels': set}}.

    JSON: {"CORP-WIFI": {"bssids": ["aa:bb:.."], "ouis": ["00:0b:86"], "security": ["WPA2-Enterprise"], "channels": [1, 6, 36]}}
    or a list of such objects with an "ssid" key; also a wifisurvey -o JSON (its results become the baseline).
    CSV: ssid,bssid[,security[,channel]] per line (bssid may be an OUI prefix 'aa:bb:cc' or a '*')."""
    known: dict = {}

    def entry(ssid):
        return known.setdefault(ssid, {"bssids": set(), "ouis": set(), "security": set(), "channels": set()})

    def add_bssid(e, v):
        v = (v or "").strip().lower().replace("-", ":")
        if not v or v == "*":
            return
        (e["bssids"] if len(v) == 17 else e["ouis"]).add(v)

    text = open(path, encoding="utf-8-sig").read()
    if text.lstrip()[:1] in "[{":
        data = json.loads(text)
        if isinstance(data, dict) and "results" in data and "tool" in data:
            data = data["results"]
        if isinstance(data, dict):
            data = [dict(v, ssid=k) for k, v in data.items()]
        for d in data:
            e = entry(d["ssid"])
            for v in d.get("bssids", []) + ([d["bssid"]] if d.get("bssid") else []):
                add_bssid(e, v)
            for v in d.get("ouis", []):
                add_bssid(e, v[:8])
            for v in d.get("security", []) if isinstance(d.get("security"), list) else [d.get("security")] if d.get("security") else []:
                e["security"].add(v)
            for v in d.get("channels", []) + ([d["channel"]] if d.get("channel") else []):
                e["channels"].add(int(v))
    else:
        for rec in csv.reader(line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")):
            if not rec or rec[0].lower() == "ssid":
                continue
            e = entry(rec[0].strip())
            if len(rec) > 1:
                add_bssid(e, rec[1])
            if len(rec) > 2 and rec[2].strip():
                e["security"].add(rec[2].strip())
            if len(rec) > 3 and rec[3].strip():
                e["channels"].add(int(rec[3]))
    return known


# --------------------------------------------------------------------------- analysis

def karma(frames) -> dict:
    """{bssid: set of SSIDs} for transmitters that answer probe requests with several different names."""
    names: dict = {}
    for f in frames:
        if f.type == 0 and f.subtype == 5 and len(f.body) >= 12:
            n, hidden = wifi.ssid_text(d11.parse_ies(f.body[12:]).get("ssid"))
            if not hidden:
                names.setdefault(f.addr2, set()).add(n)
    return {k: v for k, v in names.items() if len(v) >= 3}


def analyse(bss: dict, frames, known: dict, corp: list, min_signal) -> tuple[list, list]:
    out, rows = [], {}
    corp_names = list(dict.fromkeys(list(known) + corp))
    by_ssid: dict = {}
    for b in bss.values():
        by_ssid.setdefault(b["ssid"], []).append(b)

    def flag(b, verdict, reason, check, title, sev, detail, fix, ev=None):
        r = rows.setdefault(b["bssid"], {"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "channel": b["channel"],
                                         "security": b["security"]["label"], "vendor": b["vendor"] or b["bssid"][:8],
                                         "signal": b["signal"], "verdict": "ok", "reason": "", "checks": []})
        order = ["ok", "info", "suspicious", "rogue"]
        if order.index(verdict) > order.index(r["verdict"]):
            r["verdict"] = verdict
        r["reason"] = "; ".join(x for x in (r["reason"], reason) if x)
        r["checks"].append(check)
        e = {"bssid": b["bssid"], "ssid": b["ssid"], "channel": b["channel"], "security": b["security"]["label"],
             "signal": b["signal"], "vendor": b["vendor"]}
        e.update(ev or {})
        out.append(core.Finding(wifi.label(b), None, check, title, sev, detail, e, fix))

    def strength(b) -> int:
        s = b["security"]
        return 0 if s["open"] else 1 if s["wep"] else 2 if s["wpa1"] or "TKIP" in s["pairwise"] else 3 if s["psk"] and not s["sae"] else 4

    for b in bss.values():
        if min_signal is not None and b["signal"] is not None and b["signal"] < min_signal:
            continue
        name = b["ssid"]
        k = known.get(name)
        if k:
            if (k["bssids"] or k["ouis"]) and b["bssid"] not in k["bssids"] and b["bssid"][:8] not in k["ouis"]:
                flag(b, "rogue", "BSSID not in allowlist", "rogue-unknown-bssid", "Unknown access point announces corporate SSID '%s'" % name, "high",
                     "'%s' is on the allowlist, but %s is neither a listed BSSID nor from a listed vendor prefix. An unknown radio "
                     "with the corporate name is an evil twin (credential and traffic capture) or an unmanaged extender." % (name, b["bssid"]),
                     "Locate the transmitter (signal %s dBm, channel %s) and remove it; enable rogue containment / WIPS on the controller." % (
                         b["signal"], b["channel"]))
            if k["security"] and b["security"]["label"] not in k["security"]:
                flag(b, "rogue", "security %s, expected %s" % (b["security"]["label"], "/".join(sorted(k["security"]))),
                     "rogue-security-mismatch", "'%s' from %s announces %s instead of %s" % (name, b["bssid"], b["security"]["label"],
                                                                                         "/".join(sorted(k["security"]))), "high",
                     "The access point carries the corporate name but not the corporate security profile: clients that saved "
                     "the network without strict settings may join it and hand over traffic or credentials.",
                     "Remove the device or correct its profile.", {"expected": sorted(k["security"])})
            if k["channels"] and b["channel"] and b["channel"] not in k["channels"]:
                flag(b, "suspicious", "channel %s not planned" % b["channel"], "rogue-unexpected-channel",
                     "'%s' on unplanned channel %s" % (name, b["channel"]), "low",
                     "The corporate SSID appears on a channel outside the RF plan: a misconfigured access point or an impostor.",
                     "Check the channel plan; investigate the transmitter.", {"expected_channels": sorted(k["channels"])})
        siblings = by_ssid.get(name, []) if name else []
        if len(siblings) > 1 and not k:
            best = max(strength(x) for x in siblings)
            if strength(b) < best and (b["security"]["open"] or b["security"]["wep"] or strength(b) + 1 < best):
                flag(b, "rogue", "weaker twin of '%s'" % name, "rogue-weaker-twin", "'%s' also announced with weaker security (%s) by %s" % (
                    name, b["security"]["label"], b["bssid"]), "high",
                     "Other access points announce '%s' with %s, this one with %s. Clients that saved the network loosely "
                     "(no strict security match, captive portal habits) may join the weaker twin — the classic evil twin." % (
                         name, ", ".join(sorted({x["security"]["label"] for x in siblings if x is not b})), b["security"]["label"]),
                     "Find and remove the transmitter; configure clients with strict profiles (security type, 802.1X server "
                     "name and CA pinned).")
            ouis = {x["bssid"][:8] for x in siblings if not x["random_bssid"]}
            if len(ouis) > 1 and not b["random_bssid"] and sum(1 for x in siblings if x["bssid"][:8] == b["bssid"][:8]) == 1 and \
                    len(siblings) >= 3:
                flag(b, "suspicious", "different vendor prefix than the other '%s' access points" % name, "rogue-vendor-mismatch",
                     "'%s' from a vendor prefix (%s) unlike its siblings" % (name, b["bssid"][:8]), "medium",
                     "Every other access point of '%s' shares a different BSSID prefix: this one is probably a different make — "
                     "an extender, a personal router or an impostor." % name, "Confirm whether the device is managed.",
                     {"sibling_prefixes": sorted(ouis)})
        for c in corp_names:
            why = lookalike(name, c)
            if why:
                flag(b, "suspicious", "look-alike of '%s' (%s)" % (c, why), "rogue-lookalike-ssid",
                     "'%s' imitates corporate network '%s'" % (name, c), "medium",
                     "The name %s. Look-alike names catch users choosing a network by hand and clients with loose matching." % why,
                     "Locate and remove the transmitter; teach users the exact corporate network names.", {"imitates": c, "why": why})
        if name and (HOTSPOT.search(name) or b["ie"].get("p2p")):
            flag(b, "info", "mobile hotspot / Wi-Fi Direct", "rogue-hotspot", "Mobile hotspot or Wi-Fi Direct device '%s'" % name, "low",
                 "A phone hotspot, MiFi or Wi-Fi Direct device (printers, TVs) in the building. Laptops joined to it and to the "
                 "wired network at once bridge the corporate network to an unmonitored uplink.",
                 "Locate it if it is inside the perimeter; block hotspot bridging on managed laptops (disable simultaneous wired + wireless).")
        if b["ibss"]:
            flag(b, "suspicious", "ad-hoc network", "rogue-adhoc", "Ad-hoc network '%s'" % name, "medium",
                 "A peer-to-peer (IBSS) network: an unmanaged device bridging the air to a host.", "Locate and disable it.")
    for tx, names in karma(frames).items():
        b = bss.get(tx) or {"bssid": tx, "ssid": "", "channel": 0, "security": {"label": "?", "open": False, "wep": False, "wpa1": False,
                                                                               "pairwise": [], "psk": False, "sae": False},
                            "vendor": "", "signal": None, "random_bssid": False, "ie": {}, "ibss": False}
        flag(b, "rogue", "answers probes for %d names" % len(names), "rogue-karma",
             "One radio (%s) answers probes for %d different networks" % (tx, len(names)), "critical",
             "The transmitter replies to client probe requests with whatever name the client asks for (%s). This is the "
             "signature of a karma / MANA attack platform (e.g. a WiFi Pineapple): clients that remember open networks "
             "join it automatically." % ", ".join(sorted(names)[:10]),
             "Locate the device now; remove open networks from client profiles and disable auto-join for them.",
             {"names": sorted(names)})
    for b in bss.values():
        if b["bssid"] not in rows and (min_signal is None or b["signal"] is None or b["signal"] >= min_signal):
            k = known.get(b["ssid"])
            rows[b["bssid"]] = {"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "channel": b["channel"],
                                "security": b["security"]["label"], "vendor": b["vendor"] or b["bssid"][:8], "signal": b["signal"],
                                "verdict": "known" if k else "ok", "reason": "on the allowlist" if k else "", "checks": []}
    order = {"rogue": 0, "suspicious": 1, "info": 2, "known": 3, "ok": 4}
    return out, sorted(rows.values(), key=lambda r: (order[r["verdict"]], r["ssid"].lower(), r["bssid"]))


async def run(args) -> int:
    report = core.Report("rogueapdetect", __version__, targets=1)
    known = {}
    if args.known:
        try:
            known = load_known(args.known)
        except (OSError, ValueError, KeyError) as e:
            raise core.TargetError("cannot read --known %s: %s" % (args.known, e))
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "rogueapdetect", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = wifi.bss_table(frames)
    if not known and not args.ssid:
        core.info("rogueapdetect: no --known allowlist or --ssid given; only twins, karma, hotspots and ad-hoc networks are judged",
                  args.quiet)
    report.findings, report.results = analyse(bss, frames, known, args.ssid, args.min_signal)
    n = sum(1 for r in report.results if r["verdict"] == "rogue")
    core.info("rogueapdetect: %d access point(s), %d rogue, %d suspicious" % (
        len(report.results), n, sum(1 for r in report.results if r["verdict"] == "suspicious")), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("rogueapdetect", "Find access points that should not be there: evil twins of corporate SSIDs, unknown "
                         "BSSIDs and vendors, look-alike names, karma / MANA devices answering every probe, mobile hotspots, "
                         "Wi-Fi Direct and ad-hoc networks. Listens only.", __version__,
                         epilog="examples:\n  sudo rogueapdetect --monitor wlan0 --ssid CORP-WIFI --ssid CORP-EAP\n"
                                "  rogueapdetect --pcap walk.pcap --known baseline.json -o rogue.md\n"
                                "  wifisurvey --pcap day1.pcap -o baseline.json   # then: --known baseline.json")
    cap.add_capture_args(p, duration=120)
    g = p.add_argument_group("baseline")
    g.add_argument("--known", metavar="FILE", help="allowlist: JSON {ssid: {bssids, ouis, security, channels}}, CSV "
                   "ssid,bssid[,security[,channel]] or a wifisurvey JSON report")
    g.add_argument("--min-signal", type=int, metavar="DBM", help="ignore transmitters weaker than this (e.g. -75: outside the building)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
