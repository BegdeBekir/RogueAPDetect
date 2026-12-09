import json
import os

import pytest

from rogueapdetect import _wifi as wifi
from rogueapdetect import _wificap as cap
from rogueapdetect import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_weaker_twin(tmp_path):
    r = run(tmp_path)
    assert checks(r) == ["rogue-weaker-twin"]
    rogue = [x for x in r["results"] if x["verdict"] == "rogue"]
    assert len(rogue) == 1 and rogue[0]["ssid"] == "CORP-WIFI" and rogue[0]["security"] == "Open"


def test_allowlist(tmp_path):
    known = tmp_path / "known.csv"
    known.write_text("ssid,bssid,security,channel\nCORP-EAP,00:11:22:33:44:55,WPA2-Enterprise,6\n", encoding="utf-8")
    r = run(tmp_path, "--known", str(known))
    got = {f["check"] for f in r["findings"]}
    assert "rogue-unknown-bssid" in got
    known.write_text('{"CORP-EAP": {"ouis": ["02:00:00"], "security": ["WPA3-Enterprise"], "channels": [1, 11]}}', encoding="utf-8")
    r = run(tmp_path, "--known", str(known))
    got = {f["check"] for f in r["findings"] if f["evidence"]["ssid"] == "CORP-EAP"}
    assert got == {"rogue-security-mismatch", "rogue-unexpected-channel"}


def test_baseline_from_wifisurvey_report(tmp_path):
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"tool": "wifisurvey", "results": [{"ssid": "CORP-5G", "bssid": "02:00:00:00:00:99", "security": "WPA3-SAE"}]}))
    r = run(tmp_path, "--known", str(base))
    assert any(f["check"] == "rogue-unknown-bssid" and f["evidence"]["ssid"] == "CORP-5G" for f in r["findings"])


def test_lookalike():
    assert cli.lookalike("C0RP-WIFI", "CORP-WIFI") == "same name with look-alike characters"
    assert cli.lookalike("corp-wifi", "CORP-WIFI") == "same name, different case"
    assert cli.lookalike("CORP-WIFI-5G", "CORP-WIFI").startswith("corporate name plus suffix")
    assert cli.lookalike("CORP-WIFX", "CORP-WIFI").startswith("differs")
    assert cli.lookalike("GUEST", "CORP-WIFI") == ""


def test_lookalike_and_hotspot_in_lab_names(tmp_path):
    r = run(tmp_path, "--ssid", "CORP-WlFl")
    assert {f["check"] for f in r["findings"]} >= {"rogue-lookalike-ssid"}


def test_karma_from_attack_capture():
    fr = frames("attacks.pcap")
    found, rows = cli.analyse(wifi.bss_table(fr), fr, {}, [], None)
    k = [f for f in found if f.check == "rogue-karma"]
    assert k and k[0].severity == "critical" and len(k[0].evidence["names"]) == 4
