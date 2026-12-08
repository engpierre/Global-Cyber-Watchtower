#!/usr/bin/env python3
"""
fetch_feeds.py
==============
Keyless global cyber-threat intelligence collector for Global Cyber Watchtower.
Collects from CISA KEV, Ransomware.live, Abuse.ch Feodo Tracker, and GitHub Advisories,
normalizes records into `data/threats.json` and local `threatwatch.db`, and tags matches
against `profiles.json`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import sqlite3
from typing import Any
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
PROFILES_PATH = BASE_DIR / "profiles.json"
OUT_JSON = DATA_DIR / "threats.json"
DB_PATH = BASE_DIR / "threatwatch.db"

USER_AGENT = "GlobalCyberWatchtower/1.0 (+https://github.com/engpierre/Global-Cyber-Watchtower)"

# Country ISO-2 -> (Name, Lat, Lon) centroids for geolocation when feeds only supply country code
COUNTRY_CENTROIDS: dict[str, tuple[str, float, float]] = {
    "US": ("United States", 39.8283, -98.5795),
    "CA": ("Canada", 56.1304, -106.3468),
    "GB": ("United Kingdom", 55.3781, -3.4360),
    "UK": ("United Kingdom", 55.3781, -3.4360),
    "DE": ("Germany", 51.1657, 10.4515),
    "FR": ("France", 46.2276, 2.2137),
    "NL": ("Netherlands", 52.1326, 5.2913),
    "IT": ("Italy", 41.8719, 12.5674),
    "ES": ("Spain", 40.4637, -3.7492),
    "CH": ("Switzerland", 46.8182, 8.2275),
    "SE": ("Sweden", 60.1282, 18.6435),
    "PL": ("Poland", 51.9194, 19.1451),
    "RU": ("Russia", 61.5240, 105.3188),
    "CN": ("China", 35.8617, 104.1954),
    "JP": ("Japan", 36.2048, 138.2529),
    "KR": ("South Korea", 35.9078, 127.7669),
    "IN": ("India", 20.5937, 78.9629),
    "AU": ("Australia", -25.2744, 133.7751),
    "BR": ("Brazil", -14.2350, -51.9253),
    "MX": ("Mexico", 23.6345, -102.5528),
    "SG": ("Singapore", 1.3521, 103.8198),
    "IL": ("Israel", 31.0461, 34.8516),
    "AE": ("UAE", 23.4241, 53.8478),
    "ZA": ("South Africa", -30.5595, 22.9375),
    "TR": ("Turkey", 38.9637, 35.2433),
    "UA": ("Ukraine", 48.3794, 31.1656),
    "TW": ("Taiwan", 23.6978, 120.9605),
    "HK": ("Hong Kong", 22.3193, 114.1694),
    "ID": ("Indonesia", -0.7893, 113.9213),
    "TH": ("Thailand", 15.8700, 100.9925),
    "VN": ("Vietnam", 14.0583, 108.2772),
    "CL": ("Chile", -35.6751, -71.5430),
    "CO": ("Colombia", 4.5709, -74.2973),
    "AR": ("Argentina", -38.4161, -63.6167),
    "BE": ("Belgium", 50.5039, 4.4699),
    "AT": ("Austria", 47.5162, 14.5501),
    "NO": ("Norway", 60.4720, 8.4689),
    "FI": ("Finland", 61.9241, 25.7482),
    "DK": ("Denmark", 56.2639, 9.5018),
    "IE": ("Ireland", 53.1424, -7.6921),
    "PT": ("Portugal", 39.3999, -8.2245),
    "RO": ("Romania", 45.9432, 24.9668),
    "CZ": ("Czechia", 49.8175, 15.4730),
    "SA": ("Saudi Arabia", 23.8859, 45.0792),
    "MY": ("Malaysia", 4.2105, 101.9758),
    "PH": ("Philippines", 12.8797, 121.7740),
    "NZ": ("New Zealand", -40.9006, 174.8860),
}

# Vendor HQ / origin coordinates for CISA KEV & Advisories
VENDOR_CENTROIDS: dict[str, tuple[str, float, float]] = {
    "microsoft": ("US", 47.64, -122.13),
    "cisco": ("US", 37.41, -121.95),
    "fortinet": ("US", 37.39, -122.04),
    "palo alto": ("US", 37.38, -121.98),
    "vmware": ("US", 37.40, -122.14),
    "broadcom": ("US", 37.40, -122.14),
    "apple": ("US", 37.33, -122.01),
    "google": ("US", 37.42, -122.08),
    "adobe": ("US", 37.33, -121.89),
    "oracle": ("US", 30.24, -97.72),
    "ivanti": ("US", 40.56, -111.89),
    "citrix": ("US", 26.14, -80.14),
    "juniper": ("US", 37.40, -122.03),
    "atlassian": ("AU", -33.87, 151.21),
    "sap": ("DE", 49.29, 8.64),
    "siemens": ("DE", 48.14, 11.58),
    "schneider": ("FR", 48.89, 2.24),
    "checkpoint": ("IL", 32.07, 34.79),
    "check point": ("IL", 32.07, 34.79),
    "trend micro": ("JP", 35.68, 139.70),
    "sony": ("JP", 35.63, 139.74),
    "samsung": ("KR", 37.26, 127.03),
    "huawei": ("CN", 22.65, 114.06),
    "d-link": ("TW", 25.06, 121.58),
    "asus": ("TW", 25.13, 121.47),
    "synology": ("TW", 25.01, 121.47),
    "qnap": ("TW", 25.06, 121.64),
    "mikrotik": ("LV", 56.95, 24.11),
    "gitlab": ("US", 37.77, -122.42),
    "linux": ("US", 45.52, -122.68),
    "mozilla": ("US", 37.77, -122.42),
    "veeam": ("US", 40.09, -83.12),
    "sonicwall": ("US", 37.43, -121.91),
}


def _fetch_json(url: str, timeout: int = 20) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _resolve_geo(country_code: str | None, text_hint: str = "") -> tuple[str, str, float, float]:
    cc = (country_code or "").strip().upper()
    if cc in COUNTRY_CENTROIDS:
        name, lat, lon = COUNTRY_CENTROIDS[cc]
        return cc, name, lat, lon
    low = text_hint.lower()
    for vendor, (v_cc, lat, lon) in VENDOR_CENTROIDS.items():
        if vendor in low:
            name = COUNTRY_CENTROIDS.get(v_cc, (v_cc, lat, lon))[0]
            return v_cc, name, lat, lon
    return "US", "United States", 38.9072, -77.0369


def _load_profiles() -> list[dict[str, Any]]:
    if not PROFILES_PATH.exists():
        return []
    data = json.loads(PROFILES_PATH.read_text(encoding="utf-8"))
    return data.get("profiles", [])


def _fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _clean_sentence(text: str, max_len: int = 260) -> str:
    txt = re.sub(r"\s+", " ", (text or "")).strip()
    if len(txt) <= max_len:
        return txt
    cut = txt[:max_len].rsplit(" ", 1)[0].rstrip(" ,;:")
    return f"{cut}..."


def _plain_risk_note(text: str) -> str:
    low = text.lower()
    if "server-side request forgery" in low or "ssrf" in low:
        return "An attacker can trick the system into making unauthorized internal network requests, potentially exposing internal services."
    if "authorization bypass" in low or "improper access control" in low or "incorrect authorization" in low:
        return "An attacker may bypass permission checks to access restricted functions or data."
    if "command injection" in low or "os command" in low or "remote code execution" in low:
        return "An attacker could run unauthorized system commands on affected hosts."
    if "buffer overflow" in low or "use-after-free" in low or "sandbox escape" in low:
        return "Memory corruption or sandbox escape could allow crashes or unauthorized code execution."
    if "cross-site scripting" in low or "xss" in low:
        return "Malicious scripts could be injected into user sessions."
    if "directory traversal" in low or "path traversal" in low:
        return "Attackers could read or write files outside intended directories."
    return ""


def _match_profiles(item: dict[str, Any], profiles: list[dict[str, Any]]) -> list[str]:
    haystack = " ".join(
        str(item.get(k, "") or "")
        for k in ("title", "vendor", "product", "sector", "summary", "cve", "country_name", "source")
    ).lower()
    cc = str(item.get("country_code") or "").upper()
    matched: list[str] = []
    for p in profiles:
        kws = [str(k).lower() for k in p.get("keywords", [])]
        countries = {str(c).upper() for c in p.get("countries", [])}
        sectors = [str(s).lower() for s in p.get("sectors", [])]
        kw_hit = any(kw in haystack for kw in kws if kw)
        sec_hit = any(sec in str(item.get("sector", "")).lower() for sec in sectors if sec)
        # Match on keyword hit, Canadian target country, or high-severity sector+country overlap
        if kw_hit or cc == "CA" or (sec_hit and cc in countries):
            matched.append(str(p.get("id")))
    return matched


def fetch_cccs_alerts(limit: int = 30) -> list[dict[str, Any]]:
    """Fetches official Canadian Centre for Cyber Security (CCCS) Atom alerts & advisories."""
    url = "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"
    xml_text = _fetch_text(url)
    root = ET.fromstring(xml_text)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    items: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ns)[:limit]:
        entry_id = (entry.findtext("atom:id", "", ns) or "").strip()
        title = html.unescape((entry.findtext("atom:title", "", ns) or "").strip())
        updated = (entry.findtext("atom:updated", "", ns) or "")[:19]
        link_el = entry.find("atom:link", ns)
        link = link_el.attrib.get("href", "https://www.cyber.gc.ca/en/alerts-advisories") if link_el is not None else "https://www.cyber.gc.ca/en/alerts-advisories"
        raw_sum = entry.findtext("atom:summary", "", ns) or entry.findtext("atom:content", "", ns) or ""
        summary = html.unescape(re.sub(r"<[^>]+>", " ", raw_sum))
        summary = re.sub(r"\s+", " ", summary).strip()[:360]
        is_alert = ("alert" in title.lower()) or ("AL" in entry_id and "AV" not in entry_id) or ("critical" in title.lower())
        cves = re.findall(r"CVE-\d{4}-\d{4,7}", f"{title} {summary}", flags=re.IGNORECASE)
        items.append(
            {
                "id": f"CCCS-{abs(hash(entry_id or title)) % 1000000}",
                "title": title,
                "category": "CCCS",
                "source": "CCCS (Canada)",
                "status": "CONFIRMED",
                "severity": "CRITICAL" if is_alert else "HIGH",
                "vendor": "Canadian Cyber Centre",
                "product": cves[0].upper() if cves else "Gov / Critical Infra Advisory",
                "affected_label": f"Canadian Systems / {cves[0].upper()}" if cves else "Canadian Government & Critical Infrastructure",
                "sector": "Canadian Cyber Centre",
                "cve": cves[0].upper() if cves else "",
                "country_code": "CA",
                "country_name": "Canada",
                "lat": 45.4215,
                "lon": -75.6972,
                "published_at": updated,
                "summary": _clean_sentence(summary or title, 280),
                "action": "Review the official CCCS advisory and apply vendor patches or mitigations across Canadian systems.",
                "url": link,
            }
        )
    return items


def fetch_cisa_kev(limit: int = 45) -> list[dict[str, Any]]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = _fetch_json(url)
    vulns = data.get("vulnerabilities", [])
    vulns_sorted = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)[:limit]
    items: list[dict[str, Any]] = []
    for v in vulns_sorted:
        vendor = str(v.get("vendorProject", "Unknown"))
        product = str(v.get("product", ""))
        cve = str(v.get("cveID", ""))
        cc, cname, lat, lon = _resolve_geo(None, f"{vendor} {product}")
        ransom = str(v.get("knownRansomwareCampaignUse", "Unknown"))
        items.append(
            {
                "id": f"KEV-{cve}",
                "title": f"{vendor} {product} — {v.get('vulnerabilityName', '')} ({cve})".strip(" —"),
                "category": "KEV",
                "source": "CISA KEV",
                "status": "CONFIRMED",
                "severity": "CRITICAL" if ransom.lower() == "known" else "HIGH",
                "vendor": vendor,
                "product": product,
                "affected_label": f"{vendor} — {product}".strip(" —"),
                "sector": "Enterprise / Infrastructure",
                "cve": cve,
                "country_code": cc,
                "country_name": cname,
                "lat": lat,
                "lon": lon,
                "published_at": str(v.get("dateAdded", "")),
                "summary": _clean_sentence(f"{v.get('shortDescription', '')} Confirmed as actively exploited in the wild.", 300),
                "action": f"{v.get('requiredAction', 'Apply vendor mitigations')} (CISA due date: {v.get('dueDate', 'ASAP')}).",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            }
        )
    return items


def fetch_ransomware_live(limit: int = 50) -> list[dict[str, Any]]:
    url = "https://api.ransomware.live/v2/recentvictims"
    data = _fetch_json(url)
    if not isinstance(data, list):
        return []
    items: list[dict[str, Any]] = []
    for idx, v in enumerate(data[:limit]):
        victim = str(v.get("victim") or v.get("post_title") or "Unknown Victim")
        group = str(v.get("group") or v.get("group_name") or "Unknown")
        cc_raw = str(v.get("country") or "").upper()
        cc, cname, lat, lon = _resolve_geo(cc_raw, victim)
        sector = str(v.get("activity") or "Corporate")
        disc = str(v.get("discovered") or v.get("published") or "")[:19]
        items.append(
            {
                "id": f"RW-{idx}-{abs(hash(victim + group)) % 100000}",
                "title": f"{victim} — Claimed Ransomware Incident ({group})",
                "category": "RANSOMWARE",
                "source": "Ransomware.live",
                "status": "CLAIMED",
                "severity": "HIGH",
                "vendor": victim,
                "product": group,
                "affected_label": f"{victim} — {sector}",
                "sector": sector,
                "cve": "",
                "country_code": cc,
                "country_name": cname,
                "lat": lat,
                "lon": lon,
                "published_at": disc,
                "summary": _clean_sentence(
                    str(v.get("description") or f'The ransomware group "{group}" publicly listed {victim} on its leak site, claiming unauthorized access or data exfiltration.'),
                    280,
                ),
                "action": f"If {victim} is in your supply chain, verify vendor status, audit shared credentials/API keys, and monitor for phishing.",
                "url": str(v.get("post_url") or v.get("permalink") or "https://www.ransomware.live/"),
            }
        )
    return items


def fetch_feodo_c2(limit: int = 25) -> list[dict[str, Any]]:
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    data = _fetch_json(url)
    if not isinstance(data, list):
        return []
    # Prioritize online C2s, then most recently seen
    data_sorted = sorted(
        data,
        key=lambda x: (0 if str(x.get("status", "")).lower() == "online" else 1, str(x.get("last_online") or "")),
        reverse=False,
    )
    online = [x for x in data if str(x.get("status", "")).lower() == "online"]
    recent = sorted(data, key=lambda x: str(x.get("last_online") or x.get("first_seen") or ""), reverse=True)
    picked = (online + [x for x in recent if x not in online])[:limit]
    items: list[dict[str, Any]] = []
    for v in picked:
        ip = str(v.get("ip_address", ""))
        port = str(v.get("port", ""))
        malware = str(v.get("malware", "Botnet C2"))
        st = str(v.get("status") or "unknown").lower()
        cc_raw = str(v.get("country") or "").upper()
        cc, cname, lat, lon = _resolve_geo(cc_raw, "")
        as_name = str(v.get("as_name") or "")
        items.append(
            {
                "id": f"C2-{ip}-{port}",
                "title": f"{'Active' if st == 'online' else 'Tracked'} {malware} Botnet C2 ({ip}:{port})",
                "category": "BOTNET_C2",
                "source": "Abuse.ch Feodo",
                "status": "CONFIRMED",
                "severity": "HIGH",
                "vendor": malware,
                "product": as_name or ip,
                "affected_label": f"Network Perimeter / {malware} C2 ({ip}:{port})",
                "sector": "Network / C2 Infrastructure",
                "cve": "",
                "country_code": cc,
                "country_name": cname,
                "lat": lat,
                "lon": lon,
                "published_at": str(v.get("last_online") or v.get("first_seen") or ""),
                "summary": f"{'Active' if st == 'online' else 'Recently observed'} {malware} command-and-control server at {ip}:{port} ({as_name or 'external host'}), used to control infected devices.",
                "action": f"Block traffic to/from {ip}:{port} at your perimeter firewall and check SIEM logs for past connections.",
                "url": "https://feodotracker.abuse.ch/",
            }
        )
    return items


def fetch_cisa_ics(limit: int = 18) -> list[dict[str, Any]]:
    """Fetches latest 2026 CISA ICS / OT Advisories from official cisagov/CSAF GitHub repository."""
    idx_url = "https://api.github.com/repos/cisagov/CSAF/contents/csaf_files/OT/white/2026"
    files = _fetch_json(idx_url)
    if not isinstance(files, list):
        return []
    items: list[dict[str, Any]] = []
    for fmeta in reversed(files[-limit:]):
        dl = fmeta.get("download_url")
        if not dl:
            continue
        try:
            doc = _fetch_json(dl, timeout=12)
        except Exception:
            continue
        meta = doc.get("document") or {}
        title = str(meta.get("title") or fmeta.get("name", "ICS Advisory"))
        pub = str((meta.get("tracking") or {}).get("current_release_date") or "")[:19]
        notes = meta.get("notes") or []
        summary_txt = ""
        for n in notes:
            if isinstance(n, dict) and n.get("category") in ("summary", "general", "description"):
                summary_txt = str(n.get("text") or "")
                if summary_txt:
                    break
        vulns = doc.get("vulnerabilities") or []
        cve = ""
        if vulns and isinstance(vulns, list):
            cve = str(vulns[0].get("cve") or "")
        refs = meta.get("references") or []
        adv_url = f"https://www.cisa.gov/news-events/ics-advisories/{fmeta['name'].replace('.json', '')}"
        for r in refs:
            if isinstance(r, dict) and str(r.get("url", "")).startswith("https://www.cisa.gov/"):
                adv_url = str(r["url"])
                break
        cc, cname, lat, lon = _resolve_geo(None, f"{title} {summary_txt}")
        items.append(
            {
                "id": f"ICS-{fmeta['name'].replace('.json', '')}",
                "title": f"[ICS/OT] {title}" + (f" ({cve})" if cve else ""),
                "category": "ICS",
                "source": "CISA ICS/OT",
                "status": "CONFIRMED",
                "severity": "CRITICAL" if "critical" in summary_txt.lower() else "HIGH",
                "vendor": title.split()[0] if title else "ICS Vendor",
                "product": title,
                "affected_label": f"OT/ICS — {title}",
                "sector": "Energy / Industrial OT",
                "cve": cve,
                "country_code": cc,
                "country_name": cname,
                "lat": lat,
                "lon": lon,
                "published_at": pub,
                "summary": _clean_sentence(summary_txt or f"Official CISA Industrial Control Systems (ICS/OT) advisory for {title}.", 280),
                "action": f"Check if {title} OT/SCADA equipment is deployed and apply vendor network segmentation or firmware updates.",
                "url": adv_url,
            }
        )
    return items


def fetch_sec_8k_cyber(limit: int = 15) -> list[dict[str, Any]]:
    """Fetches SEC Form 8-K Item 1.05 material cybersecurity incident disclosures."""
    url = "https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K&dateRange=custom&startdt=2026-01-01"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "GlobalCyberWatchtower/1.0 (admin@globalcyberwatchtower.org)", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    hits = ((data.get("hits") or {}).get("hits") or [])
    # Sort newest file_date first
    hits_sorted = sorted(hits, key=lambda h: str((h.get("_source") or {}).get("file_date") or ""), reverse=True)[:limit]
    items: list[dict[str, Any]] = []
    for h in hits_sorted:
        src = h.get("_source") or {}
        names = src.get("display_names") or []
        comp = str(names[0]) if names else "Public Company"
        comp_clean = re.sub(r"\s*\(CIK\s+\d+\)", "", comp).strip()
        fdate = str(src.get("file_date") or "")
        states = src.get("biz_states") or []
        st_code = str(states[0]) if states else "US"
        adsh = str(src.get("adsh") or "")
        ciks = src.get("ciks") or []
        cik_num = str(int(ciks[0])) if ciks else ""
        sec_url = (
            f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{adsh.replace('-', '')}"
            if cik_num and adsh
            else "https://www.sec.gov/edgar/searchedgar/companysearch"
        )
        items.append(
            {
                "id": f"SEC8K-{adsh or abs(hash(comp_clean + fdate))}",
                "title": f"{comp_clean} — SEC 8-K Item 1.05 Cyber Incident Disclosure",
                "category": "SEC_8K",
                "source": "SEC EDGAR 8-K",
                "status": "CONFIRMED",
                "severity": "HIGH",
                "vendor": comp_clean,
                "product": "Item 1.05 Material Cyber Filing",
                "affected_label": f"{comp_clean} ({st_code}) — Public Filing",
                "sector": "Public Company / Disclosure",
                "cve": "",
                "country_code": "US",
                "country_name": f"United States ({st_code})",
                "lat": 38.9072,
                "lon": -77.0369,
                "published_at": fdate,
                "summary": f"{comp_clean} filed an official SEC Form 8-K (Item 1.05) disclosing a material cybersecurity incident on {fdate}.",
                "action": f"Review whether {comp_clean} is a vendor or partner in your supply chain and inspect the Form 8-K filing for impact scope.",
                "url": sec_url,
            }
        )
    return items


def enrich_epss(items: list[dict[str, Any]]) -> int:
    """Queries FIRST.org EPSS API to attach exploitation probability (%) to CVE records."""
    cves = sorted({str(it.get("cve") or "").upper() for it in items if str(it.get("cve") or "").upper().startswith("CVE-")})
    if not cves:
        return 0
    epss_map: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), 50):
        chunk = ",".join(cves[i : i + 50])
        try:
            data = _fetch_json(f"https://api.first.org/data/v1/epss?cve={chunk}", timeout=12)
            for row in data.get("data") or []:
                c = str(row.get("cve") or "").upper()
                if c:
                    epss_map[c] = (float(row.get("epss") or 0.0), float(row.get("percentile") or 0.0))
        except Exception:
            continue
    enriched = 0
    for it in items:
        c = str(it.get("cve") or "").upper()
        if c in epss_map:
            prob, pct = epss_map[c]
            it["epss_prob"] = round(prob * 100.0, 2)
            it["epss_percentile"] = round(pct * 100.0, 1)
            enriched += 1
    return enriched


def fetch_github_advisories(limit: int = 30) -> list[dict[str, Any]]:
    url = f"https://api.github.com/advisories?per_page={limit}&severity=critical"
    data = _fetch_json(url)
    if not isinstance(data, list):
        return []
    items: list[dict[str, Any]] = []
    for v in data:
        ghsa = str(v.get("ghsa_id", ""))
        cve = str(v.get("cve_id") or ghsa)
        sev = str(v.get("severity") or "high").upper()
        summary = str(v.get("summary") or "")
        vulns = v.get("vulnerabilities") or []
        pkg = ""
        eco = ""
        if vulns and isinstance(vulns, list):
            p = vulns[0].get("package") or {}
            pkg = str(p.get("name") or "")
            eco = str(p.get("ecosystem") or "")
        cc, cname, lat, lon = _resolve_geo(None, f"{pkg} {summary}")
        short_title = _clean_sentence(summary, 95)
        risk_note = _plain_risk_note(summary)
        full_summary = _clean_sentence(f"{summary} {risk_note}".strip(), 300)
        if pkg and eco:
            affected_lbl = f"{pkg} ({eco})"
            action_txt = f"Audit {eco} dependencies for `{pkg}` and upgrade to the patched release."
        elif pkg:
            affected_lbl = pkg
            action_txt = f"Check if `{pkg}` is deployed in your environment and apply the vendor patch."
        else:
            affected_lbl = _clean_sentence(summary.split(" through ")[0].split(" before ")[0].split(" contains ")[0], 55) or ghsa
            action_txt = f"Check if {affected_lbl} is in use across your systems or vendors and apply the patched release."
        items.append(
            {
                "id": f"GHSA-{ghsa}",
                "title": f"{affected_lbl} — {short_title} ({cve})",
                "category": "ADVISORY",
                "source": "GitHub Advisories",
                "status": "REPORTED",
                "severity": "CRITICAL" if sev == "CRITICAL" else "HIGH",
                "vendor": eco or affected_lbl,
                "product": pkg or affected_lbl,
                "affected_label": affected_lbl,
                "sector": "Software Supply Chain",
                "cve": cve,
                "country_code": cc,
                "country_name": cname,
                "lat": lat,
                "lon": lon,
                "published_at": str(v.get("published_at") or "")[:19],
                "summary": full_summary,
                "action": action_txt,
                "url": str(v.get("html_url") or f"https://github.com/advisories/{ghsa}"),
            }
        )
    return items


def _save_sqlite(items: list[dict[str, Any]]) -> None:
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threats (
                id TEXT PRIMARY KEY,
                title TEXT,
                category TEXT,
                source TEXT,
                status TEXT,
                severity TEXT,
                vendor TEXT,
                product TEXT,
                sector TEXT,
                cve TEXT,
                country_code TEXT,
                country_name TEXT,
                lat REAL,
                lon REAL,
                published_at TEXT,
                summary TEXT,
                action TEXT,
                url TEXT,
                matched_profiles TEXT,
                updated_at TEXT
            )
            """
        )
        now_iso = datetime.now(timezone.utc).isoformat()
        for it in items:
            conn.execute(
                """
                INSERT OR REPLACE INTO threats VALUES (
                    ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
                )
                """,
                (
                    it["id"], it["title"], it["category"], it["source"], it["status"],
                    it["severity"], it["vendor"], it["product"], it["sector"], it["cve"],
                    it["country_code"], it["country_name"], it["lat"], it["lon"],
                    it["published_at"], it["summary"], it["action"], it["url"],
                    json.dumps(it.get("matched_profiles", [])), now_iso,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    profiles = _load_profiles()

    all_items: list[dict[str, Any]] = []
    feed_stats: dict[str, int] = {}

    for name, fn in (
        ("CCCS (Canada)", fetch_cccs_alerts),
        ("CISA ICS/OT", fetch_cisa_ics),
        ("CISA KEV", fetch_cisa_kev),
        ("SEC EDGAR 8-K", fetch_sec_8k_cyber),
        ("Ransomware.live", fetch_ransomware_live),
        ("Abuse.ch Feodo", fetch_feodo_c2),
        ("GitHub Advisories", fetch_github_advisories),
    ):
        try:
            batch = fn()
            feed_stats[name] = len(batch)
            all_items.extend(batch)
            print(f"[fetch_feeds] {name}: {len(batch)} items", flush=True)
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            feed_stats[name] = 0
            print(f"[fetch_feeds] WARN {name} failed: {exc}", flush=True)

    # Enrich CVE records with FIRST.org EPSS exploitation probability
    epss_count = enrich_epss(all_items)
    print(f"[fetch_feeds] FIRST EPSS enriched {epss_count} CVE records", flush=True)

    # Tag profile matches + slight jitter for overlapping country centroids so globe pins separate cleanly
    seen_coords: dict[tuple[float, float], int] = {}
    for it in all_items:
        it["matched_profiles"] = _match_profiles(it, profiles)
        key = (round(float(it["lat"]), 2), round(float(it["lon"]), 2))
        idx = seen_coords.get(key, 0)
        seen_coords[key] = idx + 1
        if idx > 0:
            angle = idx * 0.65
            radius = 0.6 + (idx % 5) * 0.45
            it["lat"] = round(float(it["lat"]) + radius * (0.5 if idx % 2 == 0 else -0.5) * (angle % 1.7), 3)
            it["lon"] = round(float(it["lon"]) + radius * (0.6 if idx % 3 == 0 else -0.6) * ((angle + 0.5) % 1.9), 3)

    # Sort: matched profiles first, then CONFIRMED (CISA KEV / CCCS) ahead of CLAIMED/REPORTED, then severity, then newest
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    status_rank = {"CONFIRMED": 0, "CLAIMED": 1, "REPORTED": 2}
    all_items.sort(key=lambda x: x.get("published_at") or "", reverse=True)
    all_items.sort(
        key=lambda x: (
            0 if x["matched_profiles"] else 1,
            status_rank.get(x["status"], 3),
            sev_rank.get(x["severity"], 3),
        )
    )

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_count": len(all_items),
        "feed_stats": feed_stats,
        "profiles": profiles,
        "threats": all_items,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    _save_sqlite(all_items)
    print(f"[fetch_feeds] Saved {len(all_items)} normalized threats -> {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
