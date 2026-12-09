#!/usr/bin/env python3
"""
build_cloudflare.py
===================
Compiles `data/threats.json` + `.env` SHA-256 PIN gate into a single self-contained
`cloudflare_deploy/index.html` for Cloudflare Pages deployment (`pierres_power_scraper` pattern).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"
THREATS_JSON = BASE_DIR / "data" / "threats.json"
DEPLOY_DIR = BASE_DIR / "cloudflare_deploy"
OUTPUT_HTML = DEPLOY_DIR / "index.html"


def _read_pin_from_env() -> str:
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "WATCHTOWER_PIN":
                return v.strip().strip('"').strip("'")
    pin = os.environ.get("WATCHTOWER_PIN", "").strip()
    if not pin:
        raise RuntimeError("WATCHTOWER_PIN missing in .env and environment.")
    return pin


def main() -> int:
    if not THREATS_JSON.exists():
        raise FileNotFoundError(f"Missing {THREATS_JSON} — run scraper/fetch_feeds.py first.")

    payload = json.loads(THREATS_JSON.read_text(encoding="utf-8"))
    pin = _read_pin_from_env()
    pin_sha256 = hashlib.sha256(pin.encode("utf-8")).hexdigest()

    # Prevent accidental </script> injection inside inline JSON
    embedded_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Global Cyber Watchtower — Live Threat Intelligence</title>
  <link rel="stylesheet" href="https://unpkg.com/maplibre-gl@5.24.1/dist/maplibre-gl.css">
  <script src="https://unpkg.com/maplibre-gl@5.24.1/dist/maplibre-gl.js" defer></script>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #060913;
      --panel: #0c1222;
      --panel-2: #111a30;
      --border: #1e293b;
      --control-border: #7888a0;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --crit: #ef4444;
      --high: #f59e0b;
      --ok: #10b981;
      --match: #a855f7;
      --scrollbar-thumb: #334155;
      --scrollbar-track: #0b1020;
      scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track);
    }}
    @supports not (scrollbar-color: auto) {{
      .scroller {{ scrollbar-width: auto; }}
      .scroller::-webkit-scrollbar {{ width: 8px; height: 8px; }}
      .scroller::-webkit-scrollbar-thumb {{ background: var(--scrollbar-thumb); border-radius: 4px; }}
      .scroller::-webkit-scrollbar-track {{ background: var(--scrollbar-track); }}
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      height: 100%;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }}
    .app {{
      display: grid;
      grid-template-rows: auto auto auto auto auto 1fr;
      height: 100dvh;
      overflow: hidden;
    }}
    header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 10px 18px;
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    .brand-title {{
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .visually-hidden:where(:not(:focus-within, :active)) {{
      position: absolute !important;
      clip-path: inset(50%) !important;
      overflow: hidden !important;
      width: 1px !important;
      height: 1px !important;
      margin: -1px !important;
      padding: 0 !important;
      border: 0 !important;
      white-space: nowrap !important;
    }}
    .skip-link:focus-visible {{
      position: fixed;
      top: 10px;
      left: 10px;
      z-index: 100;
      background: #0369a1;
      color: #fff;
      padding: 10px 14px;
      border-radius: 8px;
      text-decoration: none;
      font-weight: 700;
      font-size: 13px;
    }}
    :where(a:any-link, button, input, select, textarea):focus-visible {{
      outline: 3px solid #38bdf8;
      outline-offset: 2px;
    }}
    @media (prefers-reduced-motion: reduce) {{
      * {{ transition: none !important; animation: none !important; }}
    }}
    .pulse-dot {{
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--ok);
      box-shadow: 0 0 10px var(--ok);
    }}
    .stats {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      font-size: 12px;
    }}
    .stat-pill {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      padding: 4px 10px;
      border-radius: 999px;
      color: var(--muted);
    }}
    .stat-pill b {{ color: var(--text); }}
    .toolbar {{
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 8px 18px;
      background: #090e1b;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }}
    .btn-group {{ display: flex; gap: 6px; flex-wrap: wrap; }}
    button, select, input {{
      font: inherit;
      color: var(--text);
      background: var(--panel-2);
      border: 1px solid var(--control-border);
      border-radius: 8px;
      padding: 6px 11px;
      font-size: 13px;
      min-block-size: 36px;
      min-inline-size: 36px;
    }}
    ::placeholder {{ color: #94a3b8; opacity: 1; }}
    @media (pointer: coarse) {{
      button, select, input, .inc-link {{
        min-block-size: 44px;
        min-inline-size: 44px;
      }}
    }}
    button {{ cursor: pointer; transition: border-color .15s, background .15s; }}
    button:hover {{ border-color: var(--accent); }}
    button.active {{
      background: rgba(56, 189, 248, 0.2);
      border-color: var(--accent);
      color: #fff;
      font-weight: 600;
    }}
    button.primary {{
      background: #0369a1;
      border-color: #38bdf8;
      color: #fff;
      font-weight: 600;
    }}
    button.primary:hover {{ background: #075985; }}
    input[type="search"] {{
      min-width: 170px;
      flex: 0 1 220px;
      max-width: 240px;
    }}
    .search-label {{
      font-size: 12.5px;
      font-weight: 600;
      color: var(--muted);
    }}
    #entity-quick-select {{
      min-block-size: 36px;
      max-width: 270px;
    }}
    .quick-chips-bar[hidden] {{ display: none; }}
    .quick-chips-bar {{
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      padding: 6px 18px;
      background: #080d1a;
      border-bottom: 1px solid var(--border);
    }}
    .quick-chips-label {{
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-right: 4px;
    }}
    .quick-chip-active {{
      background: rgba(56, 189, 248, 0.24) !important;
      border-color: #38bdf8 !important;
      color: #ffffff !important;
      box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.55);
    }}
    .quick-reset-btn {{
      margin-left: auto;
      min-block-size: 28px;
      min-inline-size: 28px;
      padding: 2px 11px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: var(--panel-2);
      border: 1px solid var(--control-border);
      color: #cbd5e1;
    }}
    .quick-reset-btn.is-filtered {{
      background: #0369a1;
      border-color: #38bdf8;
      color: #ffffff;
      font-weight: 700;
    }}
    .quick-reset-btn.is-filtered:hover {{
      background: #075985;
    }}
    main {{
      display: grid;
      grid-template-columns: minmax(0, 1fr) 440px;
      min-height: 0;
    }}
    @media (max-width: 1440px) {{
      main {{ grid-template-columns: minmax(0, 1fr) 360px; }}
      .toolbar {{ gap: 8px; padding: 6px 14px; }}
      #entity-quick-select {{ max-width: 220px; }}
      input[type="search"] {{ min-width: 150px; flex: 0 1 180px; }}
    }}
    @media (max-width: 1200px) {{
      main {{ grid-template-columns: minmax(0, 1fr) 330px; }}
      .legend {{ gap: 8px; padding: 6px 9px; font-size: 11px; }}
    }}
    @media (max-height: 780px) {{
      .app {{ height: auto; min-height: 100dvh; overflow-y: auto; }}
      main {{ min-height: 480px; }}
      .globe-wrap {{ min-height: 460px; }}
      .side {{ max-height: 75dvh; }}
    }}
    @media (max-width: 960px) {{
      main {{ grid-template-columns: 1fr; grid-template-rows: 46dvh 1fr; }}
    }}
    .globe-wrap {{
      position: relative;
      background: radial-gradient(circle at 50% 45%, #0c1730 0%, #050811 78%);
      min-height: 0;
      overflow: hidden;
    }}
    #globeViz {{ width: 100%; height: 100%; }}
    .globe-hud {{
      position: absolute;
      left: 14px;
      bottom: 14px;
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      z-index: 5;
    }}
    .legend {{
      position: absolute;
      left: 14px;
      top: 14px;
      background: rgba(12, 18, 34, 0.85);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 8px 12px;
      font-size: 12px;
      display: flex;
      gap: 12px;
      z-index: 5;
      backdrop-filter: blur(6px);
    }}
    .basemap-hud {{
      position: absolute;
      top: 14px;
      right: 14px;
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      z-index: 5;
    }}
    .maplibregl-popup-content {{
      background: #0c1222 !important;
      color: #e2e8f0 !important;
      border: 1px solid var(--control-border);
      border-radius: 8px !important;
      padding: 8px 10px !important;
      font-size: 12.5px;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.65) !important;
    }}
    .maplibregl-popup-anchor-bottom .maplibregl-popup-tip {{ border-top-color: #0c1222 !important; }}
    .maplibregl-popup-anchor-top .maplibregl-popup-tip {{ border-bottom-color: #0c1222 !important; }}
    .maplibregl-popup-anchor-left .maplibregl-popup-tip {{ border-right-color: #0c1222 !important; }}
    .maplibregl-popup-anchor-right .maplibregl-popup-tip {{ border-left-color: #0c1222 !important; }}
    .maplibregl-ctrl-attrib {{
      background: rgba(12, 18, 34, 0.78) !important;
      color: #94a3b8 !important;
      font-size: 11px !important;
    }}
    .maplibregl-ctrl-attrib a {{ color: #38bdf8 !important; }}
    .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; }}
    .side {{
      display: grid;
      grid-template-rows: 1fr;
      border-left: 1px solid var(--border);
      background: var(--panel);
      min-height: 0;
    }}
    .feed-list {{
      list-style: none;
      margin: 0;
      overflow-y: auto;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }}
    .card {{
      width: 100%;
      text-align: left;
      display: block;
      background: var(--panel-2);
      border: 1px solid var(--control-border);
      border-left: 4px solid var(--high);
      border-radius: 10px;
      padding: 10px 12px;
      cursor: pointer;
    }}
    .card:hover {{ border-color: var(--accent); }}
    .card.CRITICAL {{ border-left-color: var(--crit); }}
    .card.MATCHED {{ box-shadow: inset 0 0 0 1px rgba(168, 85, 247, 0.45); }}
    .card.selected {{ outline: 2px solid var(--accent); }}
    .badges {{ display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 5px; font-size: 11px; }}
    .badge {{
      padding: 2px 7px;
      border-radius: 6px;
      font-weight: 700;
      letter-spacing: 0.02em;
      background: #1e293b;
      color: #cbd5e1;
    }}
    .badge.CONFIRMED {{ background: rgba(16, 185, 129, 0.18); color: #34d399; }}
    .badge.CLAIMED {{ background: rgba(245, 158, 11, 0.18); color: #fbbf24; }}
    .badge.REPORTED {{ background: rgba(56, 189, 248, 0.18); color: #38bdf8; }}
    .badge.CRITICAL {{ background: rgba(239, 68, 68, 0.22); color: #f87171; }}
    .badge.STACK {{ background: rgba(168, 85, 247, 0.25); color: #e9d5ff; }}
    .card-title {{ font-size: 13.5px; font-weight: 600; line-height: 1.35; margin-bottom: 4px; }}
    .card-meta {{ font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; gap: 8px; }}
    .action-box {{
      margin-top: 8px;
      padding: 12px 14px;
      border-radius: 10px;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.35);
      font-size: 14.5px;
      line-height: 1.5;
      color: #a7f3d0;
    }}
    #incidentDialog[open] {{
      max-width: 740px;
      padding: 24px 26px;
      max-height: 88dvh;
      overflow-y: auto;
    }}
    .inc-head {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
    }}
    .inc-close {{
      padding: 4px 10px;
      font-size: 18px;
      line-height: 1;
      border-radius: 8px;
    }}
    #incidentTitle {{
      margin: 10px 0 8px 0;
      font-size: 20px;
      line-height: 1.3;
      color: #fff;
    }}
    .inc-meta {{
      font-size: 14px;
      color: var(--muted);
      margin-bottom: 14px;
      line-height: 1.45;
    }}
    .inc-section {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
      margin-bottom: 12px;
      font-size: 15px;
      line-height: 1.55;
      color: #e2e8f0;
    }}
    .inc-label {{
      font-size: 11.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--accent);
      margin-bottom: 6px;
    }}
    .inc-footer {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 16px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
    }}
    .inc-link {{
      display: inline-flex;
      align-items: center;
      min-block-size: 36px;
      min-inline-size: 36px;
      padding: 6px 12px;
      border-radius: 8px;
      border: 1px solid var(--control-border);
      background: var(--panel-2);
      color: var(--accent);
      text-decoration: none;
      font-size: 13px;
      font-weight: 600;
    }}
    .inc-link:hover {{ border-color: var(--accent); }}
    .pivot-banner[hidden] {{ display: none; }}
    .pivot-banner {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 8px 18px;
      background: rgba(15, 23, 42, 0.96);
      border-bottom: 1px solid var(--accent);
      font-size: 13px;
      color: #f8fafc;
    }}
    .pivot-title {{ font-weight: 600; }}
    .ent-chips {{
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin: 0 0 12px 0;
    }}
    .ent-chip {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      min-block-size: 32px;
      min-inline-size: 32px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12.5px;
      font-weight: 700;
      background: #0f172a;
      cursor: pointer;
    }}
    .ent-cves {{ color: #38BDF8; border-color: #38BDF8; }}
    .ent-suppliers {{ color: #F59E0B; border-color: #F59E0B; }}
    .ent-companies {{ color: #F87171; border-color: #F87171; }}
    .ent-actors {{ color: #C084FC; border-color: #C084FC; }}
    .inc-linked[hidden] {{ display: none; }}
    .inc-linked {{
      margin-top: 12px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
    }}
    .linked-list {{
      list-style: none;
      margin: 6px 0 0 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 6px;
      max-height: 190px;
      overflow-y: auto;
    }}
    .linked-row {{
      width: 100%;
      text-align: left;
      display: flex;
      flex-direction: column;
      gap: 3px;
      padding: 7px 10px;
      border-radius: 8px;
      background: #0c1222;
      border: 1px solid var(--control-border);
      font-size: 12.5px;
      min-block-size: 36px;
    }}
    .linked-row:hover {{ border-color: var(--accent); }}
    .area-strip[hidden] {{ display: none; }}
    .area-strip {{
      display: grid;
      grid-template-columns: 1.25fr 1.15fr 1fr 1fr;
      gap: 10px;
      align-items: stretch;
      padding: 8px 18px;
      background: #0a1020;
      border-bottom: 1px solid var(--border);
    }}
    @media (max-width: 1100px) {{
      .area-strip {{ grid-template-columns: 1fr 1fr; }}
    }}
    @media (max-width: 700px) {{
      .area-strip {{ grid-template-columns: 1fr; }}
    }}
    .area-block {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 8px 10px;
      min-width: 0;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 5px;
    }}
    .area-top {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .area-k {{
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--accent);
    }}
    .area-split {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      font-size: 13px;
      color: var(--text);
    }}
    .area-hint {{
      font-size: 11px;
      color: var(--muted);
      line-height: 1.3;
    }}
    .spark-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }}
    .delta-badge {{
      padding: 3px 8px;
      border-radius: 6px;
      font-size: 11.5px;
      font-weight: 700;
      white-space: nowrap;
      background: #1e293b;
      color: #cbd5e1;
    }}
    .delta-badge.up {{ background: rgba(239, 68, 68, 0.22); color: #fca5a5; }}
    .delta-badge.down {{ background: rgba(16, 185, 129, 0.2); color: #34d399; }}
    .pill-row {{ display: flex; gap: 5px; flex-wrap: wrap; }}
    .cat-pill {{
      min-block-size: 28px;
      min-inline-size: 28px;
      padding: 3px 8px;
      font-size: 11.5px;
      border-radius: 6px;
      border: 1px solid var(--control-border);
      background: #0c1222;
      color: var(--text);
    }}
    .country-link {{
      min-block-size: 26px;
      min-inline-size: 26px;
      padding: 2px 8px;
      font-size: 12.5px;
      border-radius: 6px;
      color: var(--accent);
      border: 1px solid var(--control-border);
      background: var(--panel-2);
    }}
    /* Native modal dialog rules per modern-web-guidance */
    dialog[open] {{
      background: var(--panel);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      max-width: 680px;
      width: calc(100% - 32px);
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.7);
    }}
    dialog:modal {{ overscroll-behavior: contain; }}
    dialog::backdrop {{
      background: rgba(3, 6, 14, 0.84);
      backdrop-filter: blur(6px);
      overflow: hidden;
      overscroll-behavior: contain;
    }}
    textarea {{
      width: 100%;
      min-height: 260px;
      background: #060a14;
      color: #e2e8f0;
      border: 1px solid var(--control-border);
      border-radius: 8px;
      padding: 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
    }}
    .pin-err {{ color: #f87171; font-size: 12.5px; min-height: 18px; margin-top: 6px; }}
  </style>
</head>
<body>
  <div class="app" id="appRoot">
    <header>
      <a href="#feedHeading" class="skip-link visually-hidden">Skip to threat feed</a>
      <div class="brand">
        <span class="pulse-dot" aria-hidden="true"></span>
        <h1 class="brand-title">GLOBAL CYBER WATCHTOWER</h1>
      </div>
      <div class="stats" id="statsBar"></div>
      <div class="btn-group">
        <button type="button" class="primary" id="btnBrief">Export Team Brief</button>
        <button type="button" id="btnLock">Lock</button>
      </div>
    </header>

    <div class="toolbar">
      <div class="btn-group" id="profileTabs" role="group" aria-label="Watch profiles"></div>
      <label for="catFilter" class="visually-hidden">Filter by threat category</label>
      <select id="catFilter">
        <option value="ALL">All Categories</option>
        <option value="CCCS">CCCS Canada (Confirmed)</option>
        <option value="ICS">CISA ICS / OT (Industrial)</option>
        <option value="KEV">CISA KEV (Actively Exploited)</option>
        <option value="SEC_8K">SEC 8-K Cyber Disclosures</option>
        <option value="RANSOMWARE">Ransomware (Claimed)</option>
        <option value="BOTNET_C2">Botnet C2 (Confirmed)</option>
        <option value="ADVISORY">Advisories (Reported)</option>
      </select>
      <label for="dateFilter" class="visually-hidden">Filter by timeframe</label>
      <select id="dateFilter">
        <option value="ALL">All Dates</option>
        <option value="24">Last 24 Hours</option>
        <option value="72">Last 72 Hours</option>
        <option value="168">Last 7 Days</option>
        <option value="720">Last 30 Days</option>
      </select>
      <label for="entity-quick-select" class="visually-hidden">Canadian Companies and Suppliers</label>
      <select id="entity-quick-select">
        <option value="">Canadian Companies &amp; Suppliers</option>
      </select>
      <label for="searchInput" class="search-label">Search</label>
      <input type="search" id="searchInput" placeholder="Company, supplier, CVE...">
      <button type="button" id="btnAreaToggle" class="active" aria-expanded="true" aria-controls="areaStatsStrip">Area Stats</button>
    </div>

    <div id="quickChipsBar" class="quick-chips-bar" role="group" aria-label="Quick-pick companies and suppliers"></div>

    <div id="areaStatsStrip" class="area-strip">
      <div class="area-block">
        <div class="area-top">
          <span class="area-k">Scope &amp; Split</span>
          <label for="areaSelect" class="visually-hidden">Select area or country</label>
          <select id="areaSelect" style="min-block-size:30px;padding:3px 8px;font-size:12px;"></select>
        </div>
        <div class="area-split" id="areaSplitCounts"></div>
        <div class="area-hint">Targeted: Ransomware, SEC 8-K, CCCS &bull; Advisories: KEV, ICS/OT, GitHub, Feodo</div>
      </div>
      <div class="area-block">
        <div class="area-top">
          <span class="area-k">30-Day Activity</span>
          <span id="areaDeltaBadge" class="delta-badge">Steady</span>
        </div>
        <div class="spark-row" id="areaSparkWrap"></div>
      </div>
      <div class="area-block">
        <span class="area-k">Category Split</span>
        <div class="pill-row" id="areaCatPills"></div>
      </div>
      <div class="area-block">
        <span class="area-k">Top Entities</span>
        <div class="pill-row" id="areaTopEnts"></div>
      </div>
    </div>

    <div id="pivotBanner" class="pivot-banner" hidden>
      <div class="pivot-title" id="pivotText"></div>
      <div class="btn-group">
        <button type="button" id="btnPivotFit">Fit Map to Links</button>
        <button type="button" id="btnPivotCopy" class="primary">Copy Linked Brief</button>
        <button type="button" id="btnPivotClear">Clear</button>
      </div>
    </div>

    <div id="liveAnnouncer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>

    <main>
      <section class="globe-wrap">
        <div class="legend">
          <span><i class="dot" aria-hidden="true" style="background:#a855f7"></i>Stack Match</span>
          <span><i class="dot" aria-hidden="true" style="background:#ef4444"></i>Critical</span>
          <span><i class="dot" aria-hidden="true" style="background:#f59e0b"></i>High / Claimed</span>
          <span><i class="dot" aria-hidden="true" style="background:#38bdf8"></i>Reported</span>
        </div>
        <div id="globeViz" role="img" aria-label="Interactive 3D globe and map with country and city labels plotting global cyber threats; use the map buttons or threat feed list to navigate without dragging"></div>
        <div class="basemap-hud" role="group" aria-label="Basemap and projection controls">
          <button type="button" data-bm="dark" aria-pressed="false">Dark Tactical</button>
          <button type="button" class="active" data-bm="sat" aria-pressed="true">Satellite Hybrid</button>
          <button type="button" data-bm="osm" aria-pressed="false">Street</button>
          <button type="button" id="btnProj" class="active" aria-pressed="true">3D Globe</button>
        </div>
        <div class="globe-hud" role="group" aria-label="Globe navigation controls">
          <button type="button" data-pov="ca">Canada Focus</button>
          <button type="button" data-pov="global">Global</button>
          <button type="button" data-pov="na">North America</button>
          <button type="button" data-pov="eu">Europe</button>
          <button type="button" data-pov="apac">Asia-Pacific</button>
          <button type="button" id="btnZoomIn" aria-label="Zoom in map">+</button>
          <button type="button" id="btnZoomOut" aria-label="Zoom out map">&minus;</button>
          <button type="button" id="btnPanLeft" aria-label="Pan map left">&larr;</button>
          <button type="button" id="btnPanRight" aria-label="Pan map right">&rarr;</button>
        </div>
      </section>

      <aside class="side" aria-labelledby="feedHeading">
        <h2 id="feedHeading" class="visually-hidden" tabindex="-1">Threat Intelligence Feed</h2>
        <ul class="feed-list scroller" id="feedList" role="list"></ul>
      </aside>
    </main>
  </div>

  <dialog id="pinDialog" closedby="none" aria-labelledby="pinTitle">
    <h1 id="pinTitle" style="margin:0 0 8px 0;font-size:18px;">Watchtower Access PIN</h1>
    <p id="pinHint" style="margin:0 0 12px 0;font-size:13px;color:var(--muted);">Enter your team access PIN to view live threat telemetry.</p>
    <form id="pinForm">
      <label for="pinInput" style="display:block;font-size:13px;font-weight:600;margin-bottom:6px;">Team Access PIN</label>
      <input id="pinInput" type="password" inputmode="numeric" autocomplete="current-password" aria-describedby="pinHint pinErr" required autofocus style="width:100%;font-size:16px;padding:10px;">
      <div class="pin-err" id="pinErr" aria-live="polite"></div>
      <div style="display:flex;justify-content:flex-end;margin-top:10px;">
        <button type="submit" class="primary">Unlock Watchtower</button>
      </div>
    </form>
  </dialog>

  <dialog id="briefDialog" closedby="any" aria-labelledby="briefTitle">
    <h1 id="briefTitle" style="margin:0 0 8px 0;font-size:18px;">Executive Team Threat Brief</h1>
    <p style="margin:0 0 10px 0;font-size:12.5px;color:var(--muted);">Ready to paste into Microsoft Teams, Slack, or Email.</p>
    <label for="briefText" class="visually-hidden">Executive team threat brief</label>
    <textarea id="briefText" readonly></textarea>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px;">
      <button type="button" id="btnCopyBrief" class="primary">Copy Brief</button>
      <form method="dialog" style="margin:0;">
        <button value="close">Close</button>
      </form>
    </div>
  </dialog>

  <dialog id="incidentDialog" class="scroller" closedby="any" aria-labelledby="incidentTitle">
    <div class="inc-head">
      <div class="badges" id="incBadges"></div>
      <form method="dialog" style="margin:0;">
        <button value="close" class="inc-close" aria-label="Close incident report" autofocus>&times;</button>
      </form>
    </div>
    <h1 id="incidentTitle"></h1>
    <div class="ent-chips" id="incEntities" role="group" aria-label="Linked entities"></div>
    <div class="inc-meta" id="incMeta"></div>
    <div class="inc-section">
      <div class="inc-label">What Happened</div>
      <div id="incSummary"></div>
    </div>
    <div class="action-box">
      <div class="inc-label" style="color:#34d399;">Recommended Action</div>
      <div id="incAction"></div>
    </div>
    <div class="inc-linked" id="incLinkedWrap" hidden>
      <div class="inc-label" id="incLinkedTitle">Linked Across Feeds (0)</div>
      <ul class="linked-list scroller" id="incLinkedList" role="list"></ul>
    </div>
    <div class="inc-footer">
      <div class="btn-group" style="align-items:center;">
        <button type="button" id="btnPrevInc">&larr; Prev</button>
        <span id="incPos" style="font-size:12.5px;color:var(--muted);padding:0 4px;"></span>
        <button type="button" id="btnNextInc">Next &rarr;</button>
      </div>
      <div class="btn-group" style="align-items:center;">
        <button type="button" id="btnCopyInc" class="primary">Copy 1-Incident Brief</button>
        <a id="incLink" class="inc-link" href="#" target="_blank" rel="noopener noreferrer">Open Official Advisory &rarr;</a>
        <form method="dialog" style="margin:0;">
          <button value="close">Close</button>
        </form>
      </div>
    </div>
  </dialog>

  <script id="threatData" type="application/json">{embedded_json}</script>
  <script>
    const PIN_SHA256 = "{pin_sha256}";
    const DATA = JSON.parse(document.getElementById("threatData").textContent);

    async function sha256Hex(str) {{
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
    }}

    // Safari fallback for closedby="any"
    if (!("closedBy" in HTMLDialogElement.prototype)) {{
      const outside = (e, d) => {{
        const r = d.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      }};
      for (const d of document.querySelectorAll('dialog[closedby="any"]')) {{
        let downOut = false;
        d.addEventListener("pointerdown", e => {{ downOut = outside(e, d); }});
        d.addEventListener("pointerup", e => {{ if (downOut && outside(e, d)) d.close(); }});
      }}
    }}

    const pinDialog = document.getElementById("pinDialog");
    const pinInput = document.getElementById("pinInput");
    const pinErr = document.getElementById("pinErr");
    pinDialog.addEventListener("cancel", e => e.preventDefault());

    function checkAuth() {{
      if (sessionStorage.getItem("gcw_auth") === PIN_SHA256) return;
      pinDialog.showModal();
    }}
    pinInput.addEventListener("input", () => {{
      pinInput.removeAttribute("aria-invalid");
      if (pinErr.textContent) pinErr.textContent = "";
    }});
    document.getElementById("pinForm").addEventListener("submit", async e => {{
      e.preventDefault();
      const digest = await sha256Hex(pinInput.value.trim());
      if (digest === PIN_SHA256) {{
        sessionStorage.setItem("gcw_auth", PIN_SHA256);
        pinErr.textContent = "";
        pinInput.removeAttribute("aria-invalid");
        pinInput.value = "";
        pinDialog.close();
        scheduleMapResize();
      }} else {{
        pinInput.setAttribute("aria-invalid", "true");
        pinErr.textContent = "Invalid PIN. Please try again.";
        pinInput.select();
      }}
    }});
    document.getElementById("btnLock").addEventListener("click", () => {{
      sessionStorage.removeItem("gcw_auth");
      pinDialog.showModal();
    }});

    function escapeHtml(s) {{
      return String(s ?? "").replace(/[&<>"']/g, ch => (
        {{ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }}[ch]
      ));
    }}

    let activeProfile = "ALL";
    let activeCategory = "ALL";
    let activeHours = "ALL";
    let searchQuery = "";
    let selectedId = null;
    let currentThreat = null;
    let activePivot = null;
    let map = null;
    let mapReady = false;
    let isGlobe = true;
    let hoverPopup = null;
    function scheduleMapResize() {{
      if (map) requestAnimationFrame(() => {{ if (map) map.resize(); }});
    }}

    const ROLE_META = {{
      cves: {{ tag: "CVE", color: "#38BDF8" }},
      suppliers: {{ tag: "Supplier", color: "#F59E0B" }},
      companies: {{ tag: "Company", color: "#F87171" }},
      actors: {{ tag: "Actor", color: "#C084FC" }},
    }};
    const PIVOT_INDEX = DATA.pivot_index || {{ cves: {{}}, suppliers: {{}}, companies: {{}}, actors: {{}} }};
    const GEO_STATS = DATA.geo_stats || null;
    let activeAreaKey = "region:canada";
    const THREAT_BY_ID = new Map((DATA.threats || []).map(t => [t.id, t]));

    const REF_NOW_MS = Math.max(Date.now(), Date.parse(DATA.generated_at_utc || "") || 0);
    function parsePublishedMs(raw) {{
      if (!raw) return NaN;
      const s = String(raw).trim();
      if (/^\\d{{4}}-\\d{{2}}-\\d{{2}}$/.test(s)) {{
        return Date.parse(s + "T23:59:59Z");
      }}
      const norm = s.includes(" ") && !s.includes("T") ? s.replace(" ", "T") + "Z" : s;
      return Date.parse(norm);
    }}

    function getFiltered() {{
      const q = searchQuery.trim().toLowerCase();
      const cutoffMs = activeHours === "ALL" ? null : (REF_NOW_MS - Number(activeHours) * 3600 * 1000);
      return (DATA.threats || []).filter(t => {{
        if (activeProfile !== "ALL" && !(t.matched_profiles || []).includes(activeProfile)) return false;
        if (activeCategory !== "ALL" && t.category !== activeCategory) return false;
        if (cutoffMs !== null) {{
          const ts = parsePublishedMs(t.published_at);
          if (!Number.isFinite(ts) || ts < cutoffMs) return false;
        }}
        if (q) {{
          const hay = `${{t.title}} ${{t.vendor}} ${{t.product}} ${{t.cve}} ${{t.country_name}} ${{t.sector}} ${{t.summary}}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }}
        return true;
      }});
    }}

    function pinColor(t) {{
      if ((t.matched_profiles || []).length > 0) return "#a855f7";
      if (t.severity === "CRITICAL") return "#ef4444";
      if (t.status === "CLAIMED" || t.severity === "HIGH") return "#f59e0b";
      return "#38bdf8";
    }}

    function renderStats(list) {{
      const matched = list.filter(t => (t.matched_profiles || []).length > 0).length;
      const confirmed = list.filter(t => t.status === "CONFIRMED").length;
      const updated = (DATA.generated_at_utc || "").slice(0, 16).replace("T", " ") + " UTC";
      document.getElementById("statsBar").innerHTML = `
        <span class="stat-pill">Showing: <b>${{list.length}}</b></span>
        <span class="stat-pill">Stack Matches: <b style="color:#d8b4fe">${{matched}}</b></span>
        <span class="stat-pill">Confirmed: <b style="color:#34d399">${{confirmed}}</b></span>
        <span class="stat-pill">Updated: <b>${{updated}}</b></span>
      `;
    }}

    function renderProfiles() {{
      const el = document.getElementById("profileTabs");
      const total = (DATA.threats || []).length;
      const buttons = [`<button type="button" class="${{activeProfile === "ALL" ? "active" : ""}}" aria-pressed="${{activeProfile === "ALL"}}" data-prof="ALL">Global (${{total}})</button>`];
      for (const p of (DATA.profiles || [])) {{
        const cnt = (DATA.threats || []).filter(t => (t.matched_profiles || []).includes(p.id)).length;
        const isAct = activeProfile === p.id;
        buttons.push(`<button type="button" class="${{isAct ? "active" : ""}}" aria-pressed="${{isAct}}" data-prof="${{escapeHtml(p.id)}}">${{escapeHtml(p.name)}} (${{cnt}})</button>`);
      }}
      el.innerHTML = buttons.join("");
      el.querySelectorAll("button").forEach(b => b.addEventListener("click", () => {{
        activeProfile = b.dataset.prof;
        renderProfiles();
        refreshView(true);
      }}));
    }}

    const incidentDialog = document.getElementById("incidentDialog");
    incidentDialog.addEventListener("close", () => {{
      incidentDialog.returnValue = "";
      if (!activePivot) updateLinkArcs(null, [], "#38BDF8");
    }});

    function getConnectedThreats(t) {{
      if (!t || !t.entities) return [];
      const connected = new Map();
      for (const b of ["cves", "suppliers", "companies", "actors"]) {{
        const list = (t.entities || {{}})[b] || [];
        for (const slug of list) {{
          const entry = (PIVOT_INDEX[b] || {{}})[slug];
          if (!entry || !Array.isArray(entry.ids)) continue;
          for (const oid of entry.ids) {{
            if (oid === t.id) continue;
            const other = THREAT_BY_ID.get(oid);
            if (!other) continue;
            if (!connected.has(oid)) {{
              connected.set(oid, {{ threat: other, shared: [] }});
            }}
            connected.get(oid).shared.push(`${{ROLE_META[b].tag}}: ${{entry.label || slug}}`);
          }}
        }}
      }}
      return Array.from(connected.values());
    }}

    function buildArcCoords(lon1, lat1, lon2, lat2) {{
      const dx = lon2 - lon1;
      const dy = lat2 - lat1;
      const dist = Math.hypot(dx, dy);
      if (dist < 0.05) return null;
      const lift = Math.min(18, dist * 0.16);
      const pts = [];
      for (let i = 0; i <= 16; i++) {{
        const u = i / 16;
        const arch = Math.sin(Math.PI * u) * lift;
        const lng = lon1 + dx * u;
        const lat = Math.max(-85, Math.min(85, lat1 + dy * u + arch));
        pts.push([lng, lat]);
      }}
      return pts;
    }}

    function updateLinkArcs(anchorThreat, targetThreats, color) {{
      if (!map || !mapReady || !map.getSource("threat-links")) return;
      if (!anchorThreat || !targetThreats || !targetThreats.length) {{
        map.getSource("threat-links").setData({{ type: "FeatureCollection", features: [] }});
        return;
      }}
      const ax = Number(anchorThreat.lon);
      const ay = Number(anchorThreat.lat);
      const features = [];
      for (const ot of targetThreats.slice(0, 25)) {{
        const coords = buildArcCoords(ax, ay, Number(ot.lon), Number(ot.lat));
        if (coords) {{
          features.push({{
            type: "Feature",
            geometry: {{ type: "LineString", coordinates: coords }},
            properties: {{ color: color || "#38BDF8" }},
          }});
        }}
      }}
      map.getSource("threat-links").setData({{ type: "FeatureCollection", features }});
    }}

    function getPivotThreats() {{
      if (!activePivot) return [];
      return (DATA.threats || []).filter(t => activePivot.ids.has(t.id));
    }}

    function fitMapToThreats(threatsList) {{
      if (!map || !threatsList || !threatsList.length) return;
      const dur = povAnimMs();
      if (threatsList.length === 1) {{
        map.flyTo({{ center: [Number(threatsList[0].lon), Number(threatsList[0].lat)], zoom: 3.6, duration: dur }});
        return;
      }}
      const bounds = new maplibregl.LngLatBounds();
      for (const item of threatsList) bounds.extend([Number(item.lon), Number(item.lat)]);
      const sw = bounds.getSouthWest();
      const ne = bounds.getNorthEast();
      if (Math.abs(ne.lng - sw.lng) < 0.2 && Math.abs(ne.lat - sw.lat) < 0.2) {{
        map.flyTo({{ center: [sw.lng, sw.lat], zoom: 3.6, duration: dur }});
      }} else {{
        map.fitBounds(bounds, {{ padding: 64, maxZoom: 5, duration: dur }});
      }}
    }}

    function activatePivot(bucket, slug, customCfg = null) {{
      let nextPivot = null;
      if (customCfg && customCfg.ids && customCfg.ids.size) {{
        nextPivot = {{
          bucket,
          slug,
          label: customCfg.label || slug,
          ids: customCfg.ids,
          color: customCfg.color || "#F87171",
        }};
      }} else {{
        const entry = (PIVOT_INDEX[bucket] || {{}})[slug];
        if (!entry || !Array.isArray(entry.ids) || !entry.ids.length) return;
        nextPivot = {{
          bucket,
          slug,
          label: entry.label || slug,
          ids: new Set(entry.ids),
          color: (ROLE_META[bucket] || {{ color: "#38BDF8" }}).color,
        }};
      }}
      activePivot = nextPivot;
      if (incidentDialog.open) incidentDialog.close();
      const qSel = document.getElementById("entity-quick-select");
      if (qSel) {{
        const optVal = `${{bucket}}:${{slug}}`;
        qSel.value = Array.from(qSel.options).some(o => o.value === optVal) ? optVal : "";
      }}
      const linked = getPivotThreats();
      const sources = Array.from(new Set(linked.map(x => x.source))).join(", ");
      document.getElementById("pivotText").textContent =
        `Pivot Active: ${{activePivot.label}} — ${{linked.length}} linked threat${{linked.length === 1 ? "" : "s"}} across ${{sources}}`;
      document.getElementById("pivotBanner").hidden = false;
      scheduleMapResize();
      refreshView(false);
      updateQuickChipStates();
      fitMapToThreats(linked);
      const el = document.getElementById("liveAnnouncer");
      if (el) el.textContent = `Pivot active for ${{activePivot.label}}: showing ${{linked.length}} linked threats`;
    }}

    function clearPivot() {{
      activePivot = null;
      const qSel = document.getElementById("entity-quick-select");
      if (qSel) qSel.value = "";
      document.getElementById("pivotBanner").hidden = true;
      scheduleMapResize();
      updateLinkArcs(null, [], "#38BDF8");
      refreshView(false);
      updateQuickChipStates();
      const cnt = getFiltered().length;
      const el = document.getElementById("liveAnnouncer");
      if (el) el.textContent = `Pivot cleared. Showing ${{cnt}} threats`;
    }}

    function isViewFiltered() {{
      return Boolean(
        activePivot ||
        activeProfile !== "ALL" ||
        activeCategory !== "ALL" ||
        activeHours !== "ALL" ||
        searchQuery.trim() !== "" ||
        selectedId !== null ||
        activeAreaKey !== "region:canada"
      );
    }}

    function updateQuickChipStates() {{
      const activeKey = activePivot ? `${{activePivot.bucket}}:${{activePivot.slug}}` : "";
      document.querySelectorAll("#quickChipsBar [data-quick-key]").forEach(btn => {{
        const isAct = Boolean(activeKey && btn.dataset.quickKey === activeKey);
        btn.classList.toggle("quick-chip-active", isAct);
        btn.setAttribute("aria-pressed", String(isAct));
      }});
      const resetBtn = document.getElementById("btnResetView");
      if (resetBtn) {{
        const filtered = isViewFiltered();
        resetBtn.classList.toggle("is-filtered", filtered);
        resetBtn.textContent = filtered ? "Clear Filters" : "Reset View";
      }}
    }}

    function resetToInitialView() {{
      activePivot = null;
      activeProfile = "ALL";
      activeCategory = "ALL";
      activeHours = "ALL";
      searchQuery = "";
      selectedId = null;
      currentThreat = null;
      if (incidentDialog.open) incidentDialog.close();
      document.getElementById("pivotBanner").hidden = true;
      const catEl = document.getElementById("catFilter");
      if (catEl) catEl.value = "ALL";
      const dateEl = document.getElementById("dateFilter");
      if (dateEl) dateEl.value = "ALL";
      const searchEl = document.getElementById("searchInput");
      if (searchEl) searchEl.value = "";
      populateEntityQuickSelect("");
      const qSel = document.getElementById("entity-quick-select");
      if (qSel) qSel.value = "";
      if (GEO_STATS && GEO_STATS.regions && GEO_STATS.regions.canada) {{
        activeAreaKey = "region:canada";
        const areaSel = document.getElementById("areaSelect");
        if (areaSel) areaSel.value = activeAreaKey;
        renderAreaStats(activeAreaKey, false);
      }}
      updateLinkArcs(null, [], "#38BDF8");
      renderProfiles();
      refreshView(false);
      if (map) {{
        map.flyTo({{ center: [-95, 52], zoom: 2.3, duration: povAnimMs() }});
      }}
      scheduleMapResize();
      const cnt = getFiltered().length;
      const el = document.getElementById("liveAnnouncer");
      if (el) el.textContent = `Filters cleared. Returned to initial view showing ${{cnt}} threats`;
    }}

    function selectThreat(t) {{
      selectedId = t.id;
      currentThreat = t;
      const matches = (t.matched_profiles || []).length
        ? `<span class="badge STACK">MATCH: ${{escapeHtml(t.matched_profiles.join(", ").toUpperCase())}}</span>`
        : "";
      const epss = typeof t.epss_prob === "number"
        ? `<span class="badge" style="background:rgba(239,68,68,0.18);color:#fca5a5;">EPSS ${{t.epss_prob}}% (${{t.epss_percentile}}th pct)</span>`
        : "";
      document.getElementById("incBadges").innerHTML = `
        <span class="badge ${{escapeHtml(t.status)}}">${{escapeHtml(t.status)}}</span>
        <span class="badge ${{escapeHtml(t.severity)}}">${{escapeHtml(t.severity)}}</span>
        <span class="badge">${{escapeHtml(t.source)}}</span>
        ${{epss}}
        ${{matches}}
      `;
      document.getElementById("incidentTitle").textContent = t.title || "";

      const entBox = document.getElementById("incEntities");
      entBox.innerHTML = "";
      const ents = t.entities || {{}};
      for (const b of ["cves", "suppliers", "companies", "actors"]) {{
        for (const slug of (ents[b] || [])) {{
          const entry = (PIVOT_INDEX[b] || {{}})[slug];
          const lbl = entry ? entry.label : slug;
          const cnt = entry && entry.ids ? entry.ids.length : 1;
          const chip = document.createElement("button");
          chip.type = "button";
          chip.className = `ent-chip ent-${{b}}`;
          chip.textContent = `${{ROLE_META[b].tag}}: ${{lbl}}${{cnt > 1 ? ` (${{cnt}})` : ""}}`;
          chip.addEventListener("click", () => activatePivot(b, slug));
          entBox.appendChild(chip);
        }}
      }}
      entBox.hidden = entBox.children.length === 0;

      const regionBtn = t.country_code
        ? `<button type="button" class="country-link" data-cc="${{escapeHtml(t.country_code)}}">${{escapeHtml(t.country_name)}}</button>`
        : escapeHtml(t.country_name);
      document.getElementById("incMeta").innerHTML =
        `<b>Affected:</b> ${{escapeHtml(t.affected_label || t.vendor)}} &bull; ` +
        `<b>Region:</b> ${{regionBtn}} &bull; ` +
        `<b>Date:</b> ${{escapeHtml(t.published_at || "Recent")}}`;
      const cLink = document.querySelector("#incMeta .country-link");
      if (cLink) {{
        cLink.addEventListener("click", () => setAreaToCountry(cLink.dataset.cc));
      }}
      document.getElementById("incSummary").textContent = t.summary || "No additional summary provided.";
      document.getElementById("incAction").textContent = t.action || "";
      document.getElementById("incLink").href = t.url || "#";

      const connected = getConnectedThreats(t);
      const linkedWrap = document.getElementById("incLinkedWrap");
      const linkedList = document.getElementById("incLinkedList");
      document.getElementById("incLinkedTitle").textContent = `Linked Across Feeds (${{connected.length}})`;
      linkedList.innerHTML = "";
      if (connected.length) {{
        for (const rel of connected) {{
          const li = document.createElement("li");
          const rowBtn = document.createElement("button");
          rowBtn.type = "button";
          rowBtn.className = "linked-row";
          rowBtn.innerHTML =
            `<span style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;"><span class="badge ${{escapeHtml(rel.threat.status)}}">${{escapeHtml(rel.threat.source)}}</span><span style="color:var(--accent);font-weight:700;">${{escapeHtml(rel.shared[0])}}</span></span>` +
            `<span style="font-weight:600;color:#e2e8f0;">${{escapeHtml(rel.threat.title)}}</span>`;
          rowBtn.addEventListener("click", () => selectThreat(rel.threat));
          li.appendChild(rowBtn);
          linkedList.appendChild(li);
        }}
        linkedWrap.hidden = false;
      }} else {{
        linkedWrap.hidden = true;
      }}

      const list = activePivot ? getPivotThreats() : getFiltered();
      const idx = list.findIndex(x => x.id === t.id);
      const posEl = document.getElementById("incPos");
      const prevBtn = document.getElementById("btnPrevInc");
      const nextBtn = document.getElementById("btnNextInc");
      if (idx >= 0 && list.length > 0) {{
        posEl.textContent = `${{idx + 1}} / ${{list.length}}`;
        prevBtn.disabled = list.length <= 1;
        nextBtn.disabled = list.length <= 1;
      }} else {{
        posEl.textContent = "";
        prevBtn.disabled = true;
        nextBtn.disabled = true;
      }}

      const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (map) {{
        map.flyTo({{
          center: [Number(t.lon), Number(t.lat)],
          zoom: Math.max(map.getZoom(), 3.6),
          duration: reducedMotion ? 0 : 700,
        }});
      }}
      if (!activePivot) {{
        updateLinkArcs(t, connected.map(c => c.threat), "#38BDF8");
      }}
      document.querySelectorAll(".card").forEach(c => c.classList.toggle("selected", c.dataset.id === t.id));
      if (!incidentDialog.open) {{
        incidentDialog.showModal();
      }}
    }}

    function stepIncident(delta) {{
      const list = activePivot ? getPivotThreats() : getFiltered();
      if (!list.length || !currentThreat) return;
      const idx = list.findIndex(x => x.id === currentThreat.id);
      const nextIdx = idx < 0 ? 0 : (idx + delta + list.length) % list.length;
      selectThreat(list[nextIdx]);
    }}
    document.getElementById("btnPrevInc").addEventListener("click", () => stepIncident(-1));
    document.getElementById("btnNextInc").addEventListener("click", () => stepIncident(1));
    document.getElementById("btnCopyInc").addEventListener("click", async e => {{
      if (!currentThreat) return;
      await navigator.clipboard.writeText(formatBriefCard(1, currentThreat));
      e.target.textContent = "Copied!";
      setTimeout(() => {{ e.target.textContent = "Copy 1-Incident Brief"; }}, 1500);
    }});

    function renderFeed(list) {{
      const el = document.getElementById("feedList");
      el.innerHTML = "";
      for (const t of list.slice(0, 120)) {{
        const li = document.createElement("li");
        const card = document.createElement("button");
        card.type = "button";
        const isMatch = (t.matched_profiles || []).length > 0;
        const epssTag = typeof t.epss_prob === "number" ? `<span class="badge">EPSS ${{t.epss_prob}}%</span>` : "";
        card.className = `card ${{t.severity}} ${{isMatch ? "MATCHED" : ""}} ${{selectedId === t.id ? "selected" : ""}}`;
        card.dataset.id = t.id;
        card.innerHTML = `
          <div class="badges">
            <span class="badge ${{escapeHtml(t.status)}}">${{escapeHtml(t.status)}}</span>
            <span class="badge ${{escapeHtml(t.severity)}}">${{escapeHtml(t.severity)}}</span>
            ${{epssTag}}
            ${{isMatch ? `<span class="badge STACK">STACK MATCH</span>` : ""}}
          </div>
          <div class="card-title">${{escapeHtml(t.title)}}</div>
          <div class="card-meta"><span>${{escapeHtml(t.source)}} &bull; ${{escapeHtml(t.country_name)}}</span><span>${{escapeHtml((t.published_at || "").slice(0, 10))}}</span></div>
        `;
        card.addEventListener("click", () => selectThreat(t));
        li.appendChild(card);
        el.appendChild(li);
      }}
    }}

    let announceTimer = null;
    function announceCount(count) {{
      clearTimeout(announceTimer);
      announceTimer = setTimeout(() => {{
        if (document.querySelector("dialog[open]")) return;
        const el = document.getElementById("liveAnnouncer");
        if (el) el.textContent = `Showing ${{count}} threat${{count === 1 ? "" : "s"}}`;
      }}, 400);
    }}

    function buildGeoJson(list) {{
      return {{
        type: "FeatureCollection",
        features: (list || []).map(t => ({{
          type: "Feature",
          geometry: {{ type: "Point", coordinates: [Number(t.lon), Number(t.lat)] }},
          properties: {{
            id: t.id,
            title: t.title,
            source: t.source,
            status: t.status,
            country_name: t.country_name,
            severity: t.severity,
            is_match: (t.matched_profiles || []).length > 0 ? 1 : 0,
            dimmed: activePivot && !activePivot.ids.has(t.id) ? 1 : 0,
            color: pinColor(t),
          }},
        }})),
      }};
    }}

    function refreshView(shouldAnnounce = false) {{
      const filtered = getFiltered();
      const pivotList = activePivot ? getPivotThreats() : null;
      const feedItems = pivotList || filtered;
      renderStats(feedItems);
      renderFeed(feedItems);

      let mapPoints = filtered;
      if (pivotList) {{
        const seenIds = new Set(filtered.map(x => x.id));
        mapPoints = [...filtered, ...pivotList.filter(x => !seenIds.has(x.id))];
      }}
      if (map && mapReady && map.getSource("threats")) {{
        map.getSource("threats").setData(buildGeoJson(mapPoints));
      }}
      if (activePivot && pivotList && pivotList.length > 1) {{
        updateLinkArcs(pivotList[0], pivotList.slice(1), activePivot.color);
      }} else if (incidentDialog.open && currentThreat) {{
        updateLinkArcs(currentThreat, getConnectedThreats(currentThreat).map(c => c.threat), "#38BDF8");
      }} else {{
        updateLinkArcs(null, [], "#38BDF8");
      }}
      updateQuickChipStates();
      if (shouldAnnounce) announceCount(feedItems.length);
    }}

    function initGlobe() {{
      const container = document.getElementById("globeViz");
      if (typeof maplibregl === "undefined") {{
        setTimeout(initGlobe, 150);
        return;
      }}
      map = new maplibregl.Map({{
        container: "globeViz",
        center: [-95, 52],
        zoom: 2.3,
        maxZoom: 15,
        attributionControl: {{ compact: true }},
        style: {{
          version: 8,
          projection: {{ type: "globe" }},
          sources: {{
            "dark-base": {{
              type: "raster",
              tiles: ["https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{{z}}/{{y}}/{{x}}"],
              tileSize: 256,
              maxzoom: 16,
              attribution: "Esri, HERE, Garmin, OpenStreetMap",
            }},
            "dark-ref": {{
              type: "raster",
              tiles: ["https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{{z}}/{{y}}/{{x}}"],
              tileSize: 256,
              maxzoom: 16,
            }},
            "sat-base": {{
              type: "raster",
              tiles: ["https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{{z}}/{{y}}/{{x}}"],
              tileSize: 256,
              maxzoom: 18,
              attribution: "Esri, Maxar, Earthstar Geographics",
            }},
            "sat-ref": {{
              type: "raster",
              tiles: ["https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{{z}}/{{y}}/{{x}}"],
              tileSize: 256,
              maxzoom: 16,
            }},
            "osm-base": {{
              type: "raster",
              tiles: ["https://tile.openstreetmap.org/{{z}}/{{x}}/{{y}}.png"],
              tileSize: 256,
              maxzoom: 19,
              attribution: "OpenStreetMap contributors",
            }},
          }},
          layers: [
            {{ id: "dark-base", type: "raster", source: "dark-base", layout: {{ visibility: "none" }} }},
            {{ id: "dark-ref", type: "raster", source: "dark-ref", layout: {{ visibility: "none" }} }},
            {{ id: "sat-base", type: "raster", source: "sat-base", layout: {{ visibility: "visible" }} }},
            {{ id: "sat-ref", type: "raster", source: "sat-ref", layout: {{ visibility: "visible" }} }},
            {{ id: "osm-base", type: "raster", source: "osm-base", layout: {{ visibility: "none" }} }},
          ],
        }},
      }});

      hoverPopup = new maplibregl.Popup({{ closeButton: false, closeOnClick: false, offset: 10 }});

      map.on("load", () => {{
        mapReady = true;
        if (typeof map.setProjection === "function") {{
          map.setProjection({{ type: "globe" }});
        }}
        map.addSource("threat-links", {{
          type: "geojson",
          data: {{ type: "FeatureCollection", features: [] }},
        }});
        map.addLayer({{
          id: "threat-link-arcs",
          type: "line",
          source: "threat-links",
          paint: {{
            "line-color": ["get", "color"],
            "line-width": 2.2,
            "line-opacity": 0.85,
            "line-dasharray": [2, 1.5],
          }},
        }});
        map.addSource("threats", {{
          type: "geojson",
          data: buildGeoJson(getFiltered()),
        }});
        map.addLayer({{
          id: "threat-halo",
          type: "circle",
          source: "threats",
          paint: {{
            "circle-radius": ["case", ["==", ["get", "is_match"], 1], 14, 10],
            "circle-color": ["get", "color"],
            "circle-opacity": ["case", ["==", ["get", "dimmed"], 1], 0.04, 0.28],
            "circle-blur": 0.4,
          }},
        }});
        map.addLayer({{
          id: "threat-points",
          type: "circle",
          source: "threats",
          paint: {{
            "circle-radius": ["case", ["==", ["get", "severity"], "CRITICAL"], 7.5, 6],
            "circle-color": ["get", "color"],
            "circle-opacity": ["case", ["==", ["get", "dimmed"], 1], 0.16, 0.96],
            "circle-stroke-width": 1.6,
            "circle-stroke-color": "#ffffff",
            "circle-stroke-opacity": ["case", ["==", ["get", "dimmed"], 1], 0.18, 1.0],
          }},
        }});

        map.on("mouseenter", "threat-points", e => {{
          map.getCanvas().style.cursor = "pointer";
          const f = e.features && e.features[0];
          if (!f) return;
          const p = f.properties;
          hoverPopup
            .setLngLat(f.geometry.coordinates)
            .setHTML(`<b>${{escapeHtml(p.title)}}</b><br/>${{escapeHtml(p.source)}} &bull; ${{escapeHtml(p.status)}} &bull; ${{escapeHtml(p.country_name)}}`)
            .addTo(map);
        }});
        map.on("mouseleave", "threat-points", () => {{
          map.getCanvas().style.cursor = "";
          hoverPopup.remove();
        }});
        map.on("click", "threat-points", e => {{
          const f = e.features && e.features[0];
          if (!f) return;
          const t = (DATA.threats || []).find(x => x.id === f.properties.id);
          if (t) selectThreat(t);
        }});
      }});

      const resizeGlobe = () => {{ if (map) map.resize(); }};
      if ("ResizeObserver" in window) {{
        new ResizeObserver(resizeGlobe).observe(container);
      }}
      window.addEventListener("resize", resizeGlobe);
      refreshView();
    }}

    document.getElementById("catFilter").addEventListener("change", e => {{
      activeCategory = e.target.value;
      refreshView(true);
    }});
    document.getElementById("dateFilter").addEventListener("change", e => {{
      activeHours = e.target.value;
      refreshView(true);
    }});
    document.getElementById("searchInput").addEventListener("input", e => {{
      searchQuery = e.target.value;
      populateEntityQuickSelect(searchQuery);
      refreshView(true);
    }});
    function povAnimMs() {{
      return (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) ? 0 : 800;
    }}
    document.querySelectorAll("[data-bm]").forEach(b => b.addEventListener("click", () => {{
      const bm = b.dataset.bm;
      document.querySelectorAll("[data-bm]").forEach(btn => {{
        const act = btn.dataset.bm === bm;
        btn.classList.toggle("active", act);
        btn.setAttribute("aria-pressed", String(act));
      }});
      if (!map || !mapReady) return;
      const vis = (id, show) => {{
        if (map.getLayer(id)) map.setLayoutProperty(id, "visibility", show ? "visible" : "none");
      }};
      vis("dark-base", bm === "dark");
      vis("dark-ref", bm === "dark");
      vis("sat-base", bm === "sat");
      vis("sat-ref", bm === "sat");
      vis("osm-base", bm === "osm");
    }}));
    document.getElementById("btnProj").addEventListener("click", e => {{
      isGlobe = !isGlobe;
      e.target.classList.toggle("active", isGlobe);
      e.target.setAttribute("aria-pressed", String(isGlobe));
      e.target.textContent = isGlobe ? "3D Globe" : "2D Map";
      if (map && typeof map.setProjection === "function") {{
        map.setProjection({{ type: isGlobe ? "globe" : "mercator" }});
      }}
    }});
    document.querySelectorAll("[data-pov]").forEach(b => b.addEventListener("click", () => {{
      if (!map) return;
      const povs = {{
        ca: {{ center: [-96, 54], zoom: 3.1 }},
        global: {{ center: [-20, 25], zoom: 1.4 }},
        na: {{ center: [-98, 42], zoom: 2.8 }},
        eu: {{ center: [10, 50], zoom: 3.3 }},
        apac: {{ center: [115, 25], zoom: 2.6 }},
      }};
      map.flyTo({{ ...povs[b.dataset.pov], duration: povAnimMs() }});
      const areaMap = {{
        ca: "region:canada",
        global: "region:global",
        na: "region:north_america",
        eu: "region:europe",
        apac: "region:asia_pacific",
      }};
      if (GEO_STATS && areaMap[b.dataset.pov]) {{
        activeAreaKey = areaMap[b.dataset.pov];
        document.getElementById("areaSelect").value = activeAreaKey;
        renderAreaStats(activeAreaKey, true);
      }}
    }}));
    document.getElementById("btnZoomIn").addEventListener("click", () => {{
      if (map) map.zoomIn({{ duration: povAnimMs() / 2 }});
    }});
    document.getElementById("btnZoomOut").addEventListener("click", () => {{
      if (map) map.zoomOut({{ duration: povAnimMs() / 2 }});
    }});
    document.getElementById("btnPanLeft").addEventListener("click", () => {{
      if (map) map.panBy([-160, 0], {{ duration: povAnimMs() / 2 }});
    }});
    document.getElementById("btnPanRight").addEventListener("click", () => {{
      if (map) map.panBy([160, 0], {{ duration: povAnimMs() / 2 }});
    }});
    document.getElementById("btnPivotFit").addEventListener("click", () => {{
      fitMapToThreats(getPivotThreats());
    }});
    document.getElementById("btnPivotCopy").addEventListener("click", async e => {{
      if (!activePivot) return;
      const linked = getPivotThreats();
      const lines = [
        `GLOBAL CYBER WATCHTOWER — PIVOT BRIEF (${{activePivot.label.toUpperCase()}})`,
        `Linked Threats: ${{linked.length}} | Generated: ${{(DATA.generated_at_utc || "").slice(0, 16).replace("T", " ")}} UTC`,
        `====================================================================`,
        "",
      ];
      linked.forEach((t, i) => {{ lines.push(formatBriefCard(i + 1, t), ""); }});
      await navigator.clipboard.writeText(lines.join("\\n"));
      e.target.textContent = "Copied!";
      setTimeout(() => {{ e.target.textContent = "Copy Linked Brief"; }}, 1500);
    }});
    document.getElementById("btnPivotClear").addEventListener("click", clearPivot);

    function setAreaToCountry(cc) {{
      if (!GEO_STATS || !cc) return;
      const code = String(cc).trim().toUpperCase();
      const targetKey = GEO_STATS.countries && GEO_STATS.countries[code] ? `country:${{code}}` : null;
      if (!targetKey) return;
      activeAreaKey = targetKey;
      const strip = document.getElementById("areaStatsStrip");
      const tog = document.getElementById("btnAreaToggle");
      strip.hidden = false;
      tog.classList.add("active");
      tog.setAttribute("aria-expanded", "true");
      document.getElementById("areaSelect").value = activeAreaKey;
      if (incidentDialog.open) incidentDialog.close();
      renderAreaStats(activeAreaKey, true);
      scheduleMapResize();
    }}

    function populateAreaSelect() {{
      const sel = document.getElementById("areaSelect");
      const strip = document.getElementById("areaStatsStrip");
      const tog = document.getElementById("btnAreaToggle");
      if (!GEO_STATS || !GEO_STATS.regions) {{
        strip.hidden = true;
        tog.hidden = true;
        return;
      }}
      const regOrder = ["canada", "global", "north_america", "europe", "asia_pacific"];
      const regOpts = regOrder
        .filter(r => GEO_STATS.regions[r])
        .map(r => `<option value="region:${{r}}">${{escapeHtml(GEO_STATS.regions[r].label)}}</option>`)
        .join("");
      const countries = Object.entries(GEO_STATS.countries || {{}})
        .sort((a, b) => (b[1].targeted + b[1].advisories) - (a[1].targeted + a[1].advisories));
      const cOpts = countries
        .map(([cc, info]) => `<option value="country:${{escapeHtml(cc)}}">${{escapeHtml(info.label)}} (${{info.targeted + info.advisories}})</option>`)
        .join("");
      sel.innerHTML = `<optgroup label="Regions">${{regOpts}}</optgroup><optgroup label="Countries">${{cOpts}}</optgroup>`;
      sel.value = activeAreaKey;
      if (window.innerHeight < 820 || window.innerWidth <= 1440) {{
        strip.hidden = true;
        tog.classList.remove("active");
        tog.setAttribute("aria-expanded", "false");
      }}
    }}

    function renderAreaStats(areaKey, shouldAnnounce = false) {{
      if (!GEO_STATS) return;
      const [kind, id] = String(areaKey || "region:canada").split(":");
      const st = kind === "country" ? (GEO_STATS.countries || {{}})[id] : (GEO_STATS.regions || {{}})[id];
      if (!st) return;

      document.getElementById("areaSplitCounts").innerHTML =
        `<span><b style="color:#fbbf24">${{st.targeted}}</b> Targeted</span>` +
        `<span><b style="color:#38bdf8">${{st.advisories}}</b> Advisories</span>`;

      const deltaBadge = document.getElementById("areaDeltaBadge");
      const d = st.delta_7d_pct;
      if (d === null || d === undefined || d === 0) {{
        deltaBadge.className = "delta-badge";
        deltaBadge.textContent = "→ Steady";
      }} else if (d > 0) {{
        deltaBadge.className = "delta-badge up";
        deltaBadge.textContent = `▲ +${{d}}% 7d`;
      }} else {{
        deltaBadge.className = "delta-badge down";
        deltaBadge.textContent = `▼ ${{d}}% 7d`;
      }}

      const trend = Array.isArray(st.trend_30d) ? st.trend_30d : [];
      const maxVal = Math.max(1, ...trend);
      const total30 = trend.reduce((a, b) => a + b, 0);
      let peakIdx = 0;
      trend.forEach((v, i) => {{ if (v > trend[peakIdx]) peakIdx = i; }});
      const peakDate = (GEO_STATS.dates && GEO_STATS.dates[peakIdx]) ? GEO_STATS.dates[peakIdx] : "recent day";
      const coords = trend.map((v, i) => {{
        const x = (2 + (i / Math.max(1, trend.length - 1)) * 176).toFixed(1);
        const y = (38 - (v / maxVal) * 32).toFixed(1);
        return `${{x}},${{y}}`;
      }});
      const polyPts = coords.join(" ");
      const fillPts = `2,39 ${{polyPts}} 178,39`;
      const deltaTxt = d === null || d === undefined ? "no prior baseline" : `${{d > 0 ? "+" : ""}}${{d}}% over 7 days`;
      document.getElementById("areaSparkWrap").innerHTML = `
        <svg role="img" aria-labelledby="sparkTitle sparkDesc" viewBox="0 0 180 42" width="180" height="42" style="width:100%;max-width:210px;height:42px;display:block;">
          <title id="sparkTitle">${{escapeHtml(st.label)}} 30-day threat trend</title>
          <desc id="sparkDesc">Total ${{total30}} threats over 30 days, peak ${{trend[peakIdx] || 0}} on ${{escapeHtml(peakDate)}}, trend ${{deltaTxt}}.</desc>
          <polygon points="${{fillPts}}" fill="rgba(56, 189, 248, 0.16)"></polygon>
          <polyline points="${{polyPts}}" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"></polyline>
        </svg>
      `;

      const catBox = document.getElementById("areaCatPills");
      catBox.innerHTML = "";
      const cats = Object.entries(st.by_category || {{}}).sort((a, b) => b[1] - a[1]);
      for (const [cat, cnt] of cats) {{
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cat-pill";
        btn.textContent = `${{cat}}: ${{cnt}}`;
        btn.addEventListener("click", () => {{
          document.getElementById("catFilter").value = cat;
          activeCategory = cat;
          refreshView(true);
        }});
        catBox.appendChild(btn);
      }}

      const entBox = document.getElementById("areaTopEnts");
      entBox.innerHTML = "";
      const topEnts = (st.top_entities || []).slice(0, 3);
      if (!topEnts.length) {{
        entBox.innerHTML = `<span class="area-hint">No linked entities in window</span>`;
      }} else {{
        for (const e of topEnts) {{
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = `ent-chip ent-${{escapeHtml(e.type)}}`;
          btn.style.minBlockSize = "28px";
          btn.style.padding = "2px 8px";
          btn.style.fontSize = "11.5px";
          btn.textContent = `${{e.label}} (${{e.count}})`;
          btn.addEventListener("click", () => activatePivot(e.type, e.slug));
          entBox.appendChild(btn);
        }}
      }}

      updateQuickChipStates();
      if (shouldAnnounce && !document.querySelector("dialog[open]")) {{
        const el = document.getElementById("liveAnnouncer");
        if (el) el.textContent = `Area stats updated for ${{st.label}}: ${{st.targeted}} targeted, ${{st.advisories}} advisories`;
      }}
    }}

    document.getElementById("btnAreaToggle").addEventListener("click", e => {{
      const strip = document.getElementById("areaStatsStrip");
      const hide = !strip.hidden;
      strip.hidden = hide;
      e.target.classList.toggle("active", !hide);
      e.target.setAttribute("aria-expanded", String(!hide));
      scheduleMapResize();
    }});
    document.getElementById("areaSelect").addEventListener("change", e => {{
      activeAreaKey = e.target.value;
      renderAreaStats(activeAreaKey, true);
    }});

    function isCanadianThreat(t) {{
      if (!t) return false;
      if (String(t.country_code || "").toUpperCase() === "CA" || t.category === "CCCS") return true;
      return (t.matched_profiles || []).some(p => String(p).startsWith("ca_"));
    }}

    const QUICK_DATA = (() => {{
      const caCompanies = [];
      const caCompanyIds = new Set();
      for (const [slug, entry] of Object.entries(PIVOT_INDEX.companies || {{}})) {{
        const ids = Array.isArray(entry.ids) ? entry.ids : [];
        if (ids.some(id => isCanadianThreat(THREAT_BY_ID.get(id)))) {{
          caCompanies.push({{ slug, label: entry.label || slug, count: ids.length }});
          ids.forEach(id => caCompanyIds.add(id));
        }}
      }}
      caCompanies.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));

      const suppliers = [];
      for (const [slug, entry] of Object.entries(PIVOT_INDEX.suppliers || {{}})) {{
        const ids = Array.isArray(entry.ids) ? entry.ids : [];
        if (!ids.length) continue;
        const hasCA = ids.some(id => isCanadianThreat(THREAT_BY_ID.get(id)));
        suppliers.push({{ slug, label: entry.label || slug, count: ids.length, hasCA }});
      }}
      suppliers.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
      return {{ caCompanies, caCompanyIds, suppliers }};
    }})();

    function populateEntityQuickSelect(filterText = "") {{
      const sel = document.getElementById("entity-quick-select");
      if (!sel) return;
      const q = String(filterText || "").trim().toLowerCase();
      const matchFn = item => !q || item.label.toLowerCase().includes(q) || item.slug.includes(q);
      const caList = QUICK_DATA.caCompanies.filter(matchFn);
      const supList = QUICK_DATA.suppliers.filter(matchFn);

      const caOpts = caList.length
        ? caList.map(c => `<option value="companies:${{escapeHtml(c.slug)}}">${{escapeHtml(c.label)}} (${{c.count}})</option>`).join("")
        : `<option value="" disabled>None in current snapshot</option>`;
      const supOpts = supList.length
        ? supList.map(s => `<option value="suppliers:${{escapeHtml(s.slug)}}">${{escapeHtml(s.label)}}${{s.hasCA ? " · CA" : ""}} (${{s.count}})</option>`).join("")
        : `<option value="" disabled>No matching suppliers</option>`;

      sel.innerHTML =
        `<option value="">Canadian Companies &amp; Suppliers</option>` +
        `<optgroup label="Canadian Companies Affected (${{caList.length}})">${{caOpts}}</optgroup>` +
        `<optgroup label="Suppliers &amp; Vendors (${{supList.length}})">${{supOpts}}</optgroup>`;

      if (activePivot && (activePivot.bucket === "companies" || activePivot.bucket === "suppliers")) {{
        const want = `${{activePivot.bucket}}:${{activePivot.slug}}`;
        if (Array.from(sel.options).some(o => o.value === want)) sel.value = want;
      }}
    }}

    function renderQuickChips() {{
      const bar = document.getElementById("quickChipsBar");
      if (!bar) return;
      const topSups = QUICK_DATA.suppliers.slice(0, 5);
      if (!QUICK_DATA.caCompanies.length && !topSups.length) {{
        bar.hidden = true;
        return;
      }}
      bar.hidden = false;
      bar.innerHTML = `<span class="quick-chips-label">Quick Pick:</span>`;
      if (QUICK_DATA.caCompanies.length > 0) {{
        const caBtn = document.createElement("button");
        caBtn.type = "button";
        caBtn.className = "ent-chip ent-companies";
        caBtn.dataset.quickKey = "companies:_ca_all";
        caBtn.setAttribute("aria-pressed", "false");
        caBtn.style.minBlockSize = "28px";
        caBtn.style.padding = "2px 10px";
        caBtn.textContent = `CA Companies (${{QUICK_DATA.caCompanies.length}})`;
        caBtn.addEventListener("click", () => {{
          if (activePivot && activePivot.bucket === "companies" && activePivot.slug === "_ca_all") {{
            clearPivot();
          }} else {{
            activatePivot("companies", "_ca_all", {{
              label: "Canadian Companies Affected",
              ids: QUICK_DATA.caCompanyIds,
              color: "#F87171",
            }});
          }}
        }});
        bar.appendChild(caBtn);
      }}
      for (const s of topSups) {{
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ent-chip ent-suppliers";
        btn.dataset.quickKey = `suppliers:${{s.slug}}`;
        btn.setAttribute("aria-pressed", "false");
        btn.style.minBlockSize = "28px";
        btn.style.padding = "2px 10px";
        btn.textContent = `${{s.label}} (${{s.count}})`;
        btn.addEventListener("click", () => {{
          if (activePivot && activePivot.bucket === "suppliers" && activePivot.slug === s.slug) {{
            clearPivot();
          }} else {{
            activatePivot("suppliers", s.slug);
          }}
        }});
        bar.appendChild(btn);
      }}
      const resetBtn = document.createElement("button");
      resetBtn.type = "button";
      resetBtn.id = "btnResetView";
      resetBtn.className = "quick-reset-btn";
      resetBtn.textContent = "Reset View";
      resetBtn.addEventListener("click", resetToInitialView);
      bar.appendChild(resetBtn);
      updateQuickChipStates();
    }}

    document.getElementById("entity-quick-select").addEventListener("change", e => {{
      const val = e.target.value;
      if (!val) {{
        clearPivot();
        return;
      }}
      const idx = val.indexOf(":");
      if (idx > 0) {{
        activatePivot(val.slice(0, idx), val.slice(idx + 1));
      }}
    }});

    document.addEventListener("keydown", e => {{
      if (document.querySelector("dialog[open]")) return;
      const tag = (document.activeElement && document.activeElement.tagName) || "";
      if (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") {{
        e.preventDefault();
        const si = document.getElementById("searchInput");
        if (si) si.focus();
      }} else if (e.key === "Escape" && activePivot) {{
        clearPivot();
      }}
    }});

    populateEntityQuickSelect();
    renderQuickChips();
    populateAreaSelect();
    renderAreaStats(activeAreaKey, false);

    const briefDialog = document.getElementById("briefDialog");
    function formatBriefCard(idx, t) {{
      const matchNames = (t.matched_profiles || []).map(id => {{
        const p = (DATA.profiles || []).find(x => x.id === id);
        return p ? p.name : id;
      }});
      const statusLabel = t.status === "CONFIRMED"
        ? (t.category === "CCCS" ? "CONFIRMED (Canadian Cyber Centre)" : "CONFIRMED (Actively Exploited)")
        : (t.status === "CLAIMED" ? "CLAIMED (Unverified Ransomware Leak)" : "REPORTED (Critical Advisory)");
      const epssText = typeof t.epss_prob === "number" ? ` | EPSS Exploit Prob: ${{t.epss_prob}}% (${{t.epss_percentile}}th pct)` : "";
      const out = [
        `${{idx}}. ${{t.title}}`,
        `   • Status:        ${{statusLabel}} [${{t.severity}}]${{epssText}}`,
        `   • Affected:      ${{t.affected_label || t.vendor}}`,
      ];
      if (matchNames.length) {{
        out.push(`   • Watch Match:   ${{matchNames.join(", ")}}`);
      }}
      out.push(`   • What Happened: ${{t.summary}}`);
      out.push(`   • Action:        ${{t.action}}`);
      out.push(`   • Region/Date:   ${{t.country_name}} • ${{(t.published_at || "Recent").slice(0, 10)}}`);
      out.push(`   • Ref:           ${{t.url}}`);
      return out.join("\\n");
    }}

    document.getElementById("btnBrief").addEventListener("click", () => {{
      const all = getFiltered();
      const profObj = (DATA.profiles || []).find(x => x.id === activeProfile);
      const profName = profObj ? profObj.name : "Global Watch";
      const kevCnt = all.filter(t => t.category === "KEV").length;
      const cccsCnt = all.filter(t => t.category === "CCCS").length;
      const icsCnt = all.filter(t => t.category === "ICS").length;
      const secCnt = all.filter(t => t.category === "SEC_8K").length;
      const rwCnt = all.filter(t => t.category === "RANSOMWARE").length;
      const advCnt = all.filter(t => t.category === "ADVISORY").length;

      const secConfirmed = all.filter(t => t.status === "CONFIRMED").slice(0, 6);
      const secBreaches = all.filter(t => t.category === "RANSOMWARE" || t.category === "SEC_8K").slice(0, 5);
      const secAdvisories = all.filter(t => t.category === "ADVISORY").slice(0, 4);

      const dateSel = document.getElementById("dateFilter");
      const dateLabel = dateSel.options[dateSel.selectedIndex].text;
      const lines = [
        `GLOBAL CYBER WATCHTOWER — EXECUTIVE TEAM BRIEF`,
        `Profile: ${{profName}} | Timeframe: ${{dateLabel}} | Generated: ${{(DATA.generated_at_utc || "").slice(0, 16).replace("T", " ")}} UTC`,
        `Rollup: ${{kevCnt}} CISA KEV | ${{cccsCnt}} CCCS Canada | ${{icsCnt}} CISA ICS/OT | ${{secCnt}} SEC 8-K | ${{rwCnt}} Ransomware | ${{advCnt}} Advisories`,
        `====================================================================`,
      ];

      let n = 1;
      if (secConfirmed.length) {{
        lines.push("", "SECTION 1 — CONFIRMED & ACTIVELY EXPLOITED (IMMEDIATE REVIEW)", "--------------------------------------------------------------------");
        secConfirmed.forEach(t => {{ lines.push(formatBriefCard(n++, t), ""); }});
      }}
      if (secBreaches.length) {{
        lines.push("SECTION 2 — COMPANY BREACHES & RANSOMWARE CLAIMS", "--------------------------------------------------------------------");
        secBreaches.forEach(t => {{ lines.push(formatBriefCard(n++, t), ""); }});
      }}
      if (secAdvisories.length) {{
        lines.push("SECTION 3 — CRITICAL SOFTWARE & SUPPLY-CHAIN ADVISORIES", "--------------------------------------------------------------------");
        secAdvisories.forEach(t => {{ lines.push(formatBriefCard(n++, t), ""); }});
      }}

      document.getElementById("briefText").value = lines.join("\\n");
      briefDialog.showModal();
    }});
    document.getElementById("btnCopyBrief").addEventListener("click", async e => {{
      await navigator.clipboard.writeText(document.getElementById("briefText").value);
      e.target.textContent = "Copied!";
      setTimeout(() => {{ e.target.textContent = "Copy Brief"; }}, 1500);
    }});

    renderProfiles();
    refreshView();
    initGlobe();
    checkAuth();
  </script>
</body>
</html>
"""
    DEPLOY_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_HTML.write_text(html, encoding="utf-8")
    print(f"[build_cloudflare] Built {OUTPUT_HTML} ({OUTPUT_HTML.stat().st_size:,} bytes, SHA-256 PIN gate active)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
