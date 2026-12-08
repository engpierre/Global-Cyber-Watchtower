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
      grid-template-rows: auto auto 1fr;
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
      min-width: 230px;
      flex: 1;
      max-width: 340px;
    }}
    main {{
      display: grid;
      grid-template-columns: minmax(0, 1fr) 440px;
      min-height: 0;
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
      <label for="searchInput" class="visually-hidden">Search threats</label>
      <input type="search" id="searchInput" placeholder="Am I affected? Search vendor, CVE, country...">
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
          <button type="button" class="active" data-bm="dark" aria-pressed="true">Dark Tactical</button>
          <button type="button" data-bm="sat" aria-pressed="false">Satellite Hybrid</button>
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
    <div class="inc-meta" id="incMeta"></div>
    <div class="inc-section">
      <div class="inc-label">What Happened</div>
      <div id="incSummary"></div>
    </div>
    <div class="action-box">
      <div class="inc-label" style="color:#34d399;">Recommended Action</div>
      <div id="incAction"></div>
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
    let map = null;
    let mapReady = false;
    let isGlobe = true;
    let hoverPopup = null;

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
    }});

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
      document.getElementById("incMeta").innerHTML =
        `<b>Affected:</b> ${{escapeHtml(t.affected_label || t.vendor)}} &bull; ` +
        `<b>Region:</b> ${{escapeHtml(t.country_name)}} &bull; ` +
        `<b>Date:</b> ${{escapeHtml(t.published_at || "Recent")}}`;
      document.getElementById("incSummary").textContent = t.summary || "No additional summary provided.";
      document.getElementById("incAction").textContent = t.action || "";
      document.getElementById("incLink").href = t.url || "#";

      const list = getFiltered();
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
      document.querySelectorAll(".card").forEach(c => c.classList.toggle("selected", c.dataset.id === t.id));
      if (!incidentDialog.open) {{
        incidentDialog.showModal();
      }}
    }}

    function stepIncident(delta) {{
      const list = getFiltered();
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
            color: pinColor(t),
          }},
        }})),
      }};
    }}

    function refreshView(shouldAnnounce = false) {{
      const list = getFiltered();
      renderStats(list);
      renderFeed(list);
      if (map && mapReady && map.getSource("threats")) {{
        map.getSource("threats").setData(buildGeoJson(list));
      }}
      if (shouldAnnounce) announceCount(list.length);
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
            {{ id: "dark-base", type: "raster", source: "dark-base", layout: {{ visibility: "visible" }} }},
            {{ id: "dark-ref", type: "raster", source: "dark-ref", layout: {{ visibility: "visible" }} }},
            {{ id: "sat-base", type: "raster", source: "sat-base", layout: {{ visibility: "none" }} }},
            {{ id: "sat-ref", type: "raster", source: "sat-ref", layout: {{ visibility: "none" }} }},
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
            "circle-opacity": 0.28,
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
            "circle-stroke-width": 1.6,
            "circle-stroke-color": "#ffffff",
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
