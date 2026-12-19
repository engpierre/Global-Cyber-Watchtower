# Global Cyber Watchtower — Progress Log

**Live Worker URL (Primary):** https://global-cyber-watchtower.engpierre.workers.dev (Version ID `8dee7195-7547-4354-9c63-644bb8ea7efd`)  
**Legacy Pages URL:** https://global-cyber-watchtower-ca.pages.dev  
**GitHub Repo:** https://github.com/engpierre/Global-Cyber-Watchtower

## Completed (2026-12-08)
- **Live Keyless Threat Feeds (`181` Normalized Threats in `scraper/fetch_feeds.py`):**
  - Canadian Centre for Cyber Security (`CCCS`) Atom alerts & advisories (`30`)
  - CISA ICS / OT Advisories via `cisagov/CSAF` 2026 repository (`6`)
  - CISA Known Exploited Vulnerabilities (`KEV`, `45`)
  - SEC EDGAR Form 8-K Item 1.05 material cybersecurity disclosures (`15`)
  - Ransomware.live recent victim claims (`50`)
  - Abuse.ch Feodo Tracker full C2 blocklist (`5`)
  - GitHub Critical Security Advisories (`30`)
  - FIRST.org EPSS exploitation probability (`%` & percentile) enrichment (`59` CVEs)
  - Plain-language incident summaries, clean fallback affected labels, and status-prioritized sorting (`CONFIRMED` > `CLAIMED` > `REPORTED`)
- **Canadian Watch Profiles (`profiles.json`):**
  - `Canadian Infrastructure` (energy, grid, telecom, utilities, OT/ICS, `.ca`)
  - `CA Gov & Supply Chain` (federal/provincial agencies & IT/cloud supply chain)
- **MapLibre GL v5 3D Globe, Controls & Modals (`build_cloudflare.py` → `cloudflare_deploy/index.html`):**
  - SHA-256 PIN gate (passkey stored only in gitignored `.env`)
  - Interactive **MapLibre GL v5.24.1** 3D Globe + `2D Map` toggle with country/province/city labels across **Satellite Hybrid** (*Esri World Imagery + Boundaries & Places*, default on open), **Dark Tactical** (*Esri Dark Gray + Reference*), and **Street** (*OpenStreetMap*)
  - Timeframe filter (`All Dates`, `Last 24 Hours`, `Last 72 Hours`, `Last 7 Days`, `Last 30 Days`)
  - Large centered light-dismiss Incident Modal pop-up (`← Prev` / `Next →`, `Copy 1-Incident Brief`, official advisory link, `Esc` / click-outside dismissal)
  - Executive **Team Brief** exporter grouped by `Confirmed & Actively Exploited`, `Company Breaches & Ransomware Claims`, and `Critical Advisories`
- **OpenCTI-Style Entity Pivoting & Globe Link Arcs (`scraper/fetch_feeds.py` & `build_cloudflare.py`):**
  - Canonical entity extraction per threat (`cves`, `suppliers`, `companies`, `actors`) and pre-computed `pivot_index` (`86` CVEs, `47` suppliers, `63` companies, `21` actors)
  - Role-colored clickable Entity Chips and `Linked Across Feeds (N)` cross-feed list inside the Incident Modal
  - Active Pivot Banner (`Fit Map to Links`, `Copy Linked Brief`, `Clear`), on-demand dashed MapLibre link arcs, and pin dimming
- **Country & Area Stats Strip (`threatwatch.db` → `geo_stats`):**
  - 30-day rolling UTC history (`20` active countries + `5` regional presets) split into `Targeted Incidents` vs. `Advisories`
  - Collapsible Area Stats panel with inline accessible SVG 30-day sparkline, 7-day trend delta badge, clickable category split pills, and top-3 entity pivot chips synced with camera presets and modal country links
- **Effortless Canadian Company & Supplier Lookup + Reset:**
  - Compact `Search` input (`/` keyboard shortcut) + grouped `Canadian Companies & Suppliers` dropdown (`#entity-quick-select`) filtered live by search
  - 1-click `Quick Pick` bar (`CA Companies` + top 5 suppliers) with active-chip toggle and `Clear Filters` / `Reset View` button restoring initial filters, dropdowns, and globe framing
- **Satellite Hybrid Default & MacBook Pro Chrome / WCAG 2.2 AA Reflow:**
  - **Satellite Hybrid** set as default basemap on open
  - Responsive laptop/MacBook Pro layout (`<= 1440px` / `<= 1200px` narrower sidebar, auto-collapsed Area Stats on compact screens, `<= 780px` height scroll reflow, `requestAnimationFrame` MapLibre resize) while preserving standard desktop (`1920×1080`) layout unchanged
  - Verified in headless Chromium at `1920×1080` (`1×` DPR) and MacBook Pro `1280×800` / `1440×900` (`2×` Retina DPR) with `0` console/page errors, `0` unlabeled controls, `0` interactive targets `< 24×24px`, `>= 4.5:1` / `>= 3:1` contrast, keyboard `Tab`/`Enter`/`Esc`, single-click `+`/`−`/`←`/`→` non-drag globe buttons, `prefers-reduced-motion`, and polite `aria-live` announcer
- **Automated 24-Hour Refresh Workflow (`.github/workflows/refresh_watchtower.yml`):**
  - Daily `11:00 UTC` schedule + manual `workflow_dispatch`, rotating `actions/cache@v6` for `threatwatch.db` 30-day history, ephemeral `.env` build cleanup, and `cloudflare/wrangler-action@v4` Pages deploy

## Next Steps
- Add the 3 GitHub repository secrets (`WATCHTOWER_PIN`, `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`) under `Settings → Secrets and variables → Actions` and run a manual test from the Actions tab.

## Completed (2026-12-11 — Native Cloudflare Worker + Market Impact Edge Phases 1–1.2b)
- **Native Cloudflare Worker Architecture (`cloudflare_worker/`):**
  - D1 SQLite persistence (`watchtower-db`, migrations `0001_init.sql`–`0003_market_report.sql`), Workers AI (`@cf/zai-org/glm-4.7-flash` grounded Daily Cyber Brief with fallback cache), and Workers Static Assets (`public/index.html` stripped of embedded data/PINs).
  - Server-side PIN auth (`POST /api/auth` issuing HMAC-SHA256 `HttpOnly; Secure; SameSite=Strict` `wt_session` cookie) protecting `/api/snapshot`, plus Bearer-protected `/api/market-signals` and `/api/admin/refresh`.
- **Zero-GitHub 11-Feed Daily Cron (`15 8 * * *` UTC / 03:15 EST / 04:15 EDT):**
  - Replaced `api.github.com` calls cleanly with `CCCS`, `CISA ICS/OT` XML, `CISA KEV`, `SEC EDGAR 8-K` (Item 1.05 + active Item 8.01 with `Item 5.04` / Regulation BTR plan-sponsor blackout exclusion and bounded `sec.gov` body text fetch), `Ransomware.live`, `Abuse.ch Feodo`, `NVD Critical CVEs`, `The Record`, `BleepingComputer`, `Public Company Cyber Outages`, and `TSX Wire`.
- **Public Equities Market Impact Engine (`1,123` Tickers — `S&P 500 + S&P MidCap 400 + S&P/TSX Composite`):**
  - Strict Option-1 matcher (`src/equity_matcher.js`) separating `direct_victims` from `vendor_advisories`.
  - Downstream 401(k)/benefit plan-sponsor contagion guard (excluding `AXP`, `MKC`, `CASY` while retaining offline recordkeeper `PFG`).
  - Explicit `incident_start` and `disclosed_at` extraction (`days_active` and `days_disclosed`) plus sentence-level negation-safe `OPS_FREEZE` / `LEAK_ONLY` / `earnings_warning` classification.
- **Dashboard Upgrades (`public/index.html`):**
  - Full-text + synonym search bar (`SEARCH_SYNONYMS`) with 3-section dropdown (`Matching Events`), live keyword map filter, Daily Cyber Brief card, and friend-shareable **Market Impact Report** modal (`Detected Day X • Disclosed Day Y`, `Fly to Pin`, `Primary Source`, collapsed `Tech Vendor KEV Patch Advisories`, `Copy Shareable Report`, and disclaimer footer).
- **Live Verification:** `11/11` feeds OK in `23.7s` (`ai_status: ok`); `4` direct victims (`AGCO` Day 27 / Disclosed Day 5 `OPS_FREEZE` `earnings_warning: true`; `PFG` Day 10 / Disclosed Day 7 `OPS_FREEZE`; `IBOC` & `LH` `LEAK_ONLY`); `5` vendor advisories (`MSFT`, `CSCO`, `META`, `FTNT`, `PANW`); Playwright verified `Market Impact Report (4)` with `0` console/page errors and `0` exposed secrets in raw HTML.

## Next Steps
- Ready for the next task (wire local quant swarm polling to `GET /api/market-signals`, or move on to the next project).

## Completed (2026-12-19 — Commander's Briefing Upgrades: Phases A–C)
- **Live Worker Version:** `7dc0869e-6daa-43c5-97bb-12995562e4d2` (`https://global-cyber-watchtower.engpierre.workers.dev`)
- **TSX Wire Restored (`cloudflare_worker/src/feeds.js`):** Replaced strict `"TSX:"` quote filter and `fetchFirstOkText` short-circuit with parallel Bing TSX/Canada cyber RSS queries + Google News fallback (`11/11` feeds OK, `0` failed, `TSX Wire: 7` live items).
- **5-Part Military BLUF Brief & Wallboard Mode (`cloudflare_worker/src/brief.js` & `public/index.html`):**
  - Workers AI (`@cf/zai-org/glm-4.7-flash`, `max_tokens: 2200`) now outputs structured **BLUF**, **Situation**, **Operational Impact**, **Five Eyes / OT Exposure**, and **Recommended Posture** with clickable inline `[cited_id]` buttons.
  - Added high-contrast amber **`BLUF`** fullscreen briefing button (`#btnWallboard`) with translucent **Command Briefing** overlay (`Top Critical Alerts` + `BLUF`) and `Esc` exit.
  - Added FIRST **TLP 2.0** badges (`TLP:CLEAR` on public OSINT views; `TLP:GREEN` / `TLP:CLEAR` selector on exported Team Briefs).
- **Five Eyes (`FVEY`) & Critical Infrastructure / OT-ICS Lens:**
  - Deterministic `five_eyes` (`CA`, `US`, `UK`, `AU`, `NZ`) and `sector_tags` (`Defense & Aerospace`, `Energy & Grid`, `Telecom`, `Transport/Maritime`, `OT/ICS`) tagging in `feeds.js`, grounded into `brief.js` (`five_eyes_ot_exposure`), with `#fveySectorBar` filter chips and `OT/ICS` badges.
- **MITRE ATT&CK v20, STIX 2.1 / IoC CSV Export & Briefing Resilience:**
  - Deterministic `attack_tactics` pills rendered inside the Incident Modal (`169 / 221` threats tagged).
  - 1-click client-side **`Export STIX 2.1`** (standard `2.1` `bundle`, `identity`, `marking-definition`, `vulnerability`, `indicator`, `report` with zero legacy `x_*` properties) and **`Export IoCs (CSV)`**.
  - Added `Last Synced` / `Cached Snapshot` status pill (`#syncCachePill`, `#wbSyncPill`) and **`Print BLUF`** (`@media print` 1-page briefing sheet).
- **Verification:** `/api/admin/refresh` (`11/11` feeds OK, `ai_status: "ok"`) and headless Playwright suite passed with `0` JS/console errors.

## Completed (2026-12-19 — Tactical UI Redesign, AI Analyst, & Ransomware.live API PRO)
- **Live Worker Version:** `311d6b84-e5c0-4c4f-b9d2-7bcb98129714` (`https://global-cyber-watchtower.engpierre.workers.dev`)
- **3-Row Tactical Command Console Redesign (`cloudflare_worker/public/index.html`):**
  - Consolidated 6 stacked rows into 3 crisp flat bars (`44px` Command Bar, `47px` Unified Filter/Search Bar with joined segmented `Global | Canadian Infrastructure | CA Gov & Supply Chain` control, `37px` single-line `DEFENSE LENS` + `QUICK PICK` ribbon).
  - Eliminated the orphan `#keywordFilterBar` row (`0px`) and duplicate `Updated:` timestamp; tightened `Area Stats` cards (`Scope & Split`, `30-Day Activity` SVG, `Category Split`, `Top Entities` ellipsis).
  - Top chrome reduced from `386px` → `214px–222px` at `1920×1080` and `271px` → `130px` at `1440×900`.
- **AI Analyst / Smart Search (`POST /api/ask` in `src/index.js` & `src/brief.js`):**
  - PIN/session-protected endpoint querying active D1 `snapshots` via `@cf/zai-org/glm-4.7-flash`, returning grounded BLUF answers, clickable `[cited_id]` links, and 1-click `Apply Filters` in a slide-over drawer (`#askAiDrawer`).
- **Sidebar BLUF Scroll Fix:** Replaced rigid grid clipping with flex column + `max-height: clamp(180px, 38vh, 360px)`, `overflow-y: auto`, and `padding-bottom: 12px` so filtered views (`Telecom`, `Transport`) never slice BLUF lines.
- **Ransomware.live API PRO & Intake Gate (`src/feeds.js`):**
  - Configured `RANSOMWARE_LIVE_API_KEY` as a Cloudflare Worker secret; integrated `https://api-pro.ransomware.live` with `X-API-KEY`, custom `User-Agent`, 30-minute D1 poll cache, and graceful RSS fallback.
  - Strict CA/US supply-chain Tier 1/2/3 intake gate (`100` raw → `12` Tier 1 + `33` Tier 2 kept, `55` Tier 3 dropped), `claim_delay_days`, and 24-hour `rw_group_cve_cache` (`25` groups, `83` CVEs) cross-linking `Abused by:` in the Incident Modal.
