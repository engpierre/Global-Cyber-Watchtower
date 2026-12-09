# Global Cyber Watchtower — Progress Log

**Live URL:** https://global-cyber-watchtower-ca.pages.dev  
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
