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
  - Interactive **MapLibre GL v5.24.1** 3D Globe + `2D Map` toggle with country/province/city labels across **Dark Tactical** (*Esri Dark Gray + Reference*), **Satellite Hybrid** (*Esri World Imagery + Boundaries & Places*), and **Street** (*OpenStreetMap*)
  - Timeframe filter (`All Dates`, `Last 24 Hours`, `Last 72 Hours`, `Last 7 Days`, `Last 30 Days`)
  - Large centered light-dismiss Incident Modal pop-up (`← Prev` / `Next →`, `Copy 1-Incident Brief`, official advisory link, `Esc` / click-outside dismissal)
  - Executive **Team Brief** exporter grouped by `Confirmed & Actively Exploited`, `Company Breaches & Ransomware Claims`, and `Critical Advisories`
- **WCAG 2.2 Level AA Compliance:**
  - Verified in headless Chromium (`0` page errors, `0` unlabeled controls, `0` interactive targets `< 24×24px`, `>= 4.5:1` / `>= 3:1` contrast, keyboard `Tab`/`Enter`/`Esc`, single-click `+`/`−`/`←`/`→` non-drag globe buttons, `prefers-reduced-motion`, and polite `aria-live` announcer)

## Next Ideas (Optional)
- Add a scheduled GitHub Action or Windows Task Scheduler job running `publish_to_cloudflare.bat` every 30–60 minutes for automatic live feed refreshes
