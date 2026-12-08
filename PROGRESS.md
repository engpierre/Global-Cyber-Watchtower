# Global Cyber Watchtower — Progress Log

**Live URL:** https://global-cyber-watchtower-ca.pages.dev  
**GitHub Repo:** https://github.com/engpierre/Global-Cyber-Watchtower

## Completed (2026-12-08)
- **Live Keyless Threat Feeds (`scraper/fetch_feeds.py`):**
  - Canadian Centre for Cyber Security (CCCS) Atom alerts & advisories
  - CISA Known Exploited Vulnerabilities (KEV)
  - Ransomware.live recent victim claims
  - Abuse.ch Feodo Tracker active botnet C2 IPs
  - GitHub Security Advisories (Critical)
- **Canadian Watch Profiles (`profiles.json`):**
  - `Canadian Infrastructure` (energy, grid, telecom, utilities, OT/ICS, `.ca`)
  - `CA Gov & Supply Chain` (federal/provincial agencies & IT/cloud supply chain)
- **Static Cloudflare Pages UI (`build_cloudflare.py` → `cloudflare_deploy/index.html`):**
  - SHA-256 PIN gate (passkey stored only in gitignored `.env`)
  - Centered 3D dark-mode globe (`Globe.gl`) with auto-rotation off by default and `Canada Focus` quick preset
  - Executive **Team Brief** exporter grouped by `Confirmed & Actively Exploited`, `Company Breaches & Ransomware Claims`, and `Critical Advisories` with plain-language explanations and reference links

## Next Ideas (Optional)
- Add a scheduled GitHub Action or Windows Task Scheduler job running `publish_to_cloudflare.bat` every 30–60 minutes for hands-free live updates
- Add SEC Form 8-K Item 1.05 material cybersecurity disclosures feed
