# Global Cyber Watchtower

Real-time global cyber-threat intelligence globe and team triage console.
Built with a **Cloudflare Pages static-deploy architecture** (inspired by `pierres_power_scraper`) so team members and partner companies can access it anytime with zero local server uptime required.

## Architecture
- `scraper/`: Python feed collector pulling live public threat intelligence (CISA KEV, Ransomware.live, Abuse.ch Feodo/URLhaus, OSV/GitHub Advisories, SEC 8-K Item 1.05).
- `build_cloudflare.py`: Compiles normalized threat telemetry + interactive 3D globe UI into `cloudflare_deploy/index.html`.
- `publish_to_cloudflare.bat`: Deploys `cloudflare_deploy/` to Cloudflare Pages via `wrangler`.
- `profiles.json`: Configurable vendor/sector/region watchlists (`My Work`, `Friend's Company`, `Global`) for instant `STACK MATCH` prioritization and 1-click Team Brief exports.
