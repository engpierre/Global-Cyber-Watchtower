@echo off
cd /d "%~dp0"
python scraper\fetch_feeds.py
if errorlevel 1 exit /b 1
python build_cloudflare.py
if errorlevel 1 exit /b 1
echo Ready to deploy cloudflare_deploy\ to Cloudflare Pages!
echo Run: npx wrangler pages deploy cloudflare_deploy --project-name=global-cyber-watchtower-ca --branch=main
