#!/usr/bin/env node
/**
 * Build src/equities_universe.json covering S&P 500 + S&P MidCap 400 + S&P/TSX Composite
 * merged with official SEC EDGAR company CIKs (zero GitHub URLs).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "..", "src", "equities_universe.json");

const WIKI_UA = "GlobalCyberWatchtower-EquitiesBuilder/1.0 (https://global-cyber-watchtower.engpierre.workers.dev)";
const SEC_UA = "GlobalCyberWatchtower/1.0 (admin@globalcyberwatchtower.org)";

const TECH_VENDORS = new Set([
  "CRWD", "PANW", "FTNT", "OKTA", "ZS", "S", "MSFT", "CSCO", "NET", "NOW",
  "CRM", "ORCL", "AVGO", "CHKP", "AKAM", "FFIV", "CYBR", "TENB", "QLYS",
  "RPD", "VRNS", "DT", "DDOG", "SNOW", "MDB", "SPLK", "IBM", "HPE", "HPQ",
  "DELL", "NTAP", "PSTG", "VMW", "INTC", "AMD", "NVDA", "GOOGL", "GOOG",
  "AMZN", "META", "AAPL", "ADBE", "INTU", "WDAY", "ADSK", "TEAM", "SAP",
  "CIEN", "JNPR", "ANET", "GLW", "GDDY", "VRSN", "GEN", "NLOK", "CACI",
  "LDOS", "SAIC", "BAH", "PRGS", "ACIW", "MANH", "PEGA", "TYL", "SSNC",
  "FICO", "OTEX.TO", "BB.TO", "SHOP.TO", "CSU.TO", "LSPD.TO", "KXS.TO",
  "ENGH.TO", "CLS.TO", "GIB-A.TO", "GIB.A.TO", "CGI.TO", "DSG.TO",
  "QCOM", "TXN", "ADI", "MU", "AMAT", "LRCX", "KLAC", "NXPI", "MRVL", "MSI", "SNPS", "CDNS", "FTV",
]);

const CURATED_ALIASES = {
  UNH: ["UnitedHealth", "UnitedHealthcare", "Optum", "Change Healthcare"],
  PFG: ["Principal Financial Group", "Principal Financial", "Principal Life Insurance"],
  JPM: ["JPMorgan", "J.P. Morgan", "Chase Bank"],
  BAC: ["Bank of America", "Merrill Lynch"],
  C: ["Citigroup", "Citibank"],
  WFC: ["Wells Fargo"],
  GS: ["Goldman Sachs"],
  MS: ["Morgan Stanley"],
  AXP: ["American Express", "Amex"],
  COF: ["Capital One", "Discover Financial"],
  ADP: ["Automatic Data Processing", "ADP"],
  MKC: ["McCormick & Company", "McCormick"],
  CASY: ["Casey's General Stores", "Caseys"],
  HCA: ["HCA Healthcare"],
  CVS: ["CVS Health", "Aetna", "Omnicare"],
  CI: ["The Cigna Group", "Cigna", "Express Scripts"],
  ELV: ["Elevance Health", "Anthem"],
  MCK: ["McKesson"],
  COR: ["Cencora", "AmerisourceBergen"],
  CAH: ["Cardinal Health"],
  WMT: ["Walmart", "Sam's Club"],
  TGT: ["Target Corporation", "Target Corp"],
  HD: ["Home Depot"],
  LOW: ["Lowe's", "Lowes"],
  COST: ["Costco", "Costco Wholesale"],
  AAPL: ["Apple", "Apple Inc"],
  MSFT: ["Microsoft", "Azure", "Exchange Online", "Microsoft 365", "Office 365", "SharePoint", "LinkedIn"],
  GOOGL: ["Alphabet", "Google", "Google Cloud"],
  AMZN: ["Amazon", "Amazon Web Services", "AWS"],
  META: ["Meta Platforms", "Facebook", "Instagram", "WhatsApp"],
  ORCL: ["Oracle", "Oracle Cloud", "Cerner"],
  CRM: ["Salesforce", "Slack", "Tableau", "MuleSoft"],
  ADBE: ["Adobe", "Adobe Systems"],
  CSCO: ["Cisco", "Cisco Systems", "Splunk", "Webex"],
  PANW: ["Palo Alto Networks", "PAN-OS", "Cortex XDR", "Prisma"],
  FTNT: ["Fortinet", "FortiOS", "FortiGate", "FortiManager", "FortiAnalyzer"],
  CRWD: ["CrowdStrike", "CrowdStrike Falcon"],
  OKTA: ["Okta", "Auth0"],
  ZS: ["Zscaler"],
  NET: ["Cloudflare"],
  NOW: ["ServiceNow"],
  AVGO: ["Broadcom", "VMware", "Symantec", "CA Technologies"],
  T: ["AT&T"],
  VZ: ["Verizon"],
  TMUS: ["T-Mobile"],
  CMCSA: ["Comcast", "NBCUniversal"],
  DIS: ["Walt Disney", "Disney", "ESPN"],
  BA: ["Boeing"],
  LMT: ["Lockheed Martin"],
  RTX: ["RTX Corporation", "Raytheon", "Collins Aerospace", "Pratt & Whitney"],
  NOC: ["Northrop Grumman"],
  GD: ["General Dynamics", "Gulfstream"],
  LHX: ["L3Harris"],
  UPS: ["United Parcel Service", "UPS"],
  FDX: ["FedEx"],
  DAL: ["Delta Air Lines"],
  UAL: ["United Airlines"],
  AAL: ["American Airlines"],
  MAR: ["Marriott", "Marriott International"],
  HLT: ["Hilton", "Hilton Worldwide"],
  MGM: ["MGM Resorts"],
  CZR: ["Caesars Entertainment"],
  SBUX: ["Starbucks"],
  MCD: ["McDonald's", "McDonalds"],
  CLX: ["Clorox", "Clorox Company"],
  PEP: ["PepsiCo"],
  KO: ["Coca-Cola"],
  PG: ["Procter & Gamble"],
  JNJ: ["Johnson & Johnson"],
  PFE: ["Pfizer"],
  MRK: ["Merck"],
  LLY: ["Eli Lilly"],
  ABBV: ["AbbVie"],
  XOM: ["ExxonMobil", "Exxon Mobil"],
  CVX: ["Chevron"],
  COP: ["ConocoPhillips"],
  SLB: ["SLB", "Schlumberger"],
  HAL: ["Halliburton"],
  CAT: ["Caterpillar"],
  DE: ["John Deere", "Deere & Company"],
  GE: ["GE Aerospace"],
  HON: ["Honeywell"],
  MMM: ["3M Company"],
  EMR: ["Emerson Electric"],
  ROK: ["Rockwell Automation"],
  ETN: ["Eaton Corporation"],
  // Major Canadian TSX entities
  "RY.TO": ["Royal Bank of Canada", "RBC"],
  "TD.TO": ["Toronto-Dominion Bank", "TD Bank", "TD Canada Trust"],
  "BMO.TO": ["Bank of Montreal", "BMO"],
  "BNS.TO": ["Bank of Nova Scotia", "Scotiabank"],
  "CM.TO": ["Canadian Imperial Bank of Commerce", "CIBC"],
  "NA.TO": ["National Bank of Canada", "Banque Nationale"],
  "BCE.TO": ["BCE Inc", "Bell Canada", "Bell Mobility"],
  "RCI-B.TO": ["Rogers Communications", "Rogers Wireless", "Shaw Communications"],
  "T.TO": ["TELUS", "Telus Corporation"],
  "QBR-B.TO": ["Quebecor", "Videotron"],
  "ENB.TO": ["Enbridge"],
  "TRP.TO": ["TC Energy", "TransCanada"],
  "CNQ.TO": ["Canadian Natural Resources"],
  "SU.TO": ["Suncor", "Suncor Energy", "Petro-Canada"],
  "CVE.TO": ["Cenovus", "Cenovus Energy"],
  "CNR.TO": ["Canadian National Railway", "CN Rail"],
  "CP.TO": ["Canadian Pacific Kansas City", "CPKC", "CP Rail"],
  "AC.TO": ["Air Canada"],
  "L.TO": ["Loblaw", "Loblaws", "Shoppers Drug Mart"],
  "MRU.TO": ["Metro Inc"],
  "EMP-A.TO": ["Empire Company", "Sobeys", "Safeway Canada"],
  "ATD.TO": ["Alimentation Couche-Tard", "Couche-Tard", "Circle K"],
  "DOL.TO": ["Dollarama"],
  "CTC-A.TO": ["Canadian Tire", "Mark's", "Sport Chek"],
  "SHOP.TO": ["Shopify"],
  "OTEX.TO": ["OpenText", "Open Text", "Micro Focus"],
  "BB.TO": ["BlackBerry", "Cylance", "QNX"],
  "GIB-A.TO": ["CGI Inc", "CGI Group"],
  "CSU.TO": ["Constellation Software"],
  "MFC.TO": ["Manulife", "John Hancock"],
  "SLF.TO": ["Sun Life", "Sun Life Financial"],
  "IFC.TO": ["Intact Financial", "Intact Insurance"],
  "FTS.TO": ["Fortis Inc"],
  "H.TO": ["Hydro One"],
  "EMA.TO": ["Emera"],
  "NTR.TO": ["Nutrien"],
  "BIP-UN.TO": ["Brookfield Infrastructure"],
  "BN.TO": ["Brookfield Corporation"],
  "WSP.TO": ["WSP Global"],
  "SNC.TO": ["AtkinsRealis", "SNC-Lavalin"],
  "ATRL.TO": ["AtkinsRealis", "SNC-Lavalin"],
  "CAE.TO": ["CAE Inc"],
  "TIH.TO": ["Toromont"],
  "PKI.TO": ["Parkland Corporation", "Parkland Fuel"],
  "LCX.TO": ["Lifeworks"],
  "WELL.TO": ["WELL Health"],
  "LSPD.TO": ["Lightspeed Commerce"],
  "KXS.TO": ["Kinaxis"],
};

function stripTags(html) {
  return String(html || "")
    .replace(/<sup[^>]*>[\s\S]*?<\/sup>/gi, "")
    .replace(/<style[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&nbsp;|&#160;/g, " ")
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
}

function cleanCompanyName(raw) {
  return String(raw || "")
    .replace(/\[[^\]]+\]/g, "")
    .replace(/\s*\([^)]*(?:TSX|NYSE|NASDAQ|Class\s+[A-C])[^)]*\)/gi, "")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeTicker(raw, suffix = "") {
  let t = String(raw || "")
    .replace(/\[[^\]]+\]/g, "")
    .replace(/^(NYSE|NASDAQ|TSX)\s*:\s*/i, "")
    .trim()
    .toUpperCase();
  if (!t || t.length > 12) return "";
  t = t.replace(/\s+/g, "");
  if (suffix === ".TO") {
    t = t.replace(/\.UN$/i, "-UN");
    if (!t.endsWith(".TO")) {
      t = t.replace(/\.([A-Z]+)$/, "-$1") + ".TO";
    }
  }
  return t;
}

function deriveAliases(ticker, name, cik) {
  const set = new Set();
  if (CURATED_ALIASES[ticker]) {
    for (const a of CURATED_ALIASES[ticker]) set.add(a);
  }
  const clean = cleanCompanyName(name);
  if (clean && clean.length >= 4) set.add(clean);

  // Add suffix-stripped core brand name ONLY when >= 2 distinct words remain (no ambiguous single English words)
  const stripped = clean
    .replace(/,?\s+\b(Inc|Incorporated|Corp|Corporation|Ltd|Limited|LLC|PLC|Group|Holdings|Holding|Company|Co|Trust|REIT|Partners|LP|Bancorp|Financial|Industries|Enterprises|Services|Technologies|Systems|International|Canada)\.?\s*$/gi, "")
    .replace(/,?\s+\b(Inc|Incorporated|Corp|Corporation|Ltd|Limited|LLC|PLC)\.?\s*$/gi, "")
    .replace(/\s+(?:&|and|of|the|for)$/i, "")
    .replace(/[.,&]+$/, "")
    .trim();
  const strippedWords = stripped.split(/\s+/).filter(Boolean);
  if (stripped && strippedWords.length >= 2 && stripped.length >= 5 && stripped.toLowerCase() !== clean.toLowerCase()) {
    set.add(stripped);
  }
  void cik;
  return [...set].filter((s) => s.length >= 4);
}

async function fetchText(url, headers = {}) {
  const resp = await fetch(url, {
    headers: { "User-Agent": WIKI_UA, Accept: "*/*", ...headers },
    signal: AbortSignal.timeout(20000),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${url}`);
  return resp.text();
}

function parseHtmlTables(html) {
  const tables = [];
  const tableRe = /<table[^>]*class="[^"]*wikitable[^"]*"[^>]*>([\s\S]*?)<\/table>/gi;
  let tm;
  while ((tm = tableRe.exec(html)) !== null) {
    const rows = [];
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let rm;
    while ((rm = trRe.exec(tm[1])) !== null) {
      const cells = [];
      const cellRe = /<(t[dh])[^>]*>([\s\S]*?)<\/\1>/gi;
      let cm;
      while ((cm = cellRe.exec(rm[1])) !== null) {
        cells.push(stripTags(cm[2]));
      }
      if (cells.length) rows.push(cells);
    }
    if (rows.length > 5) tables.push(rows);
  }
  return tables;
}

function extractByHeaders(rows, tickerColHint, nameColHint, cikColHint = null, suffix = "") {
  const header = rows[0].map((h) => h.toLowerCase());
  const findCol = (hints) => header.findIndex((h) => hints.some((k) => h.includes(k)));
  const tIdx = findCol(tickerColHint);
  const nIdx = findCol(nameColHint);
  const cIdx = cikColHint ? findCol(cikColHint) : -1;
  if (tIdx === -1 || nIdx === -1) return [];

  const out = [];
  for (let i = 1; i < rows.length; i += 1) {
    const r = rows[i];
    if (r.length <= Math.max(tIdx, nIdx)) continue;
    const ticker = normalizeTicker(r[tIdx], suffix);
    const name = cleanCompanyName(r[nIdx]);
    if (!ticker || !name) continue;
    let cik = null;
    if (cIdx !== -1 && r[cIdx]) {
      const digits = r[cIdx].replace(/\D/g, "");
      if (digits) cik = digits.padStart(10, "0");
    }
    out.push({ ticker, name, cik });
  }
  return out;
}

async function fetchSecCompanyTickers() {
  const txt = await fetchText("https://www.sec.gov/files/company_tickers.json", {
    "User-Agent": SEC_UA,
    Accept: "application/json",
  });
  const data = JSON.parse(txt);
  const tickerToCik = new Map();
  const nameToCik = new Map();
  for (const row of Object.values(data || {})) {
    const t = String(row?.ticker || "").trim().toUpperCase();
    const cikNum = row?.cik_str;
    const title = cleanCompanyName(row?.title || "");
    if (cikNum == null) continue;
    const cik = String(cikNum).padStart(10, "0");
    if (t) {
      tickerToCik.set(t, cik);
      tickerToCik.set(t.replace(/-/g, "."), cik);
    }
    if (title) nameToCik.set(title.toLowerCase(), cik);
  }
  return { tickerToCik, nameToCik };
}

async function main() {
  const [sp500Html, sp400Html, tsxHtml, secMaps] = await Promise.all([
    fetchText("https://en.wikipedia.org/wiki/List_of_S%26P_500_companies"),
    fetchText("https://en.wikipedia.org/wiki/List_of_S%26P_400_companies"),
    fetchText("https://en.wikipedia.org/wiki/S%26P/TSX_Composite_Index"),
    fetchSecCompanyTickers(),
  ]);

  const sp500Tables = parseHtmlTables(sp500Html);
  const sp400Tables = parseHtmlTables(sp400Html);
  const tsxTables = parseHtmlTables(tsxHtml);

  let sp500 = [];
  for (const tbl of sp500Tables) {
    const rows = extractByHeaders(tbl, ["symbol"], ["security", "company"], ["cik"]);
    if (rows.length > 400) { sp500 = rows; break; }
  }

  let sp400 = [];
  for (const tbl of sp400Tables) {
    const rows = extractByHeaders(tbl, ["symbol", "ticker"], ["company", "security"], ["cik"]);
    if (rows.length > 300) { sp400 = rows; break; }
  }

  let tsx = [];
  for (const tbl of tsxTables) {
    const rows = extractByHeaders(tbl, ["ticker", "symbol"], ["company", "name"], null, ".TO");
    if (rows.length > 150) { tsx = rows; break; }
  }

  const byTicker = new Map();
  const addItems = (list, indexName) => {
    for (const item of list) {
      const existing = byTicker.get(item.ticker);
      const secKey = item.ticker.replace(/\.TO$/, "");
      const cik =
        item.cik ||
        (!item.ticker.endsWith(".TO")
          ? secMaps.tickerToCik.get(secKey) || secMaps.nameToCik.get(item.name.toLowerCase()) || null
          : null);
      if (existing) {
        if (!existing.cik && cik) existing.cik = cik;
        continue;
      }
      byTicker.set(item.ticker, {
        ticker: item.ticker,
        index: indexName,
        name: item.name,
        cik,
        aliases: deriveAliases(item.ticker, item.name, cik),
        is_tech_vendor: TECH_VENDORS.has(item.ticker) || TECH_VENDORS.has(secKey),
      });
    }
  };

  addItems(sp500, "SP500");
  addItems(sp400, "SP400");
  addItems(tsx, "TSX");

  const sorted = [...byTicker.values()].sort((a, b) => a.ticker.localeCompare(b.ticker));
  fs.writeFileSync(OUT_PATH, JSON.stringify(sorted, null, 2) + "\n", "utf-8");

  const counts = { SP500: 0, SP400: 0, TSX: 0 };
  let withCik = 0;
  let techCount = 0;
  for (const row of sorted) {
    counts[row.index] = (counts[row.index] || 0) + 1;
    if (row.cik) withCik += 1;
    if (row.is_tech_vendor) techCount += 1;
  }
  console.log(
    JSON.stringify({
      ok: true,
      out: OUT_PATH,
      total: sorted.length,
      counts,
      with_cik: withCik,
      tech_vendors: techCount,
    })
  );
}

main().catch((err) => {
  console.error("BUILD_UNIVERSE_FAILED:", err);
  process.exit(1);
});
