import { buildBriefDigest, resolveBriefWithFallback } from "./brief.js";
import {
  buildEquitySignalsRollup,
  getEquityMeta,
  getUniverseSummary,
  matchThreatToEquities,
} from "./equity_matcher.js";

const USER_AGENT = "GlobalCyberWatchtower/1.0 (+https://global-cyber-watchtower.engpierre.workers.dev)";
const SEC_USER_AGENT = "GlobalCyberWatchtower/1.0 (admin@globalcyberwatchtower.org)";
const FEED_TIMEOUT_MS = 15000;

export const COUNTRY_CENTROIDS = {
  US: ["United States", 39.8283, -98.5795],
  CA: ["Canada", 56.1304, -106.3468],
  GB: ["United Kingdom", 55.3781, -3.436],
  UK: ["United Kingdom", 55.3781, -3.436],
  DE: ["Germany", 51.1657, 10.4515],
  FR: ["France", 46.2276, 2.2137],
  NL: ["Netherlands", 52.1326, 5.2913],
  IT: ["Italy", 41.8719, 12.5674],
  ES: ["Spain", 40.4637, -3.7492],
  CH: ["Switzerland", 46.8182, 8.2275],
  SE: ["Sweden", 60.1282, 18.6435],
  PL: ["Poland", 51.9194, 19.1451],
  RU: ["Russia", 61.524, 105.3188],
  CN: ["China", 35.8617, 104.1954],
  JP: ["Japan", 36.2048, 138.2529],
  KR: ["South Korea", 35.9078, 127.7669],
  IN: ["India", 20.5937, 78.9629],
  AU: ["Australia", -25.2744, 133.7751],
  BR: ["Brazil", -14.235, -51.9253],
  MX: ["Mexico", 23.6345, -102.5528],
  SG: ["Singapore", 1.3521, 103.8198],
  IL: ["Israel", 31.0461, 34.8516],
  AE: ["UAE", 23.4241, 53.8478],
  ZA: ["South Africa", -30.5595, 22.9375],
  TR: ["Turkey", 38.9637, 35.2433],
  UA: ["Ukraine", 48.3794, 31.1656],
  TW: ["Taiwan", 23.6978, 120.9605],
  HK: ["Hong Kong", 22.3193, 114.1694],
  ID: ["Indonesia", -0.7893, 113.9213],
  TH: ["Thailand", 15.87, 100.9925],
  VN: ["Vietnam", 14.0583, 108.2772],
  CL: ["Chile", -35.6751, -71.543],
  CO: ["Colombia", 4.5709, -74.2973],
  AR: ["Argentina", -38.4161, -63.6167],
  BE: ["Belgium", 50.5039, 4.4699],
  AT: ["Austria", 47.5162, 14.5501],
  NO: ["Norway", 60.472, 8.4689],
  FI: ["Finland", 61.9241, 25.7482],
  DK: ["Denmark", 56.2639, 9.5018],
  IE: ["Ireland", 53.1424, -7.6921],
  PT: ["Portugal", 39.3999, -8.2245],
  RO: ["Romania", 45.9432, 24.9668],
  CZ: ["Czechia", 49.8175, 15.473],
  SA: ["Saudi Arabia", 23.8859, 45.0792],
  MY: ["Malaysia", 4.2105, 101.9758],
  PH: ["Philippines", 12.8797, 121.774],
  NZ: ["New Zealand", -40.9006, 174.886],
};

const VENDOR_CENTROIDS = {
  microsoft: ["US", 47.64, -122.13],
  cisco: ["US", 37.41, -121.95],
  fortinet: ["US", 37.39, -122.04],
  "palo alto": ["US", 37.38, -121.98],
  vmware: ["US", 37.4, -122.14],
  broadcom: ["US", 37.4, -122.14],
  apple: ["US", 37.33, -122.01],
  google: ["US", 37.42, -122.08],
  adobe: ["US", 37.33, -121.89],
  oracle: ["US", 30.24, -97.72],
  ivanti: ["US", 40.56, -111.89],
  citrix: ["US", 26.14, -80.14],
  juniper: ["US", 37.4, -122.03],
  atlassian: ["AU", -33.87, 151.21],
  sap: ["DE", 49.29, 8.64],
  siemens: ["DE", 48.14, 11.58],
  schneider: ["FR", 48.89, 2.24],
  checkpoint: ["IL", 32.07, 34.79],
  "check point": ["IL", 32.07, 34.79],
  "trend micro": ["JP", 35.68, 139.7],
  sony: ["JP", 35.63, 139.74],
  samsung: ["KR", 37.26, 127.03],
  huawei: ["CN", 22.65, 114.06],
  "d-link": ["TW", 25.06, 121.58],
  asus: ["TW", 25.13, 121.47],
  synology: ["TW", 25.01, 121.47],
  qnap: ["TW", 25.06, 121.64],
  mikrotik: ["LV", 56.95, 24.11],
  gitlab: ["US", 37.77, -122.42],
  linux: ["US", 45.52, -122.68],
  mozilla: ["US", 37.77, -122.42],
  veeam: ["US", 40.09, -83.12],
  sonicwall: ["US", 37.43, -121.91],
};

const SUPPLIER_ALIASES = {
  microsoft: ["microsoft", "Microsoft"],
  "microsoft corporation": ["microsoft", "Microsoft"],
  windows: ["microsoft", "Microsoft"],
  azure: ["microsoft", "Microsoft"],
  exchange: ["microsoft", "Microsoft"],
  "pan-os": ["palo-alto-networks", "Palo Alto Networks"],
  "palo alto": ["palo-alto-networks", "Palo Alto Networks"],
  "palo alto networks": ["palo-alto-networks", "Palo Alto Networks"],
  fortios: ["fortinet", "Fortinet"],
  fortigate: ["fortinet", "Fortinet"],
  fortianalyzer: ["fortinet", "Fortinet"],
  fortimanager: ["fortinet", "Fortinet"],
  fortinet: ["fortinet", "Fortinet"],
  cisco: ["cisco", "Cisco"],
  "cisco systems": ["cisco", "Cisco"],
  citrix: ["citrix", "Citrix"],
  "citrix systems": ["citrix", "Citrix"],
  vmware: ["vmware", "VMware"],
  esxi: ["vmware", "VMware"],
  ivanti: ["ivanti", "Ivanti"],
  apache: ["apache", "Apache"],
  "apache software foundation": ["apache", "Apache"],
  apple: ["apple", "Apple"],
  google: ["google", "Google"],
  android: ["google", "Google"],
  oracle: ["oracle", "Oracle"],
  adobe: ["adobe", "Adobe"],
  juniper: ["juniper-networks", "Juniper Networks"],
  "juniper networks": ["juniper-networks", "Juniper Networks"],
  siemens: ["siemens", "Siemens"],
  schneider: ["schneider-electric", "Schneider Electric"],
  "schneider electric": ["schneider-electric", "Schneider Electric"],
  rockwell: ["rockwell-automation", "Rockwell Automation"],
  "rockwell automation": ["rockwell-automation", "Rockwell Automation"],
  hitachi: ["hitachi", "Hitachi"],
  dell: ["dell", "Dell"],
  "red hat": ["red-hat", "Red Hat"],
  qualcomm: ["qualcomm", "Qualcomm"],
  teamviewer: ["teamviewer", "TeamViewer"],
  veeam: ["veeam", "Veeam"],
  synology: ["synology", "Synology"],
  qnap: ["qnap", "QNAP"],
  sonicwall: ["sonicwall", "SonicWall"],
  atlassian: ["atlassian", "Atlassian"],
  nvidia: ["nvidia", "NVIDIA"],
  mozilla: ["mozilla", "Mozilla"],
  linux: ["linux", "Linux"],
  crowdstrike: ["crowdstrike", "CrowdStrike"],
  okta: ["okta", "Okta"],
  servicenow: ["servicenow", "ServiceNow"],
  cloudflare: ["cloudflare", "Cloudflare"],
  github: ["github", "GitHub"],
  gitlab: ["gitlab", "GitLab"],
  broadcom: ["broadcom", "Broadcom"],
  "check point": ["check-point", "Check Point"],
};

const SLUG_TO_LABEL = Object.fromEntries(Object.values(SUPPLIER_ALIASES));
const SKIP_SUPPLIER_SLUGS = new Set(["unknown", "open-source", "canadian-cyber-centre", "ics-vendor"]);
const ADVISORY_ECOSYSTEMS = new Set(["npm", "pip", "maven", "go", "nuget", "rubygems", "composer", "rust", "pub", "swift"]);
const CVE_RE = /\bCVE-\d{4}-\d{4,19}\b/gi;
const LEGAL_SUFFIX_RE = /(?:,?\s+\b(?:inc|corp|corporation|ltd|llc|plc|gmbh|co)\.?\s*)+$/i;

const TARGETED_CATS = new Set(["RANSOMWARE", "SEC_8K", "TSX_WIRE", "CYBER_PRESS", "CCCS"]);
const ADVISORY_CATS = new Set(["KEV", "ICS", "CRITICAL_CVE", "ADVISORY", "BOTNET_C2"]);
const REGION_DEFS = [
  ["global", "Global", null],
  ["canada", "Canada", new Set(["CA"])],
  ["north_america", "North America", new Set(["CA", "US", "MX"])],
  [
    "europe",
    "Europe",
    new Set([
      "GB", "UK", "DE", "FR", "NL", "IT", "ES", "CH", "SE", "PL", "RU", "UA",
      "BE", "AT", "NO", "FI", "DK", "IE", "PT", "RO", "CZ", "LV", "GR", "HU",
      "BG", "HR", "SK", "SI", "LT", "EE", "LU",
    ]),
  ],
  [
    "asia_pacific",
    "Asia-Pacific",
    new Set([
      "JP", "KR", "CN", "IN", "AU", "NZ", "SG", "TW", "HK", "ID", "TH", "VN",
      "MY", "PH", "PK", "BD",
    ]),
  ],
];

function fnvHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function unescapeHtml(str) {
  if (!str) return "";
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function cleanSentence(text, maxLen = 260) {
  const txt = String(text || "").replace(/\s+/g, " ").trim();
  if (txt.length <= maxLen) return txt;
  const cut = txt.slice(0, maxLen).replace(/\s+\S*$/, "").replace(/[,;:\s]+$/, "");
  return `${cut || txt.slice(0, maxLen)}...`;
}

function plainRiskNote(text) {
  const low = String(text || "").toLowerCase();
  if (low.includes("server-side request forgery") || low.includes("ssrf")) {
    return "An attacker can trick the system into making unauthorized internal network requests, potentially exposing internal services.";
  }
  if (low.includes("authorization bypass") || low.includes("improper access control") || low.includes("incorrect authorization")) {
    return "An attacker may bypass permission checks to access restricted functions or data.";
  }
  if (low.includes("command injection") || low.includes("os command") || low.includes("remote code execution")) {
    return "An attacker could run unauthorized system commands on affected hosts.";
  }
  if (low.includes("buffer overflow") || low.includes("use-after-free") || low.includes("sandbox escape")) {
    return "Memory corruption or sandbox escape could allow crashes or unauthorized code execution.";
  }
  if (low.includes("cross-site scripting") || low.includes("xss")) {
    return "Malicious scripts could be injected into user sessions.";
  }
  if (low.includes("directory traversal") || low.includes("path traversal")) {
    return "Attackers could read or write files outside intended directories.";
  }
  return "";
}

function resolveGeo(countryCode, textHint = "") {
  const cc = String(countryCode || "").trim().toUpperCase();
  if (cc && COUNTRY_CENTROIDS[cc]) {
    const [name, lat, lon] = COUNTRY_CENTROIDS[cc];
    return [cc === "UK" ? "GB" : cc, name, lat, lon];
  }
  const low = String(textHint || "").toLowerCase();
  for (const [vendor, [vCc, lat, lon]] of Object.entries(VENDOR_CENTROIDS)) {
    if (low.includes(vendor)) {
      const cname = COUNTRY_CENTROIDS[vCc]?.[0] || vCc;
      return [vCc, cname, lat, lon];
    }
  }
  return ["US", "United States", 38.9072, -77.0369];
}

function stripOrgNoise(raw) {
  let txt = String(raw || "").trim().replace(/^www\./i, "");
  txt = txt.replace(/\s*\([^)]{1,12}\)\s*$/, "").trim();
  txt = txt.replace(LEGAL_SUFFIX_RE, "").replace(/^[ ,.-]+|[ ,.-]+$/g, "");
  return txt.replace(/\s+/g, " ");
}

function canonicalSlug(raw) {
  return stripOrgNoise(raw)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function canonicalSupplier(raw) {
  const cleaned = stripOrgNoise(raw);
  if (!cleaned) return null;
  const low = cleaned.toLowerCase();
  if (SUPPLIER_ALIASES[low]) return SUPPLIER_ALIASES[low];
  const slug = low.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  if (!slug || SKIP_SUPPLIER_SLUGS.has(slug)) return null;
  if (SUPPLIER_ALIASES[slug]) return SUPPLIER_ALIASES[slug];
  return [slug, cleaned];
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchSupplierAliasesInText(text) {
  if (!text) return [];
  const found = [];
  const seen = new Set();
  for (const [alias, [slug, label]] of Object.entries(SUPPLIER_ALIASES)) {
    if (alias.length <= 3) continue;
    const re = new RegExp(`\\b${escapeRegExp(alias)}\\b`, "i");
    if (re.test(text) && !seen.has(slug)) {
      seen.add(slug);
      found.push([slug, label]);
    }
  }
  return found;
}

function attachEntities(items) {
  const labelMap = { ...SLUG_TO_LABEL };
  for (const it of items) {
    const cat = String(it.category || "");
    const title = String(it.title || "");
    const summary = String(it.summary || "");
    const vendor = String(it.vendor || "");
    const product = String(it.product || "");
    const entities = { cves: [], suppliers: [], companies: [], actors: [] };

    const add = (bucket, key, label) => {
      if (!key) return;
      if (!entities[bucket].includes(key)) entities[bucket].push(key);
      if (label && !labelMap[key]) labelMap[key] = label;
    };

    const cveBlob = `${it.cve || ""} ${title} ${summary}`;
    for (const m of cveBlob.match(CVE_RE) || []) {
      const up = m.toUpperCase();
      add("cves", up, up);
    }

    if (cat === "KEV") {
      const sup = canonicalSupplier(vendor);
      if (sup) add("suppliers", sup[0], sup[1]);
    } else if (cat === "ICS") {
      const matched = matchSupplierAliasesInText(`${vendor} ${product}`);
      if (matched.length) {
        for (const [slug, lbl] of matched) add("suppliers", slug, lbl);
      } else {
        const sup = canonicalSupplier(vendor);
        if (sup) add("suppliers", sup[0], sup[1]);
      }
    } else if (cat === "ADVISORY" || cat === "CRITICAL_CVE") {
      if (product && !product.toUpperCase().startsWith("CVE-") && !product.includes(" ") && product.length <= 40) {
        const sup = canonicalSupplier(product);
        if (sup) add("suppliers", sup[0], sup[1]);
      }
      if (ADVISORY_ECOSYSTEMS.has(vendor.trim().toLowerCase())) {
        const sup = canonicalSupplier(vendor);
        if (sup) add("suppliers", sup[0], sup[1]);
      }
      for (const [slug, lbl] of matchSupplierAliasesInText(`${title} ${summary}`)) {
        add("suppliers", slug, lbl);
      }
    } else if (cat === "CCCS" || cat === "CYBER_PRESS" || cat === "TSX_WIRE") {
      for (const [slug, lbl] of matchSupplierAliasesInText(title)) {
        add("suppliers", slug, lbl);
      }
    }

    if (cat === "RANSOMWARE") {
      const cslug = canonicalSlug(vendor);
      if (cslug && cslug !== "unknown-victim") {
        add("companies", cslug, stripOrgNoise(vendor) || vendor);
      }
      const aslug = canonicalSlug(product);
      if (aslug && aslug !== "unknown") {
        add("actors", aslug, product.trim());
      }
    } else if (cat === "SEC_8K" || cat === "TSX_WIRE") {
      const cslug = canonicalSlug(vendor);
      if (cslug && cslug !== "public-company" && cslug !== "tsx-issuer") {
        add("companies", cslug, stripOrgNoise(vendor) || vendor);
      }
    } else if (cat === "BOTNET_C2") {
      const aslug = canonicalSlug(vendor);
      if (aslug && aslug !== "botnet-c2") {
        add("actors", aslug, vendor.trim());
      }
    }

    it.entities = entities;
  }
  return labelMap;
}

async function fetchJson(url, headers = {}, timeoutMs = FEED_TIMEOUT_MS) {
  const resp = await fetch(url, {
    headers: { "User-Agent": USER_AGENT, Accept: "application/json", ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${url}`);
  return resp.json();
}

async function fetchText(url, timeoutMs = FEED_TIMEOUT_MS) {
  const resp = await fetch(url, {
    headers: { "User-Agent": USER_AGENT },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${url}`);
  return resp.text();
}

function extractXmlTag(block, tagName) {
  const re = new RegExp(`<${tagName}[^>]*>([\\s\\S]*?)<\\/${tagName}>`, "i");
  const m = block.match(re);
  if (!m) return "";
  return m[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i, "$1").trim();
}

async function fetchCccsAlerts(limit = 30) {
  const url = "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en";
  const xml = await fetchText(url);
  const entryMatches = xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  const items = [];
  for (const entry of entryMatches.slice(0, limit)) {
    const entryId = extractXmlTag(entry, "id");
    const title = unescapeHtml(extractXmlTag(entry, "title"));
    const updated = extractXmlTag(entry, "updated").slice(0, 19);
    const linkMatch = entry.match(/<link\b[^>]*href=["']([^"']+)["']/i);
    const link = linkMatch ? unescapeHtml(linkMatch[1]) : "https://www.cyber.gc.ca/en/alerts-advisories";
    const rawSum = extractXmlTag(entry, "summary") || extractXmlTag(entry, "content");
    const summary = unescapeHtml(rawSum.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim().slice(0, 360);
    const isAlert = title.toLowerCase().includes("alert") || (entryId.includes("AL") && !entryId.includes("AV")) || title.toLowerCase().includes("critical");
    const cves = `${title} ${summary}`.match(CVE_RE) || [];
    const primaryCve = cves.length ? cves[0].toUpperCase() : "";
    items.push({
      id: `CCCS-${fnvHash(entryId || title) % 1000000}`,
      title,
      category: "CCCS",
      source: "CCCS (Canada)",
      status: "CONFIRMED",
      severity: isAlert ? "CRITICAL" : "HIGH",
      vendor: "Canadian Cyber Centre",
      product: primaryCve || "Gov / Critical Infra Advisory",
      affected_label: primaryCve ? `Canadian Systems / ${primaryCve}` : "Canadian Government & Critical Infrastructure",
      sector: "Canadian Cyber Centre",
      cve: primaryCve,
      country_code: "CA",
      country_name: "Canada",
      lat: 45.4215,
      lon: -75.6972,
      published_at: updated,
      summary: cleanSentence(summary || title, 280),
      action: "Review the official CCCS advisory and apply vendor patches or mitigations across Canadian systems.",
      url: link,
    });
  }
  return items;
}

async function fetchCisaKev(limit = 45) {
  const data = await fetchJson("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
  const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  vulns.sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")));
  return vulns.slice(0, limit).map((v) => {
    const vendor = String(v.vendorProject || "Unknown");
    const product = String(v.product || "");
    const cve = String(v.cveID || "");
    const [cc, cname, lat, lon] = resolveGeo(null, `${vendor} ${product}`);
    const ransom = String(v.knownRansomwareCampaignUse || "Unknown");
    return {
      id: `KEV-${cve}`,
      title: `${vendor} ${product} — ${v.vulnerabilityName || ""} (${cve})`.replace(/^[\s—]+|[\s—]+$/g, ""),
      category: "KEV",
      source: "CISA KEV",
      status: "CONFIRMED",
      severity: ransom.toLowerCase() === "known" ? "CRITICAL" : "HIGH",
      vendor,
      product,
      affected_label: `${vendor} — ${product}`.replace(/^[\s—]+|[\s—]+$/g, ""),
      sector: "Enterprise / Infrastructure",
      cve,
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: String(v.dateAdded || ""),
      summary: cleanSentence(`${v.shortDescription || ""} Confirmed as actively exploited in the wild.`, 300),
      action: `${v.requiredAction || "Apply vendor mitigations"} (CISA due date: ${v.dueDate || "ASAP"}).`,
      url: `https://nvd.nist.gov/vuln/detail/${cve}`,
    };
  });
}

function parseRssItems(xml, maxItems = 60) {
  const itemMatches = xml.match(/<item\b[\s\S]*?<\/item>/gi) || [];
  const parsed = [];
  for (const raw of itemMatches.slice(0, maxItems)) {
    const title = unescapeHtml(extractXmlTag(raw, "title")).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    const link = unescapeHtml(extractXmlTag(raw, "link") || extractXmlTag(raw, "guid")).trim();
    const pubRaw = extractXmlTag(raw, "pubDate") || extractXmlTag(raw, "dc:date");
    let pubIso = "";
    if (pubRaw) {
      const ms = Date.parse(pubRaw);
      if (!Number.isNaN(ms)) pubIso = new Date(ms).toISOString().slice(0, 19);
    }
    const rawDesc = extractXmlTag(raw, "description") || extractXmlTag(raw, "content:encoded");
    const description = unescapeHtml(rawDesc.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
    const cats = [...raw.matchAll(/<category[^>]*>([\s\S]*?)<\/category>/gi)].map((m) =>
      unescapeHtml(m[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i, "$1")).trim()
    );
    parsed.push({ title, link, pubIso, description, cats });
  }
  return parsed;
}

async function fetchCisaIcs(limit = 20) {
  const xml = await fetchText("https://www.cisa.gov/cybersecurity-advisories/all.xml");
  const allRss = parseRssItems(xml, 160);
  const icsItems = allRss.filter((it) => {
    const hay = `${it.title} ${it.link} ${it.cats.join(" ")}`.toUpperCase();
    return hay.includes("ICSA-") || hay.includes("ICSMA-") || hay.includes("ICS-");
  });
  return icsItems.slice(0, limit).map((it) => {
    const title = it.title || "ICS Advisory";
    const idMatch = `${it.link} ${title}`.toUpperCase().match(/\bICS(?:MA|A)?-\d{2,4}-\d{1,4}-\d+\b/);
    const advId = idMatch ? idMatch[0] : String(fnvHash(it.link || title) % 1000000);
    const cveMatch = `${title} ${it.description}`.match(CVE_RE) || [];
    const cve = cveMatch.length ? cveMatch[0].toUpperCase() : "";
    const [cc, cname, lat, lon] = resolveGeo(null, `${title} ${it.description}`);
    return {
      id: `ICS-${advId}`,
      title: `[ICS/OT] ${title}${cve && !title.includes(cve) ? ` (${cve})` : ""}`,
      category: "ICS",
      source: "CISA ICS/OT",
      status: "CONFIRMED",
      severity: it.description.toLowerCase().includes("critical") ? "CRITICAL" : "HIGH",
      vendor: title.split(/\s+/)[0] || "ICS Vendor",
      product: title,
      affected_label: `OT/ICS — ${cleanSentence(title, 90)}`,
      sector: "Energy / Industrial OT",
      cve,
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: it.pubIso,
      summary: cleanSentence(it.description || `Official CISA Industrial Control Systems (ICS/OT) advisory: ${title}.`, 280),
      action: `Check if ${title} OT/SCADA equipment is deployed and apply vendor network segmentation or firmware updates.`,
      url: it.link || "https://www.cisa.gov/news-events/cybersecurity-advisories",
    };
  });
}

const ACTIVE_801_RE = /(?:identified|detected|discovered|experienced)\s+(?:a\s+|an\s+)?(?:cybersecurity|cyber|ransomware|security)\s+(?:incident|attack|event|intrusion|breach)|suspicious\s+activity\s+in\s+(?:its|our)\s+(?:technology|it|network)|took\s+[\w\s,-]*\bsystems\s+offline|unauthorized\s+access\s+to\s+(?:its|our|certain)/i;
const BOILERPLATE_801_RE = /\b(?:senior\s+notes|debt\s+offering|underwriting\s+agreement|indenture|supplemental\s+prospectus|clinical\s+trial|forward-looking\s+statements?)\b/i;
const PLAN_BLACKOUT_8K_RE = /\b(?:item\s+5\.04|regulation\s+btr|temporary\s+suspension\s+of\s+trading\s+under\s+registrant(?:'s)?\s+employee\s+benefit\s+plans?)\b/i;

function stripSecHtmlToItemBlock(rawHtml) {
  const txt = unescapeHtml(
    String(rawHtml || "")
      .slice(0, 140000)
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&#8203;|\u200b|&nbsp;|&#160;/gi, " ")
      .replace(/&#8217;|&rsquo;/gi, "'")
      .replace(/&#8220;|&#8221;|&ldquo;|&rdquo;/gi, '"')
  )
    .replace(/\s+/g, " ")
    .replace(/\s+([,.;:])/g, "$1")
    .trim();
  const m = txt.match(/Item\s+(?:1\.05|8\.01)[\s\S]{0,4000}/i);
  const block = (m ? m[0] : txt.slice(0, 3500))
    .replace(/\s*Cautionary Statement Regarding Forward-Looking Statements[\s\S]*/i, "")
    .trim();
  return block;
}

function summarize8kBody(blockText, fallbackSummary) {
  const cleaned = String(blockText || "")
    .replace(/^Item\s+(?:1\.05|8\.01)\.?\s*Material Cybersecurity Incidents\.?\s*/i, "")
    .replace(/^(?:Nature, Scope, and Timing of the Incident|Material Impact or Reasonably Likely Material Impact)\s*/i, "")
    .trim();
  if (!cleaned) return fallbackSummary;
  const sents = cleaned
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 35 && !/^(?:On November|Forward-looking statements|This Current Report)/i.test(s) || /\b(?:unauthorized|incident|unavailable|fulfill|material|core operating|customer funds|offline)\b/i.test(s));
  const picked = [];
  for (const s of sents) {
    if (picked.length === 0) picked.push(s);
    else if (picked.length === 1 && /\b(?:unavailable|fulfill|material|core operating|operations were not|customer funds|containment)\b/i.test(s)) {
      picked.push(s);
      break;
    }
  }
  if (!picked.length && sents.length) picked.push(sents[0]);
  return cleanSentence(picked.join(" "), 380) || fallbackSummary;
}

async function fetchSec8kBodyText(docUrl) {
  try {
    const resp = await fetch(docUrl, {
      headers: { "User-Agent": SEC_USER_AGENT, Accept: "text/html,application/xhtml+xml,*/*" },
      signal: AbortSignal.timeout(10000),
    });
    if (!resp.ok) return "";
    const html = await resp.text();
    return stripSecHtmlToItemBlock(html);
  } catch {
    return "";
  }
}

async function fetchSec8kCyber(limit = 20) {
  const now = new Date();
  const startDt = new Date(now.getTime() - 14 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const endDt = now.toISOString().slice(0, 10);
  const urls = [
    ["Item 1.05", `https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K&dateRange=custom&startdt=${startDt}&enddt=${endDt}`],
    ["Item 8.01", `https://efts.sec.gov/LATEST/search-index?q=%22Item%208.01%22%20(%22identified%20a%20cybersecurity%22%20OR%20%22detected%20suspicious%20activity%22%20OR%20%22ransomware%20incident%22%20OR%20%22took%20systems%20offline%22)&forms=8-K&dateRange=custom&startdt=${startDt}&enddt=${endDt}`],
  ];
  const results = await Promise.allSettled(
    urls.map(async ([itemTag, url]) => {
      const data = await fetchJson(url, { "User-Agent": SEC_USER_AGENT });
      const hits = Array.isArray(data?.hits?.hits) ? data.hits.hits : [];
      return hits.map((h) => ({ itemTag, hit: h }));
    })
  );
  const combined = [];
  const seenAdsh = new Set();
  for (const res of results) {
    if (res.status !== "fulfilled") continue;
    for (const entry of res.value) {
      const src = entry.hit?._source || {};
      const fdate = String(src.file_date || "").slice(0, 10);
      if (!fdate || fdate < startDt) continue;

      const secItems = Array.isArray(src.items) ? src.items.map(String) : [];
      const is105 = secItems.includes("1.05") || entry.itemTag === "Item 1.05";
      const is504 = secItems.includes("5.04");
      if (is504 && !is105) continue;
      if (!is105) {
        const snippet = [
          ...(src.display_names || []),
          src.file_description,
          src.item_desc,
          ...Object.values(entry.hit?.highlight || {}).flat(),
        ].filter(Boolean).join(" ");
        if (PLAN_BLACKOUT_8K_RE.test(snippet) || BOILERPLATE_801_RE.test(snippet) || !ACTIVE_801_RE.test(snippet)) continue;
      }

      const adsh = String(src.adsh || "");
      if (adsh && seenAdsh.has(adsh)) continue;
      if (adsh) seenAdsh.add(adsh);
      combined.push(entry);
    }
  }
  if (!combined.length && results.every((r) => r.status === "rejected")) {
    throw new Error(results[0].reason?.message || "SEC EDGAR unavailable");
  }
  combined.sort((a, b) =>
    String(b.hit?._source?.file_date || "").localeCompare(String(a.hit?._source?.file_date || ""))
  );

  const items = combined.slice(0, limit).map(({ itemTag, hit }) => {
    const src = hit?._source || {};
    const names = src.display_names || [];
    const comp = names.length ? String(names[0]) : "Public Company";
    const compClean = comp.replace(/\s*\(CIK\s+\d+\)/g, "").replace(/\s*\([^)]{1,12}\)\s*$/g, "").trim();
    const fdate = String(src.file_date || "").slice(0, 10);
    const stCode = src.biz_states?.[0] ? String(src.biz_states[0]) : "US";
    const adsh = String(src.adsh || "");
    const hitId = String(hit?._id || "");
    const fname = hitId.includes(":") ? hitId.split(":", 2)[1] : "";
    const cikRaw = src.ciks?.[0];
    const cikDigits = cikRaw ? String(cikRaw).replace(/\D/g, "") : "";
    const cikPadded = cikDigits ? cikDigits.padStart(10, "0") : "";
    const cikNum = cikDigits ? String(parseInt(cikDigits, 10)) : "";
    const secUrl =
      cikNum && adsh && fname
        ? `https://www.sec.gov/Archives/edgar/data/${cikNum}/${adsh.replace(/-/g, "")}/${fname}`
        : cikNum && adsh
        ? `https://www.sec.gov/Archives/edgar/data/${cikNum}/${adsh.replace(/-/g, "")}`
        : "https://www.sec.gov/edgar/searchedgar/companysearch";
    return {
      id: `SEC8K-${adsh || fnvHash(compClean + fdate)}`,
      cik: cikPadded,
      _hasDocFile: Boolean(cikNum && adsh && fname),
      title: `${compClean} — SEC 8-K ${itemTag} Cyber Incident Disclosure`,
      category: "SEC_8K",
      source: "SEC EDGAR 8-K",
      status: "CONFIRMED",
      severity: itemTag === "Item 1.05" ? "CRITICAL" : "HIGH",
      vendor: compClean,
      product: `${itemTag} Material Cyber Filing`,
      affected_label: `${compClean} (${stCode}) — Public Filing`,
      sector: "Public Company / Disclosure",
      cve: "",
      country_code: "US",
      country_name: `United States (${stCode})`,
      lat: 38.9072,
      lon: -77.0369,
      published_at: fdate,
      disclosed_at: fdate,
      first_seen: fdate ? `${fdate}T00:00:00.000Z` : "",
      summary: `${compClean} filed an official SEC Form 8-K (${itemTag}) disclosing a material cybersecurity incident on ${fdate}.`,
      action: `Review whether ${compClean} is a vendor or equity exposure and inspect the Form 8-K (${itemTag}) filing for impact scope.`,
      url: secUrl,
    };
  });

  // Fetch full Item 1.05/8.01 body text only for universe-matched filings (bounded <= 6 fetches)
  const universeHits = items.filter((it) => it._hasDocFile && matchThreatToEquities(it).tickers.length > 0).slice(0, 6);
  if (universeHits.length) {
    await Promise.allSettled(
      universeHits.map(async (it) => {
        const body = await fetchSec8kBodyText(it.url);
        if (body) {
          if (!/Item\s+1\.05/i.test(body) && PLAN_BLACKOUT_8K_RE.test(body)) {
            it._drop = true;
            return;
          }
          it.body_text = body;
          it.summary = summarize8kBody(body, it.summary);
        }
      })
    );
  }
  const kept = items.filter((it) => !it._drop);
  for (const it of kept) delete it._hasDocFile;
  return kept;
}

const RW_PRO_BASE = "https://api-pro.ransomware.live";
const RW_PRO_UA = "GlobalCyberWatchtower/1.0 (+internal-osint)";
const RW_UNRELIABLE_GROUPS = new Set(["abyss-data", "fake", "test"]);
const RW_TRACKED_SUPPLIERS_RE = /\b(microsoft|fortinet|cisco|siemens|google|palo alto|citrix|ivanti|vmware|oracle|okta|snowflake|crowdstrike)\b/i;
const RW_CRIT_INFRA_RE = /\b(defense|defence|military|aerospace|dod|dnd|caf|nato|energy|power grid|electric|utility|utilities|nuclear|pipeline|telecom|telecommunications|carrier|5g|satcom|transport|maritime|port|airport|aviation|rail|scada|plc|hmi|ics|substation|government|federal|ministry|municipality|provincial|tsx|tsxv)\b/i;
const RW_SUPPLY_CHAIN_RE = /\b(manufactur|logistics|freight|supply chain|software|cloud|technology|it services|semiconductor|engineering|healthcare|hospital|financial|bank|insurance)\b/i;

async function fetchRwProJson(path, apiKey, timeoutMs = 12000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(`${RW_PRO_BASE}${path}`, {
      signal: ctrl.signal,
      headers: {
        "X-API-KEY": apiKey,
        "User-Agent": RW_PRO_UA,
        Accept: "application/json",
      },
    });
    if (resp.status === 429 || resp.status === 403) {
      const retryAfter = resp.headers.get("Retry-After") || "";
      const err = new Error(`rw_pro_http_${resp.status}${retryAfter ? `_retry_${retryAfter}` : ""}`);
      err.rateLimited = true;
      throw err;
    }
    if (!resp.ok) throw new Error(`rw_pro_http_${resp.status}`);
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

async function readD1SnapshotCache(env, key) {
  if (!env?.DB) return null;
  try {
    const row = await env.DB.prepare("SELECT payload_json, updated_at FROM snapshots WHERE key = ?").bind(key).first();
    return row?.payload_json ? JSON.parse(row.payload_json) : null;
  } catch {
    return null;
  }
}

async function writeD1SnapshotCache(env, key, payloadObj, nowIso) {
  if (!env?.DB) return;
  try {
    await env.DB.prepare(
      `INSERT INTO snapshots (key, payload_json, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at`
    )
      .bind(key, JSON.stringify(payloadObj), nowIso)
      .run();
  } catch {
    // Non-fatal cache write failure
  }
}

function parseIsoDayMs(raw) {
  const s = String(raw || "").trim().slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return NaN;
  return Date.parse(`${s}T00:00:00Z`);
}

function classifyRansomwareVictimTier(v, cc, hay) {
  const group = String(v.group || v.group_name || "").toLowerCase().trim();
  if (!group || RW_UNRELIABLE_GROUPS.has(group)) return { tier: 3, reason: "unreliable_group" };

  const nowMs = Date.now();
  const discRaw = String(v.discovered || v.published || "").slice(0, 10);
  const atkRaw = String(v.attackdate || "").slice(0, 10);
  const discMs = parseIsoDayMs(discRaw);
  const atkMs = parseIsoDayMs(atkRaw);
  const cutoff30d = nowMs - 30 * 86400000;
  if (Number.isFinite(discMs) && discMs < cutoff30d) return { tier: 3, reason: "stale_discovered" };
  if (Number.isFinite(atkMs) && atkMs < nowMs - 60 * 86400000) return { tier: 3, reason: "stale_attackdate" };

  const isCrit = RW_CRIT_INFRA_RE.test(hay);
  const isSupplier = RW_TRACKED_SUPPLIERS_RE.test(hay);
  const isSupplyChain = RW_SUPPLY_CHAIN_RE.test(hay);

  if (cc === "CA" && (isCrit || isSupplier)) return { tier: 1, reason: "ca_crit" };
  if (cc === "US" && (isCrit || isSupplier)) return { tier: 1, reason: "us_crit_or_supplier" };
  if (cc === "CA") return { tier: 2, reason: "ca_watchlist" };
  if (cc === "US" && isSupplyChain) return { tier: 2, reason: "us_supply_chain" };
  if ((cc === "UK" || cc === "GB" || cc === "AU" || cc === "NZ") && isCrit) return { tier: 2, reason: "fvey_crit" };
  return { tier: 3, reason: "noise_filtered" };
}

function mapRansomwareRecord(v, idx, tierInfo) {
  const victim = String(v.victim || v.post_title || "Unknown Victim");
  const group = String(v.group || v.group_name || "Unknown");
  const [cc, cname, lat, lon] = resolveGeo(v.country, victim);
  const sector = String(v.activity || "Corporate");
  const disc = String(v.discovered || v.published || "").slice(0, 19);
  const atk = String(v.attackdate || "").slice(0, 19);
  const discMs = parseIsoDayMs(disc);
  const atkMs = parseIsoDayMs(atk);
  const claimDelayDays =
    Number.isFinite(discMs) && Number.isFinite(atkMs) && discMs >= atkMs
      ? Math.round((discMs - atkMs) / 86400000)
      : null;

  return {
    id: `RW-${fnvHash(victim + group) % 10000000}`,
    title: `${victim} — Claimed Ransomware Incident (${group})`,
    category: "RANSOMWARE",
    source: "Ransomware.live",
    status: "CLAIMED",
    severity: tierInfo.tier === 1 ? "CRITICAL" : "HIGH",
    vendor: victim,
    product: group,
    affected_label: `${victim} — ${sector}`,
    sector,
    cve: "",
    country_code: cc,
    country_name: cname,
    lat,
    lon,
    published_at: disc,
    attack_date: atk.slice(0, 10) || null,
    discovered_date: disc.slice(0, 10) || null,
    claim_delay_days: claimDelayDays,
    intake_tier: tierInfo.tier,
    summary: cleanSentence(
      String(v.description || `The ransomware group "${group}" publicly listed ${victim} on its leak site, claiming unauthorized access or data exfiltration.`),
      280
    ),
    action: `If ${victim} is in your supply chain, verify vendor status, audit shared credentials/API keys, and monitor for phishing.`,
    url: String(v.post_url || v.permalink || "https://www.ransomware.live/"),
  };
}

async function fetchRansomwareLive(env = null, limit = 50) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cached = await readD1SnapshotCache(env, "rw_pro_victims_cache");
  if (cached && Number.isFinite(cached.fetched_at_ms) && nowMs - cached.fetched_at_ms < 30 * 60 * 1000) {
    return { items: cached.items || [], stats: { ...(cached.stats || {}), from_cache: true } };
  }

  let rawList = null;
  const apiKey = String(env?.RANSOMWARE_LIVE_API_KEY || "").trim();
  if (apiKey) {
    try {
      const data = await fetchRwProJson("/victims/recent", apiKey, 12000);
      rawList = Array.isArray(data?.victims) ? data.victims : (Array.isArray(data) ? data : null);
    } catch {
      if (cached?.items?.length) {
        return { items: cached.items, stats: { ...(cached.stats || {}), from_cache: true, fallback: "cache" } };
      }
    }
  }
  if (!rawList) {
    const pubData = await fetchJson("https://api.ransomware.live/v2/recentvictims");
    rawList = Array.isArray(pubData) ? pubData : [];
  }

  let tier1Kept = 0;
  let tier2Kept = 0;
  let tier3Dropped = 0;
  const kept = [];
  for (let idx = 0; idx < rawList.length; idx++) {
    const v = rawList[idx];
    const victim = String(v.victim || v.post_title || "Unknown Victim");
    const [cc] = resolveGeo(v.country, victim);
    const hay = `${victim} ${v.activity || ""} ${v.description || ""} ${v.website || ""}`;
    const tierInfo = classifyRansomwareVictimTier(v, cc, hay);
    if (tierInfo.tier === 3) {
      tier3Dropped += 1;
      continue;
    }
    if (tierInfo.tier === 1) tier1Kept += 1;
    else tier2Kept += 1;
    kept.push(mapRansomwareRecord(v, idx, tierInfo));
    if (kept.length >= limit) break;
  }

  const stats = {
    raw_fetched: rawList.length,
    tier1_kept: tier1Kept,
    tier2_kept: tier2Kept,
    tier3_dropped: tier3Dropped,
    from_cache: false,
  };
  await writeD1SnapshotCache(env, "rw_pro_victims_cache", { fetched_at_ms: nowMs, items: kept, stats }, nowIso);
  return { items: kept, stats };
}

async function enrichRansomwareGroupsOnCves(env, allItems) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let groupCache = await readD1SnapshotCache(env, "rw_group_cve_cache");
  const apiKey = String(env?.RANSOMWARE_LIVE_API_KEY || "").trim();

  if ((!groupCache || nowMs - Number(groupCache.updated_at_ms || 0) >= 24 * 3600 * 1000) && apiKey) {
    try {
      const groupsResp = await fetchRwProJson("/groups", apiKey, 12000);
      const groupsArr = Array.isArray(groupsResp?.groups) ? groupsResp.groups : (Array.isArray(groupsResp) ? groupsResp : []);
      const topGroups = groupsArr
        .filter((g) => g?.group && !RW_UNRELIABLE_GROUPS.has(String(g.group).toLowerCase()) && Number(g.victims || 0) >= 10)
        .sort((a, b) => Number(b.victims || 0) - Number(a.victims || 0))
        .slice(0, 25);

      const cveToGroups = {};
      for (let i = 0; i < topGroups.length; i += 5) {
        const batch = topGroups.slice(i, i + 5);
        const settled = await Promise.allSettled(
          batch.map((g) => fetchRwProJson(`/group/${encodeURIComponent(String(g.group))}`, apiKey, 10000))
        );
        for (let j = 0; j < settled.length; j++) {
          if (settled[j].status !== "fulfilled") continue;
          const detail = settled[j].value;
          const gName = String(detail?.group || batch[j].group).toLowerCase();
          const vulns = Array.isArray(detail?.vulnerabilities) ? detail.vulnerabilities : [];
          for (const vr of vulns) {
            const cve = String(vr?.CVE || vr?.cve || "").toUpperCase().trim();
            if (!cve.startsWith("CVE-")) continue;
            if (!cveToGroups[cve]) cveToGroups[cve] = [];
            if (!cveToGroups[cve].includes(gName)) cveToGroups[cve].push(gName);
          }
        }
      }
      groupCache = {
        updated_at_ms: nowMs,
        groups_cached: topGroups.length,
        cves_mapped: Object.keys(cveToGroups).length,
        cve_to_groups: cveToGroups,
      };
      await writeD1SnapshotCache(env, "rw_group_cve_cache", groupCache, nowIso);
    } catch {
      // Keep stale groupCache if available
    }
  }

  const cveMap = groupCache?.cve_to_groups || {};
  let matchedItemsCount = 0;
  for (const it of allItems) {
    const cveSet = new Set();
    if (it.cve && String(it.cve).startsWith("CVE-")) cveSet.add(String(it.cve).toUpperCase());
    for (const c of it.entities?.cves || []) {
      cveSet.add(String(c).toUpperCase());
    }
    const groups = new Set();
    for (const c of cveSet) {
      for (const g of cveMap[c] || []) groups.add(g);
    }
    if (groups.size > 0) {
      it.ransomware_groups = [...groups].slice(0, 6);
      matchedItemsCount += 1;
    }
  }

  return {
    groups_cached: Number(groupCache?.groups_cached || 0),
    cves_mapped: Number(groupCache?.cves_mapped || 0),
    matched_items_count: matchedItemsCount,
  };
}

async function fetchFeodoC2(limit = 25) {
  const data = await fetchJson("https://feodotracker.abuse.ch/downloads/ipblocklist.json");
  if (!Array.isArray(data)) return [];
  const online = data.filter((x) => String(x.status || "").toLowerCase() === "online");
  const recent = [...data].sort((a, b) =>
    String(b.last_online || b.first_seen || "").localeCompare(String(a.last_online || a.first_seen || ""))
  );
  const pickedSet = new Set(online);
  const picked = [...online, ...recent.filter((x) => !pickedSet.has(x))].slice(0, limit);
  return picked.map((v) => {
    const ip = String(v.ip_address || "");
    const port = String(v.port || "");
    const malware = String(v.malware || "Botnet C2");
    const st = String(v.status || "unknown").toLowerCase();
    const [cc, cname, lat, lon] = resolveGeo(v.country, "");
    const asName = String(v.as_name || "");
    return {
      id: `C2-${ip}-${port}`,
      title: `${st === "online" ? "Active" : "Tracked"} ${malware} Botnet C2 (${ip}:${port})`,
      category: "BOTNET_C2",
      source: "Abuse.ch Feodo",
      status: "CONFIRMED",
      severity: "HIGH",
      vendor: malware,
      product: asName || ip,
      affected_label: `Network Perimeter / ${malware} C2 (${ip}:${port})`,
      sector: "Network / C2 Infrastructure",
      cve: "",
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: String(v.last_online || v.first_seen || ""),
      summary: `${st === "online" ? "Active" : "Recently observed"} ${malware} command-and-control server at ${ip}:${port} (${asName || "external host"}), used to control infected devices.`,
      action: `Block traffic to/from ${ip}:${port} at your perimeter firewall and check SIEM logs for past connections.`,
      url: "https://feodotracker.abuse.ch/",
    };
  });
}

async function fetchNvdCriticalCves(limit = 25) {
  const now = new Date();
  const start = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
  const pubStartDate = start.toISOString().slice(0, 23);
  const pubEndDate = now.toISOString().slice(0, 23);
  const nvdUrl =
    `https://services.nvd.nist.gov/rest/json/cves/2.0` +
    `?cvssV3Severity=CRITICAL&resultsPerPage=${limit}` +
    `&pubStartDate=${encodeURIComponent(pubStartDate)}&pubEndDate=${encodeURIComponent(pubEndDate)}`;

  try {
    const data = await fetchJson(nvdUrl, { "User-Agent": "Mozilla/5.0 (compatible; Watchtower/1.0)" }, 6500);
    const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    if (vulns.length) {
      return vulns.slice(-limit).reverse().map((entry) => {
        const cveObj = entry?.cve || {};
        const cve = String(cveObj.id || "CVE-UNKNOWN");
        const descList = Array.isArray(cveObj.descriptions) ? cveObj.descriptions : [];
        const enDesc = descList.find((d) => d.lang === "en")?.value || descList[0]?.value || "";
        const matchedSup = matchSupplierAliasesInText(enDesc);
        const vendorName = matchedSup.length ? matchedSup[0][1] : cleanSentence(enDesc.split(/\s+before\s+|\s+through\s+|\s+in\s+/i)[0], 45) || "Software Vendor";
        const [cc, cname, lat, lon] = resolveGeo(null, enDesc);
        const riskNote = plainRiskNote(enDesc);
        return {
          id: `NVD-${cve}`,
          title: `${vendorName} — Critical Vulnerability (${cve})`,
          category: "CRITICAL_CVE",
          source: "NVD Critical CVEs",
          status: "CONFIRMED",
          severity: "CRITICAL",
          vendor: vendorName,
          product: cve,
          affected_label: `${vendorName} (${cve})`,
          sector: "Software Supply Chain",
          cve,
          country_code: cc,
          country_name: cname,
          lat,
          lon,
          published_at: String(cveObj.published || "").slice(0, 19),
          summary: cleanSentence(`${enDesc} ${riskNote}`.trim(), 290),
          action: `Verify if affected ${vendorName} versions are deployed and prioritize vendor patching for ${cve}.`,
          url: `https://nvd.nist.gov/vuln/detail/${cve}`,
        };
      });
    }
  } catch {
    // Fall back gracefully to ENISA EU Vulnerability Database critical feed when NVD 503s/throttles
  }

  const euvdArr = await fetchJson("https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities", {
    "User-Agent": "Mozilla/5.0 (compatible; Watchtower/1.0)",
  });
  if (!Array.isArray(euvdArr)) return [];
  return euvdArr.slice(0, limit).map((v) => {
    const desc = String(v?.description || "");
    const cveHits = `${v?.aliases || ""} ${desc}`.match(CVE_RE) || [];
    const cve = cveHits.length ? cveHits[0].toUpperCase() : String(v?.id || "");
    const matchedSup = matchSupplierAliasesInText(desc);
    const vendorName = matchedSup.length ? matchedSup[0][1] : cleanSentence(desc.split(/\s+before\s+|\s+through\s+|\s+in\s+/i)[0], 45) || "Software Vendor";
    const [cc, cname, lat, lon] = resolveGeo(null, desc);
    const pubMs = Date.parse(String(v?.datePublished || ""));
    const pubIso = !Number.isNaN(pubMs) ? new Date(pubMs).toISOString().slice(0, 19) : "";
    return {
      id: `NVD-${cve || v.id}`,
      title: `${vendorName} — Critical Vulnerability (${cve || v.id})`,
      category: "CRITICAL_CVE",
      source: "NVD Critical CVEs",
      status: "CONFIRMED",
      severity: "CRITICAL",
      vendor: vendorName,
      product: cve || String(v.id || ""),
      affected_label: `${vendorName} (${cve || v.id})`,
      sector: "Software Supply Chain",
      cve: cve.startsWith("CVE-") ? cve : "",
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: pubIso,
      summary: cleanSentence(`${desc} ${plainRiskNote(desc)}`.trim(), 290),
      action: `Verify if affected ${vendorName} versions are deployed and prioritize vendor patching.`,
      url: cve.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${cve}` : `https://euvd.enisa.europa.eu/vulnerability/${encodeURIComponent(String(v.id || ""))}`,
    };
  });
}

async function fetchTheRecord(limit = 20) {
  const xml = await fetchText("https://therecord.media/feed/");
  const rss = parseRssItems(xml, limit);
  return rss.map((it) => {
    const cves = `${it.title} ${it.description}`.match(CVE_RE) || [];
    const cve = cves.length ? cves[0].toUpperCase() : "";
    const [cc, cname, lat, lon] = resolveGeo(null, `${it.title} ${it.description}`);
    return {
      id: `REC-${fnvHash(it.link || it.title) % 10000000}`,
      title: it.title,
      category: "CYBER_PRESS",
      source: "The Record",
      status: "REPORTED",
      severity: /\b(outage|offline|blackout|ransomware|breach|zero-day)\b/i.test(`${it.title} ${it.description}`) ? "HIGH" : "MEDIUM",
      vendor: it.title.split(":")[0].slice(0, 48) || "Cyber News",
      product: "Cyber Incident Report",
      affected_label: cleanSentence(it.title, 70),
      sector: "Cybersecurity Press",
      cve,
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: it.pubIso,
      summary: cleanSentence(it.description || it.title, 290),
      action: "Assess reported entities for operational outage exposure, 401(k)/vendor lockouts, or active exploitation.",
      url: it.link || "https://therecord.media/",
    };
  });
}

async function fetchFirstOkText(urls, timeoutMs = 8000) {
  let lastErr = "no urls";
  for (const u of urls) {
    try {
      const resp = await fetch(u, {
        headers: {
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          Accept: "application/rss+xml, application/xml, text/xml, */*",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (resp.ok) {
        const txt = await resp.text();
        if (txt && (txt.includes("<item") || /<(?:rss|feed|channel)\b/i.test(txt))) return txt;
        lastErr = `Invalid RSS from ${u}`;
      } else {
        lastErr = `HTTP ${resp.status} for ${u}`;
      }
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(lastErr);
}

async function fetchBleepingComputer(limit = 20) {
  const xml = await fetchFirstOkText([
    "https://www.bleepingcomputer.com/feed/",
    "https://www.bing.com/news/search?q=site%3Ableepingcomputer.com+(cyberattack+OR+ransomware+OR+outage+OR+offline+OR+breach)&format=rss",
    "https://news.google.com/rss/search?q=site:bleepingcomputer.com+(cyberattack+OR+ransomware+OR+outage+OR+offline+OR+breach)+when:7d&hl=en-US&gl=US&ceid=US:en",
  ], 10000);

  const rss = parseRssItems(xml, 35).filter((it) =>
    /\b(cyber|ransomware|outage|offline|breach|attack|hack|zero-day|flaw|vulnerability|leak|blackout)\b/i.test(`${it.title} ${it.description}`)
  );
  return rss.slice(0, limit).map((it) => {
    const cleanTitle = it.title.replace(/\s*-\s*BleepingComputer$/i, "").trim();
    const cves = `${cleanTitle} ${it.description}`.match(CVE_RE) || [];
    const cve = cves.length ? cves[0].toUpperCase() : "";
    const [cc, cname, lat, lon] = resolveGeo(null, `${cleanTitle} ${it.description}`);
    return {
      id: `BC-${fnvHash(it.link || cleanTitle) % 10000000}`,
      title: cleanTitle,
      category: "CYBER_PRESS",
      source: "BleepingComputer",
      status: "REPORTED",
      severity: /\b(outage|offline|blackout|ransomware|breach|zero-day)\b/i.test(`${cleanTitle} ${it.description}`) ? "HIGH" : "MEDIUM",
      vendor: cleanTitle.split(":")[0].slice(0, 48) || "BleepingComputer",
      product: "Cyber Incident Report",
      affected_label: cleanSentence(cleanTitle, 70),
      sector: "Cybersecurity Press",
      cve,
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: it.pubIso,
      summary: cleanSentence(it.description || cleanTitle, 290),
      action: "Validate whether any mentioned vendors or public equities show ongoing operational outages.",
      url: it.link || "https://www.bleepingcomputer.com/",
    };
  });
}

async function fetchPublicCyberOutages(limit = 30) {
  const gQuery =
    '("cyberattack" OR "cybersecurity incident" OR "ransomware" OR "took systems offline" OR "systems offline" OR "suspicious activity") ("outage" OR "offline" OR "disrupted" OR "blackout" OR "8-K" OR "NYSE" OR "NASDAQ" OR "TSX") when:14d';
  const gUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(gQuery)}&hl=en-US&gl=US&ceid=US:en`;
  const bingUrl1 = "https://www.bing.com/news/search?q=cyberattack+systems+offline+outage&format=rss";
  const bingUrl2 = "https://www.bing.com/news/search?q=cyberattack+401k+outage+offline&format=rss";

  const settled = await Promise.allSettled([
    fetchFirstOkText([bingUrl1], 10000),
    fetchFirstOkText([bingUrl2], 10000),
    fetchFirstOkText([gUrl], 10000),
  ]);

  const rawItems = [];
  for (const res of settled) {
    if (res.status === "fulfilled") rawItems.push(...parseRssItems(res.value, 60));
  }
  if (!rawItems.length) {
    const firstErr = settled.find((r) => r.status === "rejected")?.reason;
    throw new Error(firstErr instanceof Error ? firstErr.message : String(firstErr || "No outage RSS items"));
  }

  const cutoff14dMs = Date.now() - 14 * 24 * 60 * 60 * 1000;
  const dedup = new Map();
  for (const it of rawItems) {
    const cleanTitle = it.title.replace(/\s+-\s+[^-]+$/, "").trim() || it.title;
    const hay = `${cleanTitle} ${it.description}`;
    if (!/\b(cyberattack|cybersecurity|ransomware|offline|outage|blackout|suspicious activity|8-K|breach)\b/i.test(hay)) {
      continue;
    }
    const pubMs = it.pubIso ? Date.parse(`${it.pubIso}Z`) : NaN;
    if (Number.isFinite(pubMs) && pubMs < cutoff14dMs) continue;
    const key = cleanTitle.toLowerCase().slice(0, 75);
    if (!dedup.has(key)) {
      dedup.set(key, { ...it, cleanTitle });
    } else if (it.pubIso && (!dedup.get(key).pubIso || it.pubIso < dedup.get(key).pubIso)) {
      // Preserve earliest publication date for multi-outlet incident age accuracy
      dedup.get(key).pubIso = it.pubIso;
    }
  }

  return [...dedup.values()].slice(0, limit).map((it) => {
    const cves = `${it.cleanTitle} ${it.description}`.match(CVE_RE) || [];
    const cve = cves.length ? cves[0].toUpperCase() : "";
    const [cc, cname, lat, lon] = resolveGeo(null, `${it.cleanTitle} ${it.description}`);
    return {
      id: `OUTAGE-${fnvHash(it.cleanTitle) % 10000000}`,
      title: it.cleanTitle,
      category: "CYBER_PRESS",
      source: "Public Cyber Outages",
      status: "REPORTED",
      severity: /\b(offline|outage|blackout|ransomware|halted)\b/i.test(`${it.cleanTitle} ${it.description}`) ? "CRITICAL" : "HIGH",
      vendor: it.cleanTitle.split(":")[0].slice(0, 48) || "Public Company Outage",
      product: "Operational Outage Report",
      affected_label: cleanSentence(it.cleanTitle, 75),
      sector: "Public Company / Operational Disruption",
      cve,
      country_code: cc,
      country_name: cname,
      lat,
      lon,
      published_at: it.pubIso,
      first_seen: it.pubIso ? `${it.pubIso}Z` : "",
      summary: cleanSentence(it.description || it.cleanTitle, 290),
      action: "Monitor for service restoration confirmation, client 401(k)/operational lockouts, or SEC Form 8-K Item 1.05 filings.",
      url: it.link || "https://www.bing.com/news/search?q=cyberattack+systems+offline+outage",
    };
  });
}

async function fetchTsxWire(limit = 20) {
  const bingTsx1 = "https://www.bing.com/news/search?q=TSX+cybersecurity+incident&format=rss";
  const bingTsx2 = "https://www.bing.com/news/search?q=TSX+cyberattack+data+breach&format=rss";
  const bingCa = "https://www.bing.com/news/search?q=Canada+company+cyberattack+outage&format=rss";
  const gQuery =
    '("TSX" OR "TSXV" OR "Toronto Stock Exchange") ("cybersecurity incident" OR "cyberattack" OR "ransomware" OR "data breach") when:30d';
  const gUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(gQuery)}&hl=en-US&gl=US&ceid=US:en`;

  const settled = await Promise.allSettled([
    fetchFirstOkText([bingTsx1], 10000),
    fetchFirstOkText([bingTsx2], 10000),
    fetchFirstOkText([bingCa], 10000),
    fetchFirstOkText([gUrl], 10000),
  ]);

  const rawItems = [];
  for (const res of settled) {
    if (res.status === "fulfilled") rawItems.push(...parseRssItems(res.value, 50));
  }
  if (!rawItems.length && settled.every((r) => r.status === "rejected")) {
    const firstErr = settled.find((r) => r.status === "rejected")?.reason;
    throw new Error(firstErr instanceof Error ? firstErr.message : String(firstErr || "No TSX Wire RSS items"));
  }

  const cutoff30dMs = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const dedup = new Map();
  for (const it of rawItems) {
    const cleanTitle = it.title.replace(/\s+-\s+[^-]+$/, "").trim() || it.title;
    const hay = `${cleanTitle} ${it.description}`;
    if (
      !/\b(cyberattack|cybersecurity|cyber incident|ransomware|data breach|systems? offline|network outage|unauthorized access|threat actor|platform after an incident)\b/i.test(
        hay
      )
    ) {
      continue;
    }
    const pubMs = it.pubIso ? Date.parse(`${it.pubIso}Z`) : NaN;
    if (Number.isFinite(pubMs) && pubMs < cutoff30dMs) continue;
    const key = cleanTitle.toLowerCase().slice(0, 75);
    if (!dedup.has(key)) {
      dedup.set(key, { ...it, cleanTitle });
    } else if (it.pubIso && (!dedup.get(key).pubIso || it.pubIso < dedup.get(key).pubIso)) {
      dedup.get(key).pubIso = it.pubIso;
    }
  }

  return [...dedup.values()].slice(0, limit).map((it) => {
    const hay = `${it.cleanTitle} ${it.description}`;
    const cves = hay.match(CVE_RE) || [];
    const cve = cves.length ? cves[0].toUpperCase() : "";
    const tsxMatch = hay.match(/\bTSXV?\s*:\s*([A-Z0-9.]{1,8})\b/i);
    const vendorGuess = tsxMatch
      ? `${it.cleanTitle.split(/[-–—(:]/)[0].trim().slice(0, 44)} (TSX:${tsxMatch[1].toUpperCase()})`
      : it.cleanTitle.split(/[-–—:]/)[0].trim().slice(0, 60) || "TSX Issuer";
    return {
      id: `TSX-${fnvHash(it.link || it.cleanTitle) % 10000000}`,
      title: it.cleanTitle,
      category: "TSX_WIRE",
      source: "TSX Wire",
      status: /\b(discloses?|confirms?|confirmed|investigating|filing|hit by)\b/i.test(hay)
        ? "CONFIRMED"
        : "REPORTED",
      severity: /\b(offline|outage|ransomware|halted|breach)\b/i.test(hay) ? "CRITICAL" : "HIGH",
      vendor: vendorGuess,
      product: "TSX Material Disclosure Wire",
      affected_label: cleanSentence(it.cleanTitle, 75),
      sector: "Canadian Public Equity (TSX)",
      cve,
      country_code: "CA",
      country_name: "Canada",
      lat: 43.6532,
      lon: -79.3832,
      published_at: it.pubIso,
      first_seen: it.pubIso ? `${it.pubIso}Z` : "",
      summary: cleanSentence(it.description || it.cleanTitle, 290),
      action: "Inspect the TSX issuer disclosure for operational continuity status and restoration updates.",
      url: it.link || "https://www.tsx.com/",
    };
  });
}

async function enrichEpss(items) {
  const cves = [...new Set(items.map((it) => String(it.cve || "").toUpperCase()).filter((c) => c.startsWith("CVE-")))].sort();
  if (!cves.length) return 0;
  const epssMap = new Map();
  for (let i = 0; i < cves.length; i += 50) {
    const chunk = cves.slice(i, i + 50).join(",");
    try {
      const data = await fetchJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk)}`);
      for (const row of data?.data || []) {
        const c = String(row.cve || "").toUpperCase();
        if (c) epssMap.set(c, [Number(row.epss || 0), Number(row.percentile || 0)]);
      }
    } catch {
      // Keep non-fatal if FIRST EPSS rate-limits or times out
    }
  }
  let enriched = 0;
  for (const it of items) {
    const c = String(it.cve || "").toUpperCase();
    const hit = epssMap.get(c);
    if (hit) {
      it.epss_prob = Math.round(hit[0] * 10000) / 100;
      it.epss_percentile = Math.round(hit[1] * 1000) / 10;
      enriched += 1;
    }
  }
  return enriched;
}

function prettySlugLabel(slug) {
  if (SLUG_TO_LABEL[slug]) return SLUG_TO_LABEL[slug];
  return slug
    .split("-")
    .map((p) => (p.length <= 2 ? p.toUpperCase() : p.charAt(0).toUpperCase() + p.slice(1)))
    .join(" ");
}

function buildPivotAndGeoStats(rows, labelMap) {
  const now = new Date();
  const dates = [];
  const dateIdx = new Map();
  for (let i = 0; i < 30; i += 1) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - (29 - i)));
    const iso = d.toISOString().slice(0, 10);
    dates.push(iso);
    dateIdx.set(iso, i);
  }

  const pivotIndex = { cves: {}, suppliers: {}, companies: {}, actors: {}, tickers: {} };
  const addPivot = (bucket, slug, label, id) => {
    if (!slug || !id) return;
    if (!pivotIndex[bucket][slug]) {
      pivotIndex[bucket][slug] = { label: label || labelMap[slug] || prettySlugLabel(slug), ids: [id] };
    } else if (!pivotIndex[bucket][slug].ids.includes(id)) {
      pivotIndex[bucket][slug].ids.push(id);
    }
  };

  const newBucket = (label) => ({
    label,
    targeted: 0,
    advisories: 0,
    trend_30d: new Array(30).fill(0),
    by_category: {},
    entCounts: new Map(),
    entLabels: new Map(),
  });

  const regionsAcc = new Map(REGION_DEFS.map(([rid, rlbl]) => [rid, newBucket(rlbl)]));
  const countriesAcc = new Map();

  const accumGeo = (acc, cat, day, cveList, supList, compList) => {
    if (TARGETED_CATS.has(cat)) acc.targeted += 1;
    else if (ADVISORY_CATS.has(cat)) acc.advisories += 1;
    const di = dateIdx.get(day);
    if (di !== undefined) acc.trend_30d[di] += 1;
    acc.by_category[cat] = (acc.by_category[cat] || 0) + 1;

    for (const [type, list] of [["suppliers", supList], ["companies", compList]]) {
      for (const slug of list) {
        const key = `${type}:${slug}`;
        acc.entCounts.set(key, (acc.entCounts.get(key) || 0) + 1);
        if (!acc.entLabels.has(key)) acc.entLabels.set(key, labelMap[slug] || prettySlugLabel(slug));
      }
    }
    void cveList;
  };

  for (const r of rows) {
    const id = String(r.id || "");
    const cat = String(r.category || "").toUpperCase();
    const rawCc = String(r.country_iso || "").trim().toUpperCase();
    const cc = rawCc === "UK" ? "GB" : rawCc;
    const day = (String(r.published_at || "").slice(0, 10) || String(r.last_seen || "").slice(0, 10)).slice(0, 10);
    const cname = String(r.country_name || cc || "Unknown").split(" (")[0];

    let cves = [];
    let sups = [];
    let comps = [];
    let actors = [];
    let tickers = [];
    try { cves = JSON.parse(r.cve_ids_json || "[]"); } catch {}
    try { sups = JSON.parse(r.suppliers_json || "[]"); } catch {}
    try { comps = JSON.parse(r.companies_json || "[]"); } catch {}
    try { actors = JSON.parse(r.actors_json || "[]"); } catch {}
    try { tickers = JSON.parse(r.tickers_json || "[]"); } catch {}

    for (const c of cves) addPivot("cves", c, c, id);
    for (const s of sups) addPivot("suppliers", s, labelMap[s] || prettySlugLabel(s), id);
    for (const co of comps) addPivot("companies", co, labelMap[co] || prettySlugLabel(co), id);
    for (const ac of actors) addPivot("actors", ac, labelMap[ac] || prettySlugLabel(ac), id);
    for (const tk of tickers) {
      const meta = getEquityMeta(tk);
      const tLabel = meta ? `${tk} — ${meta.name}` : tk;
      addPivot("tickers", tk, tLabel, id);
    }

    if (cc) {
      if (!countriesAcc.has(cc)) {
        countriesAcc.set(cc, newBucket(COUNTRY_CENTROIDS[cc]?.[0] || cname));
      }
      accumGeo(countriesAcc.get(cc), cat, day, cves, sups, comps);
    }
    for (const [rid, , codes] of REGION_DEFS) {
      if (codes === null || codes.has(cc)) {
        accumGeo(regionsAcc.get(rid), cat, day, cves, sups, comps);
      }
    }
  }

  const finalize = (acc) => {
    const t = acc.trend_30d;
    const last7 = t.slice(-7).reduce((a, b) => a + b, 0);
    const prev7 = t.slice(-14, -7).reduce((a, b) => a + b, 0);
    const delta = prev7 > 0 ? Math.round(((last7 - prev7) / prev7) * 100) : null;
    const topEnts = [...acc.entCounts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 3)
      .map(([k, count]) => {
        const idx = k.indexOf(":");
        const type = k.slice(0, idx);
        const slug = k.slice(idx + 1);
        return { type, slug, label: acc.entLabels.get(k) || slug, count };
      });
    return {
      label: acc.label,
      targeted: acc.targeted,
      advisories: acc.advisories,
      trend_30d: t,
      delta_7d_pct: delta,
      by_category: acc.by_category,
      top_entities: topEnts,
    };
  };

  const regions = {};
  for (const [rid, acc] of regionsAcc.entries()) regions[rid] = finalize(acc);
  const countries = {};
  for (const [cc, acc] of countriesAcc.entries()) countries[cc] = finalize(acc);

  return {
    pivot_index: pivotIndex,
    geo_stats: { dates, regions, countries },
  };
}

export async function runIngest(env, { trigger = "manual" } = {}) {
  const startedAtMs = Date.now();
  const nowIso = new Date(startedAtMs).toISOString();
  const runId = crypto.randomUUID();

  const feedDefs = [
    ["CCCS (Canada)", fetchCccsAlerts],
    ["CISA ICS/OT", fetchCisaIcs],
    ["CISA KEV", fetchCisaKev],
    ["SEC EDGAR 8-K", fetchSec8kCyber],
    ["Ransomware.live", () => fetchRansomwareLive(env)],
    ["Abuse.ch Feodo", fetchFeodoC2],
    ["NVD Critical CVEs", fetchNvdCriticalCves],
    ["The Record", fetchTheRecord],
    ["BleepingComputer", fetchBleepingComputer],
    ["Public Company Cyber Outages", fetchPublicCyberOutages],
    ["TSX Wire", fetchTsxWire],
  ];

  const feedResults = await Promise.all(
    feedDefs.map(async ([name, fn]) => {
      try {
        const items = await fn();
        return { name, ok: true, items };
      } catch (err) {
        return { name, ok: false, items: [], error: err instanceof Error ? err.message : String(err) };
      }
    })
  );

  const allItems = [];
  const feedStats = {};
  const feedsOk = [];
  const feedsFailed = [];
  let rwIntakeStats = null;
  for (const r of feedResults) {
    if (r.ok) {
      let items = r.items;
      if (r.name === "Ransomware.live" && items && !Array.isArray(items)) {
        rwIntakeStats = items.stats || null;
        items = items.items || [];
      }
      feedStats[r.name] = items.length;
      feedsOk.push({ name: r.name, count: items.length });
      allItems.push(...items);
    } else {
      feedStats[r.name] = 0;
      feedsFailed.push({ name: r.name, error: r.error });
    }
  }

  await enrichEpss(allItems);

  const DEFAULT_PROFILES = [
    {
      id: "ca_infra",
      name: "Canadian Infrastructure",
      description: "Canadian energy, grid, telecom, utilities, transport, healthcare, and OT/ICS infrastructure",
      keywords: [
        "canada", "canadian", ".ca", "ontario", "quebec", "québec", "alberta",
        "british columbia", "hydro", "enbridge", "rogers", "bell", "telus",
        "siemens", "schneider", "rockwell", "honeywell", "abb", "scada", "ics",
        "fortinet", "fortios", "cisco", "palo alto", "pan-os", "vmware", "esxi",
        "ivanti", "citrix", "veeam", "microsoft", "linux", "cccs",
      ],
      countries: ["CA"],
      sectors: [
        "Energy", "Utilities", "Telecommunications", "Transportation",
        "Healthcare", "Finance", "Manufacturing", "Government", "Canadian Cyber Centre",
      ],
    },
    {
      id: "ca_gov_supply",
      name: "CA Gov & Supply Chain",
      description: "Canadian federal/provincial government agencies and service-provider IT/cloud supply chain",
      keywords: [
        "government", "public sector", "gc.ca", "municipal", "ministry", "agency",
        "canada", "canadian", "cccs", "microsoft 365", "exchange", "sharepoint",
        "azure", "entra", "aws", "okta", "servicenow", "salesforce", "sap",
        "oracle", "cisco", "fortinet", "crowdstrike", "sentinelone", "cloudflare",
        "github", "npm", "python", "linux", "apache",
      ],
      countries: ["CA", "US"],
      sectors: ["Government", "Public Sector", "IT Services", "Technology", "Defense", "Canadian Cyber Centre"],
    },
  ];

  // Tag profile matches + coordinate jitter for overlapping centroids
  const FIVE_EYES_SET = new Set(["CA", "US", "UK", "GB", "AU", "NZ"]);
  const seenCoords = new Map();
  for (const it of allItems) {
    const hay = [it.title, it.vendor, it.product, it.sector, it.summary, it.cve, it.country_name, it.source]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    const cc = String(it.country_code || "").toUpperCase();
    const secLow = String(it.sector || "").toLowerCase();

    // Deterministic Five Eyes & Critical Infrastructure / OT-ICS tagging
    it.five_eyes = FIVE_EYES_SET.has(cc);
    const sectorTags = [];
    if (
      it.category === "ICS" ||
      /\b(scada|plc|hmi|ics|industrial control|modbus|bacnet|dnp3|substation|rtu|siemens|rockwell|schneider|honeywell|mendix|allen-bradley)\b/i.test(
        hay
      )
    ) {
      sectorTags.push("OT/ICS");
    }
    if (
      /\b(defense|defence|military|aerospace|dod|pentagon|nato|air force|navy|army|lockheed|raytheon|northrop|boeing|bae|general dynamics|l3harris|space force|missiles?|dnd|caf)\b/i.test(
        hay
      )
    ) {
      sectorTags.push("Defense & Aerospace");
    }
    if (
      /\b(energy|power grid|electric|utility|utilities|oil|gas|pipeline|nuclear|hydro|solar|wind|refinery|substation|uranium|mining)\b/i.test(
        hay
      )
    ) {
      sectorTags.push("Energy & Grid");
    }
    if (
      /\b(telecom|telecommunications|carrier|5g|fiber|fibre|satcom|satellite|broadband|isp|wireless|cellular|rogers|telus|bell canada|bce|at&t|verizon|t-mobile|vodafone)\b/i.test(
        hay
      )
    ) {
      sectorTags.push("Telecom");
    }
    if (
      /\b(transport|transportation|maritime|shipping|port|airport|aviation|airline|rail|railway|freight|logistics|vessel|fleet|transit)\b/i.test(
        hay
      )
    ) {
      sectorTags.push("Transport/Maritime");
    }
    it.sector_tags = sectorTags;

    // Deterministic MITRE ATT&CK v20 tactic tagging
    const tactics = [];
    if (it.category === "KEV" || /\b(phishing|spearphish|vpn|forti|citrix|ivanti|exchange|firewall|unauthenticated|rce|remote code|zero-day|0-day|initial access|exposure)\b/i.test(hay)) {
      tactics.push("Initial Access");
    }
    if (/\b(remote code|rce|command injection|code injection|powershell|script|arbitrary code|deserialization|execution)\b/i.test(hay)) {
      tactics.push("Execution");
    }
    if (/\b(backdoor|web ?shell|scheduled task|implant|rootkit|persistence)\b/i.test(hay)) {
      tactics.push("Persistence");
    }
    if (/\b(privilege escalation|elevation of privilege|local admin|root access|privilege)\b/i.test(hay)) {
      tactics.push("Privilege Escalation");
    }
    if (/\b(obfuscat|masquerad|living off the land|lotl|fileless|stealth|evasion)\b/i.test(hay)) {
      tactics.push("Stealth");
    }
    if (/\b(disable|impair|kill av|antivirus|edr|tamper|auth(?:entication)? bypass|security bypass|defense impairment)\b/i.test(hay)) {
      tactics.push("Defense Impairment");
    }
    if (/\b(credential|password|token|session|kerberos|ntlm|lsass|brute force|keylog)\b/i.test(hay)) {
      tactics.push("Credential Access");
    }
    if (/\b(lateral movement|rdp|smb|wmi|psexec|ssh|pivot)\b/i.test(hay)) {
      tactics.push("Lateral Movement");
    }
    if (it.category === "BOTNET_C2" || /\b(c2|command and control|botnet|beacon|feodo)\b/i.test(hay)) {
      tactics.push("Command & Control");
    }
    if (/\b(data breach|data theft|patient|customer data|pii|stolen|records exposed|collection)\b/i.test(hay)) {
      tactics.push("Collection");
    }
    if (it.category === "RANSOMWARE" || /\b(exfiltrat|extortion|ransomware|leak)\b/i.test(hay)) {
      tactics.push("Exfiltration");
    }
    if (it.category === "RANSOMWARE" || /\b(offline|outage|ransomware|encrypt|disrupt|ddos|denial of service|shutdown|halted|freeze|wiper)\b/i.test(hay)) {
      tactics.push("Impact");
    }
    if (sectorTags.includes("OT/ICS")) {
      tactics.push("ICS/SCADA");
    }
    it.attack_tactics = tactics.slice(0, 6);

    it.matched_profiles = DEFAULT_PROFILES.filter((p) => {
      const kwHit = (p.keywords || []).some((kw) => kw && hay.includes(kw.toLowerCase()));
      const secHit = (p.sectors || []).some((s) => s && secLow.includes(s.toLowerCase()));
      return kwHit || cc === "CA" || (secHit && (p.countries || []).includes(cc));
    }).map((p) => p.id);

    const key = `${Number(it.lat).toFixed(2)},${Number(it.lon).toFixed(2)}`;
    const idx = seenCoords.get(key) || 0;
    seenCoords.set(key, idx + 1);
    if (idx > 0) {
      const angle = idx * 0.65;
      const radius = 0.6 + (idx % 5) * 0.45;
      it.lat = Math.round((Number(it.lat) + radius * (idx % 2 === 0 ? 0.5 : -0.5) * (angle % 1.7)) * 1000) / 1000;
      it.lon = Math.round((Number(it.lon) + radius * (idx % 3 === 0 ? 0.6 : -0.6) * ((angle + 0.5) % 1.9)) * 1000) / 1000;
    }
  }

  const sevRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
  const statusRank = { CONFIRMED: 0, CLAIMED: 1, REPORTED: 2 };
  allItems.sort((a, b) => {
    const sr = (statusRank[a.status] ?? 3) - (statusRank[b.status] ?? 3);
    if (sr !== 0) return sr;
    const sv = (sevRank[a.severity] ?? 3) - (sevRank[b.severity] ?? 3);
    if (sv !== 0) return sv;
    return String(b.published_at || "").localeCompare(String(a.published_at || ""));
  });

  const labelMap = attachEntities(allItems);
  const rwGroupCveStats = await enrichRansomwareGroupsOnCves(env, allItems);

  // Strict Option-1 public equities tagging (after EPSS enrichment)
  for (const it of allItems) {
    const eq = matchThreatToEquities(it);
    it.tickers = eq.tickers;
    it.exposure_type = eq.exposure_type;
    it.ops_state = eq.ops_state;
    it.kill_switch_risk = eq.kill_switch_risk ? 1 : 0;
    it.earnings_warning = eq.earnings_warning ? 1 : 0;
    it.ops_unaffected = eq.ops_unaffected ? 1 : 0;
    it.funds_safe_confirmed = eq.funds_safe_confirmed ? 1 : 0;
    it.incident_start = eq.incident_start || null;
    it.disclosed_at = it.disclosed_at || (String(it.published_at || "").slice(0, 10) || nowIso.slice(0, 10));
    if (!it.entities) it.entities = { cves: [], suppliers: [], companies: [], actors: [] };
    it.entities.tickers = eq.tickers;
    delete it.body_text; // Do not bloat snapshot payload with 4KB HTML excerpts
    if (eq.tickers.length && eq.exposure_type === "DIRECT_VICTIM") {
      for (const tk of eq.tickers) {
        const meta = getEquityMeta(tk);
        if (meta) {
          const cslug = canonicalSlug(meta.name);
          if (cslug && !it.entities.companies.includes(cslug)) {
            it.entities.companies.push(cslug);
            if (!labelMap[cslug]) labelMap[cslug] = meta.name;
          }
        }
      }
    }
  }

  // Deduplicate by id before writing to D1
  const dedupMap = new Map();
  for (const it of allItems) {
    if (it.id && !dedupMap.has(it.id)) dedupMap.set(it.id, it);
  }
  const uniqueItems = [...dedupMap.values()];

  const upsertSql = `
    INSERT INTO threats (
      id, source, category, title, verification_status, severity,
      epss_score, epss_percentile, country_iso, country_name, lat, lon,
      vendor, product, sector, companies_json, suppliers_json, actors_json, cve_ids_json,
      tickers_json, exposure_type, ops_state, kill_switch_risk,
      incident_start, disclosed_at, earnings_warning, ops_unaffected, funds_safe_confirmed,
      summary, action, raw_url, published_at, first_seen, last_seen
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(id) DO UPDATE SET
      source=excluded.source,
      category=excluded.category,
      title=excluded.title,
      verification_status=excluded.verification_status,
      severity=excluded.severity,
      epss_score=excluded.epss_score,
      epss_percentile=excluded.epss_percentile,
      country_iso=excluded.country_iso,
      country_name=excluded.country_name,
      lat=excluded.lat,
      lon=excluded.lon,
      vendor=excluded.vendor,
      product=excluded.product,
      sector=excluded.sector,
      companies_json=excluded.companies_json,
      suppliers_json=excluded.suppliers_json,
      actors_json=excluded.actors_json,
      cve_ids_json=excluded.cve_ids_json,
      tickers_json=excluded.tickers_json,
      exposure_type=excluded.exposure_type,
      ops_state=excluded.ops_state,
      kill_switch_risk=excluded.kill_switch_risk,
      incident_start=COALESCE(excluded.incident_start, threats.incident_start),
      disclosed_at=COALESCE(excluded.disclosed_at, threats.disclosed_at),
      earnings_warning=excluded.earnings_warning,
      ops_unaffected=excluded.ops_unaffected,
      funds_safe_confirmed=excluded.funds_safe_confirmed,
      summary=excluded.summary,
      action=excluded.action,
      raw_url=excluded.raw_url,
      published_at=excluded.published_at,
      first_seen=CASE WHEN excluded.first_seen < threats.first_seen THEN excluded.first_seen ELSE threats.first_seen END,
      last_seen=excluded.last_seen
  `;

  for (let i = 0; i < uniqueItems.length; i += 35) {
    const chunk = uniqueItems.slice(i, i + 35);
    const stmts = chunk.map((it) => {
      const pub = String(it.published_at || "").trim();
      const derivedFirstSeen =
        it.first_seen ||
        (/^\d{4}-\d{2}-\d{2}$/.test(pub)
          ? `${pub}T00:00:00.000Z`
          : /^\d{4}-\d{2}-\d{2}T/.test(pub)
          ? `${pub.slice(0, 19)}Z`
          : nowIso);
      return env.DB.prepare(upsertSql).bind(
        it.id,
        it.source,
        it.category,
        it.title,
        it.status,
        it.severity,
        it.epss_prob ?? null,
        it.epss_percentile ?? null,
        it.country_code || "US",
        it.country_name || "",
        Number(it.lat || 0),
        Number(it.lon || 0),
        it.vendor || "",
        it.product || "",
        it.sector || "",
        JSON.stringify(it.entities.companies || []),
        JSON.stringify(it.entities.suppliers || []),
        JSON.stringify(it.entities.actors || []),
        JSON.stringify(it.entities.cves || []),
        JSON.stringify(it.tickers || []),
        it.exposure_type || null,
        it.ops_state || null,
        it.kill_switch_risk ? 1 : 0,
        it.incident_start || null,
        it.disclosed_at || null,
        it.earnings_warning ? 1 : 0,
        it.ops_unaffected ? 1 : 0,
        it.funds_safe_confirmed ? 1 : 0,
        it.summary || "",
        it.action || "",
        it.url || "",
        it.published_at || "",
        derivedFirstSeen,
        nowIso
      );
    });
    await env.DB.batch(stmts);
  }

  // Prune stale >30d threats AND purge stale >14d SEC 8-K filings + clear stale tickers on pre-calibration unrefreshed rows
  const cutoffIso = new Date(startedAtMs - 30 * 24 * 60 * 60 * 1000).toISOString();
  const cutoff14dDay = new Date(startedAtMs - 14 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM threats WHERE last_seen < ?").bind(cutoffIso),
    env.DB.prepare("DELETE FROM threats WHERE category = 'SEC_8K' AND (SUBSTR(published_at, 1, 10) < ? OR published_at = '')").bind(cutoff14dDay),
    env.DB.prepare("UPDATE threats SET tickers_json = '[]', exposure_type = NULL, ops_state = NULL, kill_switch_risk = 0, earnings_warning = 0, ops_unaffected = 0, funds_safe_confirmed = 0 WHERE last_seen < ? AND tickers_json != '[]'").bind(nowIso),
  ]);

  // Compute 30-day sparkline stats, global pivot_index, and 14-day split equity_signals rollup across D1 rows
  const { results: dbRows } = await env.DB.prepare(
    `SELECT id, title, summary, raw_url, country_iso, country_name, category, vendor,
            companies_json, suppliers_json, actors_json, cve_ids_json,
            tickers_json, exposure_type, ops_state, kill_switch_risk,
            incident_start, disclosed_at, earnings_warning, ops_unaffected, funds_safe_confirmed,
            published_at, first_seen, last_seen
     FROM threats
     WHERE last_seen >= ?`
  )
    .bind(cutoffIso)
    .all();

  const { pivot_index, geo_stats } = buildPivotAndGeoStats(dbRows || [], labelMap);
  const { direct_victims, vendor_advisories, all_signals } = buildEquitySignalsRollup(dbRows || [], nowIso);

  // Sync equity_signals rollup table atomically
  await env.DB.prepare("DELETE FROM equity_signals").run();
  const eqInsertSql = `
    INSERT INTO equity_signals (
      ticker, index_name, company_name, exposure_type,
      first_seen, last_seen, days_active, current_ops_state,
      stage, disclosure_filed, kill_switch_risk,
      incident_start, disclosed_at, earnings_warning, ops_unaffected, funds_safe_confirmed, summary, source_url,
      headline, cited_threat_ids_json
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  `;
  for (let i = 0; i < all_signals.length; i += 35) {
    const chunk = all_signals.slice(i, i + 35);
    const stmts = chunk.map((sig) =>
      env.DB.prepare(eqInsertSql).bind(
        sig.ticker,
        sig.index_name,
        sig.company_name,
        sig.exposure_type,
        sig.first_seen,
        sig.last_seen,
        sig.days_active,
        sig.current_ops_state,
        sig.stage,
        sig.disclosure_filed,
        sig.kill_switch_risk,
        sig.incident_start || null,
        sig.disclosed_at || null,
        sig.earnings_warning ? 1 : 0,
        sig.ops_unaffected ? 1 : 0,
        sig.funds_safe_confirmed ? 1 : 0,
        sig.summary || "",
        sig.source_url || "",
        sig.headline,
        JSON.stringify(sig.cited_threat_ids || [])
      )
    );
    await env.DB.batch(stmts);
  }

  const universeSize = getUniverseSummary().total;
  const digest = buildBriefDigest(uniqueItems, dbRows || [], pivot_index, geo_stats, nowIso, direct_victims);
  const briefResult = await resolveBriefWithFallback(env, digest, nowIso);

  const snapshotPayload = {
    generated_at_utc: nowIso,
    updated_at: nowIso,
    total_count: uniqueItems.length,
    stored_30d_count: (dbRows || []).length,
    universe_size: universeSize,
    direct_count: direct_victims.length,
    vendor_advisory_count: vendor_advisories.length,
    market_signals_count: direct_victims.length,
    feeds_ok_count: feedsOk.length,
    feeds_total_count: feedDefs.length,
    feed_stats: feedStats,
    profiles: DEFAULT_PROFILES,
    daily_brief: briefResult.daily_brief,
    direct_victims,
    vendor_advisories,
    market_signals: {
      universe_size: universeSize,
      generated_at: nowIso,
      direct_count: direct_victims.length,
      vendor_advisory_count: vendor_advisories.length,
      direct_victims,
      vendor_advisories,
    },
    pivot_index,
    geo_stats,
    threats: uniqueItems,
  };
  const payloadJson = JSON.stringify(snapshotPayload);
  const durationMs = Date.now() - startedAtMs;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO snapshots (key, payload_json, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at`
    ).bind("latest", payloadJson, nowIso),
    env.DB.prepare(
      `INSERT INTO ingest_runs (run_id, started_at, duration_ms, feeds_ok_json, feeds_failed_json, ai_status)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(runId, nowIso, durationMs, JSON.stringify(feedsOk), JSON.stringify(feedsFailed), briefResult.ai_status),
  ]);

  console.log(
    JSON.stringify({
      event: "ingest_complete",
      trigger,
      run_id: runId,
      duration_ms: durationMs,
      total_threats: uniqueItems.length,
      stored_30d: (dbRows || []).length,
      feeds_ok: feedsOk.length,
      feeds_failed: feedsFailed.length,
      snapshot_bytes: payloadJson.length,
      ai_status: briefResult.ai_status,
      ai_model: briefResult.model_id,
      ai_usage: briefResult.usage,
    })
  );

  return {
    run_id: runId,
    trigger,
    started_at: nowIso,
    duration_ms: durationMs,
    total_threats: uniqueItems.length,
    stored_30d: (dbRows || []).length,
    rw_intake_stats: rwIntakeStats,
    rw_group_cve_stats: rwGroupCveStats,
    feeds_ok: feedsOk,
    feeds_failed: feedsFailed,
    snapshot_bytes: payloadJson.length,
    ai_status: briefResult.ai_status,
    ai_model: briefResult.model_id,
    ai_usage: briefResult.usage,
    daily_brief: briefResult.daily_brief,
  };
}
