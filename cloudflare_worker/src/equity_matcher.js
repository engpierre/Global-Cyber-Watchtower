import universeData from "./equities_universe.json" with { type: "json" };

export const EQUITIES_UNIVERSE = Array.isArray(universeData) ? universeData : [];

const BY_TICKER = new Map();
const BY_CIK = new Map();
const ALIAS_MAP = new Map(); // normalized alias/name -> Set<ticker>

const GENERIC_SKIP_TERMS = new Set([
  "united states", "canada", "north america", "public company", "financial group",
  "general stores", "energy", "software", "systems", "networks", "security",
  "technology", "technologies", "communications", "solutions", "services",
  "global", "international", "american", "canadian", "first community",
  "principal", "progressive", "everest", "target", "apple", "oracle", "visa", "delta", "block", "square",
]);

function normPhrase(s) {
  return String(s || "")
    .toLowerCase()
    .replace(/['’]/g, "'")
    .replace(/[^a-z0-9'.&-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function addAliasKey(raw, ticker) {
  const k = normPhrase(raw);
  if (!k || k.length < 4 || GENERIC_SKIP_TERMS.has(k)) return;
  if (!ALIAS_MAP.has(k)) ALIAS_MAP.set(k, new Set());
  ALIAS_MAP.get(k).add(ticker);
}

for (const row of EQUITIES_UNIVERSE) {
  if (!row?.ticker) continue;
  const ticker = String(row.ticker).toUpperCase();
  BY_TICKER.set(ticker, row);
  if (row.cik) {
    const padded = String(row.cik).replace(/\D/g, "").padStart(10, "0");
    if (padded !== "0000000000") BY_CIK.set(padded, row);
  }
  addAliasKey(row.name, ticker);
  for (const a of row.aliases || []) addAliasKey(a, ticker);
}

export function getUniverseSummary() {
  const counts = { SP500: 0, SP400: 0, TSX: 0 };
  for (const r of EQUITIES_UNIVERSE) counts[r.index] = (counts[r.index] || 0) + 1;
  return { total: EQUITIES_UNIVERSE.length, counts };
}

export function getEquityMeta(ticker) {
  return BY_TICKER.get(String(ticker || "").toUpperCase()) || null;
}

const EXCHANGE_TAG_RE = /\b(?:NYSE|NASDAQ|TSX|TSXV)\s*:\s*([A-Z]{1,6}(?:[.-][A-Z]{1,3})?)\b/g;

function extractExchangeTags(text) {
  const hits = [];
  if (!text) return hits;
  EXCHANGE_TAG_RE.lastIndex = 0;
  let m;
  while ((m = EXCHANGE_TAG_RE.exec(text)) !== null) {
    const sym = m[1].toUpperCase();
    if (BY_TICKER.has(sym)) hits.push(BY_TICKER.get(sym));
    else if (BY_TICKER.has(`${sym}.TO`)) hits.push(BY_TICKER.get(`${sym}.TO`));
  }
  return hits;
}

function findAliasMatches(text) {
  const norm = normPhrase(text);
  if (!norm) return [];
  const tokens = norm.split(" ").filter(Boolean);
  const matchedTickers = new Set();
  for (let i = 0; i < tokens.length; i += 1) {
    let gram = "";
    const maxLen = Math.min(5, tokens.length - i);
    for (let len = 1; len <= maxLen; len += 1) {
      gram = len === 1 ? tokens[i] : `${gram} ${tokens[i + len - 1]}`;
      const hits = ALIAS_MAP.get(gram);
      if (hits) {
        for (const t of hits) matchedTickers.add(t);
      }
    }
  }
  return [...matchedTickers].map((t) => BY_TICKER.get(t)).filter(Boolean);
}

const NOT_RESTORED_RE = /\b(?:no restoration|not yet restored|still offline|remain offline|remains offline|remains down|without restoration|no timeline)\b/i;
const RESTORED_RE = /\b(?:restored|back online|systems? recovered|operations? resumed|fully operational|normal operations resumed)\b/i;
const OPS_FREEZE_RE = /\b(?:offline|outage|blackout|disrupted|disruption|shut down|shutdown|halted|halt|unable to access|portals? down|systems? down|billing down|401\(k\)|locks millions out|mandatory [^.]*blackout|trading blackout|taken [^.]*offline|took [^.]*offline|temporarily unavailable|ability to fulfill|suspended operations|manufacturing halted|lockout)\b/i;
const OPS_UNAFFECTED_RE = /(?:core operating systems|daily operations|bank'?s operations|company'?s operations|business operations)[^.!?]{0,70}?(?:were\s+not|are\s+not|not|did\s+not)\s+(?:impacted|affected|disrupted)|(?:did\s+not|has\s+not)\s+(?:affect|disrupt|impact)[^.!?]{0,45}?\boperations\b|\bno\s+(?:material\s+)?impact\s+on\b[^.!?]{0,45}?\boperations\b/i;
const FUNDS_SAFE_RE = /\bno\s+customer\s+funds|did\s+not\s+access\s+any\s+customer\s+funds|no\s+time[^.!?]{0,30}?customer\s+funds[^.!?]{0,20}?at\s+risk|customer\s+assets\s+remain\s+safe|savings\s+remain\s+secure/i;
const EARNINGS_WARN_RE = /(?:reasonably\s+likely\s+to\s+have\s+a\s+material\s+impact|reasonably\s+likely\s+to\s+materially\s+affect|material\s+impact\s+on[^.!?]{0,60}?(?:results\s+of\s+operations|financial\s+condition|revenue|earnings)|materially\s+affect[^.!?]{0,50}?(?:results|financial|revenue|earnings))/i;
const EARNINGS_NEGATION_RE = /\b(?:does\s+not\s+expect|do\s+not\s+expect|not\s+reasonably\s+likely|not\s+expect|has\s+not\s+had\s+a\s+material|no\s+material\s+impact|long-term\s+financial\s+condition)\b/i;
const KILL_SWITCH_RE = /\b(?:stolen customer funds|misappropriated funds|accounting restatement|restatement of financial|insolvency|bankruptcy|chapter 11|regulatory license suspen|license revoked|cease trading order)\b/i;
const ACTIVE_EXPLOIT_RE = /\b(?:zero[- ]day|actively exploited|in the wild|exploited|kev|outage|rce|wormable|mass exploit)\b/i;
const PLAN_SPONSOR_BLACKOUT_RE =
  /\b(?:401\(k\)s?|retirement[- ]plans?|benefit\s+plans?|defined[- ]contribution)\b[^.!?]{0,90}?\b(?:blackouts?|locked\s+out|staff\s+locked\s+out|employees?\s+locked\s+out|trading\s+blackout)\b|\b(?:blackouts?|locked\s+out)\b[^.!?]{0,90}?\b(?:401\(k\)s?|retirement[- ]plans?|benefit\s+plans?)\b/i;
const PROVIDER_ATTRIBUTION_RE =
  /\b(?:tied\s+to|due\s+to|prompted\s+by|caused\s+by|following|until|leaves?\s+[^.!?]{0,70}?\b(?:staff|employees?|workers?)\s+locked\s+out|brings\s+back\s+systems|recordkeeper|401\(k\)\s+provider|retirement\s+(?:account\s+)?provider)\b/i;
const PROVIDER_ACTION_RE =
  /\b([a-z0-9'.&-]+(?:\s+[a-z0-9'.&-]+){0,3})\s+(?:cyberattack|outage|breach|incident|brings\s+back\s+systems|took\s+[^.!?]{0,30}?offline)\b/gi;

const MONTH_MAP = {
  jan: 0, january: 0, feb: 1, february: 1, mar: 2, march: 2, apr: 3, april: 3,
  may: 4, jun: 5, june: 5, jul: 6, july: 6, aug: 7, august: 7,
  sep: 8, sept: 8, september: 8, oct: 9, october: 9, nov: 10, november: 10, dec: 11, december: 11,
};
const WORD_NUMS = {
  one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14,
};

const EXPLICIT_DATE_RE =
  /(?:since|on|beginning|started|detected\s+on|offline\s+since|offline\s+on|late\s+on|identified[^.!?]{0,35}?\bon|found[^.!?]{0,35}?\bon|around|about)\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,\s*(202\d))?/gi;
const DURATION_DAYS_RE =
  /\b(?:for|after)\s+(two|three|four|five|six|seven|eight|nine|ten|\d{1,2})\s+(?:consecutive\s+|straight\s+)?days\b/gi;

export function extractIncidentStartDate(text, pubIso = "", nowMs = Date.now()) {
  const txt = String(text || "");
  if (!txt) return "";

  const pubStr = String(pubIso || "").trim();
  const parsedPubMs = pubStr
    ? Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(pubStr) ? `${pubStr}T12:00:00Z` : pubStr.includes("T") ? `${pubStr.slice(0, 19)}Z` : pubStr)
    : NaN;
  const refMs = Number.isFinite(parsedPubMs) ? parsedPubMs : nowMs;
  const refDate = new Date(refMs);
  const minAllowedMs = refMs - 45 * 24 * 60 * 60 * 1000;
  const candidates = [];

  EXPLICIT_DATE_RE.lastIndex = 0;
  let m;
  while ((m = EXPLICIT_DATE_RE.exec(txt)) !== null) {
    const mon = MONTH_MAP[m[1].toLowerCase()];
    const day = parseInt(m[2], 10);
    if (mon === undefined || day < 1 || day > 31) continue;
    let year = m[3] ? parseInt(m[3], 10) : refDate.getUTCFullYear();
    let candMs = Date.UTC(year, mon, day, 12, 0, 0);
    if (!m[3] && candMs > nowMs + 24 * 60 * 60 * 1000) {
      candMs = Date.UTC(year - 1, mon, day, 12, 0, 0);
    }
    if (candMs <= nowMs + 12 * 60 * 60 * 1000 && candMs >= minAllowedMs) {
      candidates.push(candMs);
    }
  }

  DURATION_DAYS_RE.lastIndex = 0;
  while ((m = DURATION_DAYS_RE.exec(txt)) !== null) {
    const rawNum = m[1].toLowerCase();
    const nDays = WORD_NUMS[rawNum] || parseInt(rawNum, 10);
    if (!Number.isFinite(nDays) || nDays < 2 || nDays > 30) continue;
    const candMs = refMs - (nDays - 1) * 24 * 60 * 60 * 1000;
    if (candMs <= nowMs && candMs >= minAllowedMs) {
      candidates.push(candMs);
    }
  }

  if (!candidates.length) return "";
  const earliestMs = Math.min(...candidates);
  return new Date(earliestMs).toISOString().slice(0, 10);
}

export function classifyOpsState(threat, bodyText = "") {
  const cat = String(threat.category || "").toUpperCase();
  const txt = [bodyText, threat.body_text, threat.title, threat.summary, threat.product].filter(Boolean).join(" ");
  const sentences = txt.split(/(?<=[.!?])\s+/).filter(Boolean);

  const killSwitchRisk = KILL_SWITCH_RE.test(txt);
  const fundsSafeConfirmed = sentences.some((s) => FUNDS_SAFE_RE.test(s));
  const opsUnaffected = sentences.some((s) => OPS_UNAFFECTED_RE.test(s));

  let earningsWarning = false;
  for (const s of sentences) {
    if (EARNINGS_WARN_RE.test(s) && !EARNINGS_NEGATION_RE.test(s)) {
      earningsWarning = true;
      break;
    }
  }

  const hasFreezeSentence = sentences.some((s) => OPS_FREEZE_RE.test(s) && !OPS_UNAFFECTED_RE.test(s));
  const hasRestoredSentence = sentences.some((s) => RESTORED_RE.test(s) && !NOT_RESTORED_RE.test(s));

  let opsState = "LEAK_ONLY";
  if (opsUnaffected && !hasFreezeSentence) {
    opsState = "LEAK_ONLY";
  } else if (hasRestoredSentence && !hasFreezeSentence) {
    opsState = "RESTORED";
  } else if (hasFreezeSentence) {
    opsState = "OPS_FREEZE";
  } else if (cat === "SEC_8K" || cat === "TSX_WIRE") {
    opsState = "OFFICIAL_DISCLOSURE";
  }

  const extractedStart = extractIncidentStartDate(txt, threat.published_at || "");

  return {
    ops_state: opsState,
    kill_switch_risk: killSwitchRisk,
    earnings_warning: earningsWarning,
    ops_unaffected: opsUnaffected,
    funds_safe_confirmed: fundsSafeConfirmed,
    incident_start: extractedStart || null,
  };
}

export function matchThreatToEquities(threat) {
  const cat = String(threat.category || "").toUpperCase();
  const title = String(threat.title || "");
  const summary = String(threat.summary || "");
  const bodyText = String(threat.body_text || "");
  const vendor = String(threat.vendor || "");
  const fullText = `${title} ${summary} ${bodyText}`;

  const matched = new Map(); // ticker -> exposure_type

  // 1. Direct SEC CIK match (100% deterministic for SEC 8-K)
  if (threat.cik) {
    const padded = String(threat.cik).replace(/\D/g, "").padStart(10, "0");
    const hit = BY_CIK.get(padded);
    if (hit) matched.set(hit.ticker, "DIRECT_VICTIM");
  }

  // 2. Explicit exchange tag match (NYSE: / NASDAQ: / TSX: TICKER)
  for (const hit of extractExchangeTags(fullText)) {
    if (!matched.has(hit.ticker)) matched.set(hit.ticker, "DIRECT_VICTIM");
  }

  // 3. Direct victim sources (Option-1 strict anti-noise boundaries)
  if (cat === "SEC_8K" || cat === "TSX_WIRE") {
    const primaryCandidates = [
      ...findAliasMatches(vendor),
      ...findAliasMatches(title),
      ...findAliasMatches(summary),
    ];
    for (const hit of primaryCandidates) {
      matched.set(hit.ticker, "DIRECT_VICTIM");
    }
  } else if (cat === "RANSOMWARE") {
    // Match ONLY explicit victim name (vendor), never gang name or leak-site summary blurb
    for (const hit of findAliasMatches(vendor)) {
      matched.set(hit.ticker, "DIRECT_VICTIM");
    }
  } else if (cat === "CYBER_PRESS") {
    const titleLow = title.toLowerCase();
    for (const hit of findAliasMatches(title)) {
      if (hit.is_tech_vendor) {
        if (/\b(company breached|vendor breached|suffers cyberattack|suffers ransomware|suffers outage|discloses breach|systems offline|portals offline|outage at)\b/.test(titleLow)) {
          matched.set(hit.ticker, "DIRECT_VICTIM");
        }
      } else {
        matched.set(hit.ticker, "DIRECT_VICTIM");
      }
    }
    // Fallback: match multi-word non-vendor company names in opening lead of summary only if headline had no match
    if (!matched.size) {
      const summaryLead = summary.slice(0, 150);
      for (const hit of findAliasMatches(summaryLead)) {
        if (!hit.is_tech_vendor && hit.name.includes(" ") && !matched.has(hit.ticker)) {
          matched.set(hit.ticker, "DIRECT_VICTIM");
        }
      }
    }
    // Downstream 401(k)/benefit plan-sponsor contagion guard: keep only the offline provider/recordkeeper
    if (PLAN_SPONSOR_BLACKOUT_RE.test(fullText) && PROVIDER_ATTRIBUTION_RE.test(fullText)) {
      matched.clear();
      if (/\bprincipal(?:\s+financial)?\b/i.test(fullText) && BY_TICKER.has("PFG")) {
        matched.set("PFG", "DIRECT_VICTIM");
      }
      PROVIDER_ACTION_RE.lastIndex = 0;
      let pm;
      while ((pm = PROVIDER_ACTION_RE.exec(fullText)) !== null) {
        for (const hit of findAliasMatches(pm[1])) {
          matched.set(hit.ticker, "DIRECT_VICTIM");
        }
      }
    }
  }

  // 4. Tech-vendor product exploitation (Option 1 strict: active exploitation / KEV / zero-day / high EPSS ONLY)
  const epss = Number(threat.epss_prob || 0);
  const isActiveVendorFlaw =
    cat === "KEV" ||
    ((cat === "CRITICAL_CVE" || cat === "ICS" || cat === "CYBER_PRESS" || cat === "CCCS") &&
      (epss >= 50 || ACTIVE_EXPLOIT_RE.test(fullText)));

  if (isActiveVendorFlaw) {
    const prodHits = [...findAliasMatches(vendor), ...findAliasMatches(title)];
    for (const hit of prodHits) {
      if (hit.is_tech_vendor && !matched.has(hit.ticker)) {
        matched.set(hit.ticker, "VENDOR_PRODUCT");
      }
    }
  }

  const tickers = [...matched.keys()];
  if (!tickers.length) {
    return {
      tickers: [],
      exposure_type: null,
      ops_state: null,
      kill_switch_risk: false,
      earnings_warning: false,
      ops_unaffected: false,
      funds_safe_confirmed: false,
      incident_start: null,
    };
  }

  const hasDirect = [...matched.values()].includes("DIRECT_VICTIM");
  const cls = classifyOpsState(threat, bodyText);

  return {
    tickers,
    exposure_type: hasDirect ? "DIRECT_VICTIM" : "VENDOR_PRODUCT",
    ops_state: cls.ops_state,
    kill_switch_risk: cls.kill_switch_risk,
    earnings_warning: cls.earnings_warning,
    ops_unaffected: cls.ops_unaffected,
    funds_safe_confirmed: cls.funds_safe_confirmed,
    incident_start: cls.incident_start,
  };
}

function parseDayOrIsoMs(raw, fallbackMs) {
  const s = String(raw || "").trim();
  if (!s) return fallbackMs;
  const norm = /^\d{4}-\d{2}-\d{2}$/.test(s) ? `${s}T12:00:00Z` : (s.includes("T") ? (s.endsWith("Z") ? s : `${s.slice(0, 19)}Z`) : s);
  const ms = Date.parse(norm);
  return Number.isFinite(ms) ? ms : fallbackMs;
}

function dayDiffInclusive(startIso, nowIso) {
  const sMatch = String(startIso || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
  const nMatch = String(nowIso || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!sMatch || !nMatch) return 1;
  const sMs = Date.UTC(Number(sMatch[1]), Number(sMatch[2]) - 1, Number(sMatch[3]));
  const nMs = Date.UTC(Number(nMatch[1]), Number(nMatch[2]) - 1, Number(nMatch[3]));
  return Math.max(1, Math.round((nMs - sMs) / 86400000) + 1);
}

export function buildEquitySignalsRollup(dbRows, nowIso) {
  const nowMs = Date.parse(nowIso) || Date.now();
  const cutoff14dMs = nowMs - 14 * 24 * 60 * 60 * 1000;
  const byTicker = new Map();

  for (const r of dbRows || []) {
    let tickers = [];
    try {
      tickers = JSON.parse(r.tickers_json || "[]");
    } catch {}
    if (!Array.isArray(tickers) || !tickers.length) continue;

    const pubMs = parseDayOrIsoMs(r.published_at, NaN);
    const disclosedMs = parseDayOrIsoMs(r.disclosed_at || r.published_at, Number.isFinite(pubMs) ? pubMs : nowMs);
    const seenMs = parseDayOrIsoMs(r.last_seen, nowMs);
    const refMs = Number.isFinite(pubMs) ? pubMs : seenMs;
    if (refMs < cutoff14dMs) continue;

    const incStartMs = parseDayOrIsoMs(r.incident_start, disclosedMs);
    const cat = String(r.category || "").toUpperCase();
    const ops = String(r.ops_state || "LEAK_ONLY");
    const expType = String(r.exposure_type || "DIRECT_VICTIM");
    const kill = Number(r.kill_switch_risk || 0) ? 1 : 0;
    const warn = Number(r.earnings_warning || 0) ? 1 : 0;
    const unaff = Number(r.ops_unaffected || 0) ? 1 : 0;
    const fundsSafe = Number(r.funds_safe_confirmed || 0) ? 1 : 0;

    for (const t of tickers) {
      const sym = String(t).toUpperCase();
      if (!BY_TICKER.has(sym)) continue;
      let acc = byTicker.get(sym);
      if (!acc) {
        acc = {
          ticker: sym,
          meta: BY_TICKER.get(sym),
          incStartMs,
          disclosedMs,
          lastMs: refMs,
          cats: new Set(),
          opsEvents: [],
          hasDirect: false,
          killSwitch: 0,
          earningsWarning: 0,
          opsUnaffected: 0,
          fundsSafeConfirmed: 0,
          bestTitle: String(r.title || ""),
          bestSummary: String(r.summary || ""),
          bestUrl: String(r.raw_url || ""),
          bestPriority: -1,
          citedIds: new Set(),
        };
        byTicker.set(sym, acc);
      }
      if (incStartMs < acc.incStartMs) acc.incStartMs = incStartMs;
      if (disclosedMs < acc.disclosedMs) acc.disclosedMs = disclosedMs;
      if (refMs > acc.lastMs) acc.lastMs = refMs;
      acc.cats.add(cat);
      acc.opsEvents.push({ ops, tsMs: refMs });
      if (expType === "DIRECT_VICTIM") acc.hasDirect = true;
      if (kill) acc.killSwitch = 1;
      if (warn) acc.earningsWarning = 1;
      if (unaff) acc.opsUnaffected = 1;
      if (fundsSafe) acc.fundsSafeConfirmed = 1;
      acc.citedIds.add(String(r.id));

      const prio =
        (expType === "DIRECT_VICTIM" ? 100 : 10) +
        (cat === "SEC_8K" || cat === "TSX_WIRE" ? 45 : cat === "CYBER_PRESS" ? 25 : 0) +
        (ops === "OPS_FREEZE" ? 30 : ops === "OFFICIAL_DISCLOSURE" ? 20 : ops === "LEAK_ONLY" ? 10 : 5) +
        (String(r.summary || "").length > 100 ? 10 : 0);
      if (prio > acc.bestPriority) {
        acc.bestPriority = prio;
        acc.bestTitle = String(r.title || "");
        acc.bestSummary = String(r.summary || "");
        acc.bestUrl = String(r.raw_url || "");
      }
    }
  }

  const stateRank = { OPS_FREEZE: 0, OFFICIAL_DISCLOSURE: 1, RESTORED: 2, LEAK_ONLY: 3 };
  const directVictims = [];
  const vendorAdvisories = [];

  for (const acc of byTicker.values()) {
    let latestFreezeMs = -1;
    let latestRestoredMs = -1;
    const hasDisclosure = acc.cats.has("SEC_8K") || acc.cats.has("TSX_WIRE");
    let hasFreeze = false;
    let hasOpsUnaffected = acc.opsUnaffected === 1;
    for (const ev of acc.opsEvents) {
      if (ev.ops === "OPS_FREEZE") {
        hasFreeze = true;
        if (ev.tsMs > latestFreezeMs) latestFreezeMs = ev.tsMs;
      } else if (ev.ops === "RESTORED") {
        if (ev.tsMs > latestRestoredMs) latestRestoredMs = ev.tsMs;
      }
    }

    // Sticky precedence: RESTORED (if newer than latest freeze) > OPS_FREEZE > OFFICIAL_DISCLOSURE > LEAK_ONLY
    let currentOpsState = "LEAK_ONLY";
    if (latestRestoredMs > latestFreezeMs && latestRestoredMs > 0) {
      currentOpsState = "RESTORED";
    } else if (hasFreeze) {
      currentOpsState = "OPS_FREEZE";
    } else if (hasOpsUnaffected) {
      currentOpsState = "LEAK_ONLY";
    } else if (hasDisclosure) {
      currentOpsState = "OFFICIAL_DISCLOSURE";
    }

    let stage = "STAGE_1_OUTAGE";
    if (hasDisclosure) stage = "STAGE_3_DISCLOSURE";
    else if (acc.cats.has("CYBER_PRESS")) stage = "STAGE_2_CYBER_PRESS";

    const incStartIso = new Date(acc.incStartMs).toISOString().slice(0, 10);
    const disclosedIso = new Date(acc.disclosedMs).toISOString().slice(0, 10);
    const lastIso = new Date(acc.lastMs).toISOString();
    const earliestAnchorIso = incStartIso <= disclosedIso ? incStartIso : disclosedIso;
    const daysActive = dayDiffInclusive(currentOpsState === "OPS_FREEZE" ? earliestAnchorIso : disclosedIso, nowIso);
    const daysDisclosed = dayDiffInclusive(disclosedIso, nowIso);

    const isVendorPlatformFreeze = acc.meta.is_tech_vendor && currentOpsState === "OPS_FREEZE";
    const isDirect = acc.hasDirect || isVendorPlatformFreeze;

    const record = {
      ticker: acc.ticker,
      index_name: acc.meta.index,
      company_name: acc.meta.name,
      exposure_type: isDirect ? "DIRECT_VICTIM" : "VENDOR_PRODUCT",
      incident_start: incStartIso,
      disclosed_at: disclosedIso,
      first_seen: incStartIso,
      last_seen: lastIso,
      days_active: daysActive,
      days_disclosed: daysDisclosed,
      current_ops_state: currentOpsState,
      stage,
      disclosure_filed: hasDisclosure ? 1 : 0,
      earnings_warning: Boolean(acc.earningsWarning),
      ops_unaffected: Boolean(acc.opsUnaffected),
      funds_safe_confirmed: Boolean(acc.fundsSafeConfirmed),
      kill_switch_risk: acc.killSwitch,
      headline: acc.bestTitle.slice(0, 220),
      summary: acc.bestSummary.slice(0, 420),
      source_url: acc.bestUrl,
      cited_threat_ids: [...acc.citedIds],
    };

    if (isDirect) directVictims.push(record);
    else vendorAdvisories.push(record);
  }

  const sortSignals = (a, b) => {
    const sr = (stateRank[a.current_ops_state] ?? 9) - (stateRank[b.current_ops_state] ?? 9);
    if (sr !== 0) return sr;
    return Number(b.earnings_warning) - Number(a.earnings_warning) || b.days_active - a.days_active || b.cited_threat_ids.length - a.cited_threat_ids.length;
  };
  directVictims.sort(sortSignals);
  vendorAdvisories.sort(sortSignals);

  return {
    direct_victims: directVictims,
    vendor_advisories: vendorAdvisories,
    all_signals: [...directVictims, ...vendorAdvisories],
  };
}
