export const PRIMARY_MODEL = "@cf/zai-org/glm-4.7-flash";
export const FALLBACK_MODEL = "@cf/openai/gpt-oss-20b";

const SYSTEM_PROMPT =
  "You are a factual cybersecurity briefing analyst writing in concise military BLUF (Bottom Line Up Front) format. Use ONLY the provided JSON digest. Never invent CVEs, companies, statistics, or dates. Separate Confirmed advisories/filings and OPS_FREEZE outages from Claimed ransomware leaks (LEAK_ONLY), and cite relevant threat IDs in [ID] brackets when referencing incidents. Plain executive tone, zero hype; informational OSINT only.";

const BRIEF_JSON_SCHEMA = {
  type: "object",
  properties: {
    headline: { type: "string" },
    bluf: { type: "string" },
    situation: { type: "string" },
    operational_impact: { type: "string" },
    five_eyes_ot_exposure: { type: "string" },
    recommended_posture: { type: "string" },
    cited_ids: {
      type: "array",
      items: { type: "string" },
    },
    equity_radar: {
      type: "array",
      items: {
        type: "object",
        properties: {
          ticker: { type: "string" },
          ops_state: { type: "string" },
          days_active: { type: "integer" },
          summary: { type: "string" },
          cited_ids: { type: "array", items: { type: "string" } },
        },
        required: ["ticker", "ops_state", "days_active", "summary", "cited_ids"],
        additionalProperties: false,
      },
    },
  },
  required: [
    "headline",
    "bluf",
    "situation",
    "operational_impact",
    "five_eyes_ot_exposure",
    "recommended_posture",
    "cited_ids",
  ],
  additionalProperties: false,
};

function computeLinkCountMap(pivotIndex) {
  const counts = new Map();
  for (const bucket of ["cves", "suppliers", "companies", "actors"]) {
    const entries = Object.values(pivotIndex?.[bucket] || {});
    for (const ent of entries) {
      const ids = Array.isArray(ent?.ids) ? ent.ids : [];
      if (ids.length < 2) continue;
      for (const id of ids) {
        counts.set(id, (counts.get(id) || 0) + (ids.length - 1));
      }
    }
  }
  return counts;
}

export function buildBriefDigest(uniqueItems, dbRows, pivotIndex, geoStats, nowIso, marketSignals = []) {
  const nowMs = Date.parse(nowIso) || Date.now();
  const cutoff24hMs = nowMs - 24 * 60 * 60 * 1000;
  const cutoff24hDay = new Date(cutoff24hMs).toISOString().slice(0, 10);

  let confirmedCount = 0;
  let claimedCount = 0;
  let icsOtCount = 0;
  let tsxCount = 0;
  let cccsCount = 0;
  let fiveEyesCount = 0;
  const FIVE_EYES = new Set(["CA", "US", "UK", "GB", "AU", "NZ"]);
  const tsxSamples = [];
  const sectorCounts = {
    "Defense & Aerospace": 0,
    "Energy & Grid": 0,
    Telecom: 0,
    "Transport/Maritime": 0,
    "OT/ICS": 0,
  };
  const fveyOtItems = [];
  for (const it of uniqueItems) {
    if (it.status === "CONFIRMED") confirmedCount += 1;
    else if (it.status === "CLAIMED") claimedCount += 1;
    if (it.category === "ICS") icsOtCount += 1;
    if (it.category === "TSX_WIRE") {
      tsxCount += 1;
      if (tsxSamples.length < 3) tsxSamples.push({ id: it.id, title: it.title });
    }
    if (it.category === "CCCS") cccsCount += 1;
    const isFvey = Boolean(it.five_eyes) || FIVE_EYES.has(String(it.country_code || "").toUpperCase());
    if (isFvey) fiveEyesCount += 1;
    const tags = Array.isArray(it.sector_tags) ? it.sector_tags : [];
    for (const tag of tags) {
      if (Object.prototype.hasOwnProperty.call(sectorCounts, tag)) {
        sectorCounts[tag] += 1;
      }
    }
    if ((isFvey && tags.length > 0) || tags.includes("OT/ICS") || it.category === "ICS") {
      if (fveyOtItems.length < 6) {
        fveyOtItems.push({
          id: it.id,
          title: it.title,
          country_iso: it.country_code || "US",
          sector_tags: tags,
        });
      }
    }
  }

  let new24h = 0;
  for (const r of dbRows || []) {
    const fsMs = Date.parse(String(r.first_seen || ""));
    const pubDay = String(r.published_at || "").slice(0, 10);
    if ((!Number.isNaN(fsMs) && fsMs >= cutoff24hMs) || (pubDay && pubDay >= cutoff24hDay)) {
      new24h += 1;
    }
  }

  const topRegions = Object.entries(geoStats?.regions || {})
    .filter(([rid]) => rid !== "global")
    .map(([rid, info]) => ({
      region: info.label || rid,
      targeted: Number(info.targeted || 0),
      advisories: Number(info.advisories || 0),
      total: Number(info.targeted || 0) + Number(info.advisories || 0),
    }))
    .sort((a, b) => b.total - a.total)
    .slice(0, 4);

  const topSuppliers = Object.entries(pivotIndex?.suppliers || {})
    .map(([slug, ent]) => ({
      slug,
      label: ent.label || slug,
      count: Array.isArray(ent.ids) ? ent.ids.length : 0,
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, 5);

  const linkCounts = computeLinkCountMap(pivotIndex);
  const statusWeight = { CONFIRMED: 2, CLAIMED: 1, REPORTED: 0 };

  const sorted = [...uniqueItems].sort((a, b) => {
    const epssDiff = Number(b.epss_prob || 0) - Number(a.epss_prob || 0);
    if (Math.abs(epssDiff) > 0.001) return epssDiff;
    const linkDiff = (linkCounts.get(b.id) || 0) - (linkCounts.get(a.id) || 0);
    if (linkDiff !== 0) return linkDiff;
    return (statusWeight[b.status] ?? 0) - (statusWeight[a.status] ?? 0);
  });

  const topItems = sorted.slice(0, 15).map((it) => ({
    id: it.id,
    source: it.source,
    title: it.title,
    verification_status: it.status,
    epss_score: it.epss_prob ?? null,
    country_iso: it.country_code || "US",
    suppliers: it.entities?.suppliers || [],
    companies: it.entities?.companies || [],
  }));

  const topEquities = (marketSignals || []).slice(0, 5).map((eq) => ({
    ticker: eq.ticker,
    company_name: eq.company_name,
    index: eq.index_name,
    exposure_type: eq.exposure_type,
    ops_state: eq.current_ops_state,
    days_active: Number(eq.days_active || 1),
    stage: eq.stage,
    headline: eq.headline,
    cited_ids: (eq.cited_threat_ids || []).slice(0, 4),
  }));

  return {
    generated_at_utc: nowIso,
    counts: {
      total_active: uniqueItems.length,
      stored_30d: (dbRows || []).length,
      new_24h: new24h,
      confirmed_count: confirmedCount,
      claimed_count: claimedCount,
      ics_ot_count: icsOtCount,
      cccs_canada_count: cccsCount,
      tsx_wire_count: tsxCount,
      five_eyes_count: fiveEyesCount,
      ot_ics_count: sectorCounts["OT/ICS"],
      traded_equities_count: (marketSignals || []).length,
    },
    sector_counts: sectorCounts,
    fvey_ot_items: fveyOtItems,
    tsx_disclosures: tsxSamples,
    top_regions: topRegions,
    top_suppliers: topSuppliers,
    market_signals: topEquities,
    top_items: topItems,
  };
}

function clampHeadline(text, maxLen = 110) {
  const s = String(text || "").replace(/\s+/g, " ").trim();
  if (s.length <= maxLen) return s;
  const trimmed = s.slice(0, maxLen - 1).replace(/\s+\S*$/, "").replace(/[,;:\s-]+$/, "");
  return `${trimmed || s.slice(0, maxLen - 1)}…`;
}

export function validateBriefPayload(rawObj, validIds, validEquityIds = null) {
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) {
    throw new Error("brief_not_object");
  }
  const requiredStr = [
    "headline",
    "bluf",
    "situation",
    "operational_impact",
    "five_eyes_ot_exposure",
    "recommended_posture",
  ];
  const clean = {};
  for (const k of requiredStr) {
    const val = typeof rawObj[k] === "string" ? rawObj[k].replace(/\s+/g, " ").trim() : "";
    if (!val) throw new Error(`missing_or_empty_${k}`);
    clean[k] = k === "headline" ? clampHeadline(val, 110) : val;
  }
  clean.top_signal = clean.bluf;
  clean.vendor_focus = clean.five_eyes_ot_exposure;
  clean.confirmed_vs_claimed = clean.situation;

  const validSet = validIds instanceof Set ? validIds : new Set(validIds || []);
  const eqValidSet = validEquityIds instanceof Set ? validEquityIds : validSet;
  const rawCited = Array.isArray(rawObj.cited_ids) ? rawObj.cited_ids : [];
  const deduped = [];
  const seen = new Set();
  for (const id of rawCited) {
    if (typeof id !== "string") continue;
    const trimmed = id.trim();
    if (validSet.has(trimmed) && !seen.has(trimmed)) {
      seen.add(trimmed);
      deduped.push(trimmed);
    }
  }
  if (deduped.length === 0) {
    throw new Error("no_valid_citations");
  }
  clean.cited_ids = deduped;

  const equityRadar = [];
  if (Array.isArray(rawObj.equity_radar)) {
    for (const item of rawObj.equity_radar.slice(0, 6)) {
      if (!item || typeof item !== "object") continue;
      const ticker = typeof item.ticker === "string" ? item.ticker.trim().toUpperCase() : "";
      const opsState = typeof item.ops_state === "string" ? item.ops_state.trim().toUpperCase() : "";
      const summary = typeof item.summary === "string" ? item.summary.replace(/\s+/g, " ").trim() : "";
      const daysActive = Math.max(1, Math.round(Number(item.days_active || 1)));
      const itemCited = [];
      const seenItemCited = new Set();
      for (const cid of Array.isArray(item.cited_ids) ? item.cited_ids : []) {
        if (typeof cid !== "string") continue;
        const tr = cid.trim();
        if (eqValidSet.has(tr) && !seenItemCited.has(tr)) {
          seenItemCited.add(tr);
          itemCited.push(tr);
        }
      }
      if (ticker && opsState && summary && itemCited.length > 0) {
        equityRadar.push({
          ticker,
          ops_state: opsState,
          days_active: daysActive,
          summary,
          cited_ids: itemCited,
        });
      }
    }
  }
  if (equityRadar.length > 0) {
    clean.equity_radar = equityRadar;
  }
  return clean;
}

function extractAiJsonObject(res) {
  if (!res) throw new Error("empty_ai_response");

  const parsedCandidate = res?.choices?.[0]?.message?.parsed;
  if (parsedCandidate && typeof parsedCandidate === "object") {
    return parsedCandidate;
  }
  if (res?.response && typeof res.response === "object" && !Array.isArray(res.response)) {
    return res.response;
  }

  const textCandidate =
    res?.choices?.[0]?.message?.content ??
    (typeof res?.response === "string" ? res.response : null) ??
    res?.output_text ??
    null;

  if (typeof textCandidate !== "string" || !textCandidate.trim()) {
    if (res?.choices?.[0]?.finish_reason === "length") {
      throw new Error("reasoning_token_limit");
    }
    throw new Error("missing_ai_content");
  }

  let s = textCandidate.trim();
  s = s.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
  try {
    return JSON.parse(s);
  } catch {
    const firstBrace = s.indexOf("{");
    const lastBrace = s.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      return JSON.parse(s.slice(firstBrace, lastBrace + 1));
    }
    throw new Error("invalid_ai_json");
  }
}

function isModelUnavailableError(err) {
  const msg = String(err instanceof Error ? err.message : err).toLowerCase();
  return (
    msg.includes("not found") ||
    msg.includes("unavailable") ||
    msg.includes("no such model") ||
    msg.includes("does not exist") ||
    msg.includes("unknown model") ||
    msg.includes("model not enabled") ||
    msg.includes("404")
  );
}

export async function generateDailyBrief(env, digest) {
  if (!env?.AI || typeof env.AI.run !== "function") {
    throw new Error("ai_binding_missing");
  }

  const validIds = new Set((digest?.top_items || []).map((it) => it.id));
  for (const tx of digest?.tsx_disclosures || []) {
    if (tx?.id) validIds.add(tx.id);
  }
  for (const fo of digest?.fvey_ot_items || []) {
    if (fo?.id) validIds.add(fo.id);
  }
  const validEquityIds = new Set(validIds);
  for (const eq of digest?.market_signals || []) {
    for (const cid of eq.cited_ids || []) validEquityIds.add(cid);
  }
  const userContent =
    "Summarize this grounded threat intelligence digest strictly in the 5-part military BLUF JSON schema (keep each field concise, 1–2 sentences). Cite only `id` strings present in `top_items`, `tsx_disclosures`, or `fvey_ot_items` inside `cited_ids` (and reference key IDs in brackets like [ID] inside operational_impact/situation/five_eyes_ot_exposure). In `five_eyes_ot_exposure`, cite verified counts from `counts.five_eyes_count` and `sector_counts` plus matching [ID]s from `fvey_ot_items` (or explicitly state 'No confirmed OT/ICS disruptions in current cycle' if `ot_ics_count` is 0). Include TSX/Canadian disclosures in situation if non-zero, and separate OPS_FREEZE from LEAK_ONLY in operational_impact. If `market_signals` is non-empty, summarize the highest-impact traded tickers in `equity_radar` citing only their listed `cited_ids`.\n\n" +
    JSON.stringify(digest);

  const baseInput = {
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: userContent },
    ],
    temperature: 0.1,
    max_tokens: 2200,
    response_format: {
      type: "json_schema",
      json_schema: BRIEF_JSON_SCHEMA,
    },
  };

  let modelUsed = PRIMARY_MODEL;
  let res;
  try {
    res = await env.AI.run(PRIMARY_MODEL, {
      ...baseInput,
      chat_template_kwargs: { enable_thinking: false },
    });
  } catch (err) {
    if (!isModelUnavailableError(err)) throw err;
    modelUsed = FALLBACK_MODEL;
    res = await env.AI.run(FALLBACK_MODEL, baseInput);
  }

  const rawObj = extractAiJsonObject(res);
  const payload = validateBriefPayload(rawObj, validIds, validEquityIds);
  const usage = {
    prompt_tokens: Number(res?.usage?.prompt_tokens || 0),
    completion_tokens: Number(res?.usage?.completion_tokens || 0),
    total_tokens: Number(res?.usage?.total_tokens || 0),
    neurons: res?.usage?.neurons != null ? Math.round(Number(res.usage.neurons) * 100) / 100 : null,
  };
  return { model_id: modelUsed, payload, usage };
}

function sanitizeShortReason(err) {
  const raw = err instanceof Error ? err.message : String(err || "unknown");
  const slug = raw
    .toLowerCase()
    .replace(/[^a-z0-9_.:-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 52);
  return slug || "ai_error";
}

export async function resolveBriefWithFallback(env, digest, nowIso) {
  const briefDate = String(nowIso).slice(0, 10);
  try {
    const { model_id, payload, usage } = await generateDailyBrief(env, digest);
    const fullBrief = {
      ...payload,
      brief_date: briefDate,
      model_id,
      generated_at_utc: nowIso,
      stale: false,
      usage,
    };

    if (env?.DB) {
      await env.DB.prepare(
        `INSERT INTO daily_briefs (brief_date, model_id, payload_json, neurons_used, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(brief_date) DO UPDATE SET
           model_id=excluded.model_id,
           payload_json=excluded.payload_json,
           neurons_used=excluded.neurons_used,
           created_at=excluded.created_at`
      )
        .bind(briefDate, model_id, JSON.stringify(fullBrief), Math.round(Number(usage.neurons ?? usage.total_tokens ?? 0)), nowIso)
        .run();
    }

    return {
      ai_status: "ok",
      model_id,
      usage,
      daily_brief: fullBrief,
    };
  } catch (err) {
    const reason = sanitizeShortReason(err);
    const aiStatus = `fallback:${reason}`;
    console.error(JSON.stringify({ event: "ai_brief_fallback", ai_status: aiStatus, error: String(err) }));

    let staleBrief = null;
    try {
      if (env?.DB) {
        const cached = await env.DB.prepare(
          "SELECT brief_date, model_id, payload_json, created_at FROM daily_briefs ORDER BY created_at DESC LIMIT 1"
        ).first();
        if (cached?.payload_json && cached?.created_at) {
          const ageMs = (Date.parse(nowIso) || Date.now()) - Date.parse(cached.created_at);
          if (!Number.isNaN(ageMs) && ageMs <= 72 * 60 * 60 * 1000) {
            const parsed = JSON.parse(cached.payload_json);
            staleBrief = { ...parsed, stale: true };
          }
        }
      }
    } catch {
      staleBrief = null;
    }

    return {
      ai_status: aiStatus,
      model_id: staleBrief?.model_id || null,
      usage: null,
      daily_brief: staleBrief,
    };
  }
}

const ASK_JSON_SCHEMA = {
  type: "object",
  properties: {
    answer: { type: "string" },
    cited_ids: { type: "array", items: { type: "string" } },
    suggested_filters: {
      type: "object",
      properties: {
        search: { type: "string" },
        scope: { type: "string" },
        sector: { type: "string" },
        fvey: { type: "boolean" },
      },
      additionalProperties: false,
    },
  },
  required: ["answer", "cited_ids"],
  additionalProperties: false,
};

export async function answerAnalystQuery(env, threats, query) {
  if (!env?.AI || typeof env.AI.run !== "function") {
    throw new Error("ai_binding_missing");
  }
  const tokens = String(query || "")
    .toLowerCase()
    .split(/[^a-z0-9._-]+/)
    .filter((w) => w.length >= 2);
  const scored = (threats || []).map((t) => {
    const hay = [
      t.id,
      t.title,
      t.source,
      t.country_code,
      t.country_name,
      t.ops_state,
      ...(t.sector_tags || []),
      ...(t.attack_tactics || []),
      ...(t.entities?.companies || []),
      ...(t.entities?.suppliers || []),
      ...(t.entities?.tickers || []),
      ...(t.entities?.cves || []),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    let score = 0;
    for (const tok of tokens) {
      if (hay.includes(tok)) score += 2;
    }
    if (t.status === "CONFIRMED") score += 0.5;
    if ((t.sector_tags || []).length > 0) score += 0.25;
    return { t, score };
  });
  scored.sort((a, b) => b.score - a.score);

  const selected = scored.slice(0, 45).map(({ t }) => ({
    id: t.id,
    title: t.title,
    source: t.source,
    country: t.country_code || "US",
    five_eyes: Boolean(t.five_eyes),
    sector_tags: t.sector_tags || [],
    attack_tactics: t.attack_tactics || [],
    impact_type: t.ops_state || t.status || "REPORTED",
    entities: {
      cves: (t.entities?.cves || []).slice(0, 3),
      suppliers: (t.entities?.suppliers || []).slice(0, 3),
      companies: (t.entities?.companies || []).slice(0, 3),
      tickers: (t.entities?.tickers || []).slice(0, 3),
    },
    date: String(t.published_at || "").slice(0, 10),
  }));

  const validIds = new Set(selected.map((x) => x.id));
  const askSystem =
    "You are a factual Cyber Threat Intelligence analyst. Answer strictly from the provided D1 threat records. Never hallucinate CVEs, companies, or dates; if no matching records exist, state that explicitly. Write a concise 2-4 sentence BLUF-style `answer` with inline [id] references, populate `cited_ids` with matching IDs from the records, and optionally include `suggested_filters` using sector values ('Defense & Aerospace', 'Energy & Grid', 'Telecom', 'Transport/Maritime', 'OT/ICS'), scope ('ALL', 'ca_infra', 'ca_gov'), fvey (boolean), or search (short keyword).";

  const baseInput = {
    messages: [
      { role: "system", content: askSystem },
      { role: "user", content: JSON.stringify({ query, records: selected }) },
    ],
    temperature: 0.1,
    max_tokens: 900,
    response_format: { type: "json_schema", json_schema: ASK_JSON_SCHEMA },
  };

  let modelUsed = PRIMARY_MODEL;
  let res;
  try {
    res = await env.AI.run(PRIMARY_MODEL, {
      ...baseInput,
      chat_template_kwargs: { enable_thinking: false },
    });
  } catch (err) {
    if (!isModelUnavailableError(err)) throw err;
    modelUsed = FALLBACK_MODEL;
    res = await env.AI.run(FALLBACK_MODEL, baseInput);
  }

  const rawObj = extractAiJsonObject(res);
  const answer = typeof rawObj?.answer === "string" ? rawObj.answer.replace(/\s+/g, " ").trim() : "";
  if (!answer) throw new Error("empty_ai_answer");

  const citedIds = [];
  const seen = new Set();
  for (const cid of Array.isArray(rawObj?.cited_ids) ? rawObj.cited_ids : []) {
    if (typeof cid !== "string") continue;
    const tr = cid.trim();
    if (validIds.has(tr) && !seen.has(tr)) {
      seen.add(tr);
      citedIds.push(tr);
    }
  }

  const sfRaw = rawObj?.suggested_filters && typeof rawObj.suggested_filters === "object" ? rawObj.suggested_filters : null;
  const suggestedFilters = {};
  if (sfRaw) {
    if (typeof sfRaw.search === "string" && sfRaw.search.trim()) suggestedFilters.search = sfRaw.search.trim().slice(0, 60);
    if (typeof sfRaw.scope === "string" && ["ALL", "ca_infra", "ca_gov"].includes(sfRaw.scope)) suggestedFilters.scope = sfRaw.scope;
    const VALID_SECTORS = new Set(["Defense & Aerospace", "Energy & Grid", "Telecom", "Transport/Maritime", "OT/ICS"]);
    if (typeof sfRaw.sector === "string" && VALID_SECTORS.has(sfRaw.sector)) suggestedFilters.sector = sfRaw.sector;
    if (typeof sfRaw.fvey === "boolean") suggestedFilters.fvey = sfRaw.fvey;
  }

  return {
    ok: true,
    model_id: modelUsed,
    answer,
    cited_ids: citedIds,
    suggested_filters: Object.keys(suggestedFilters).length ? suggestedFilters : null,
  };
}
