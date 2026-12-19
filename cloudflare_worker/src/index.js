import {
  clearSessionCookie,
  createSessionCookie,
  timingSafeEqualStrings,
  verifySessionCookie,
} from "./auth.js";
import { getUniverseSummary } from "./equity_matcher.js";
import { runIngest } from "./feeds.js";
import { answerAnalystQuery } from "./brief.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function verifyBearerToken(request, expectedToken) {
  if (!expectedToken) return false;
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return false;
  const provided = auth.slice(7).trim();
  if (!provided) return false;
  return timingSafeEqualStrings(provided, expectedToken);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    try {
      if (request.method === "GET" && url.pathname === "/api/health") {
        const [runRow, countRow, eqCountRow, snapRow, briefRow] = await Promise.all([
          env.DB.prepare(
            "SELECT run_id, started_at, duration_ms, feeds_ok_json, feeds_failed_json, ai_status FROM ingest_runs ORDER BY started_at DESC LIMIT 1"
          ).first(),
          env.DB.prepare("SELECT COUNT(*) AS cnt FROM threats").first(),
          env.DB.prepare("SELECT COUNT(*) AS cnt FROM equity_signals").first().catch(() => ({ cnt: 0 })),
          env.DB.prepare("SELECT updated_at, LENGTH(payload_json) AS payload_bytes FROM snapshots WHERE key = 'latest'").first(),
          env.DB.prepare("SELECT brief_date, model_id, neurons_used, created_at FROM daily_briefs ORDER BY created_at DESC LIMIT 1").first(),
        ]);

        let feedsOk = [];
        let feedsFailed = [];
        if (runRow) {
          try { feedsOk = JSON.parse(runRow.feeds_ok_json || "[]"); } catch {}
          try { feedsFailed = JSON.parse(runRow.feeds_failed_json || "[]"); } catch {}
        }

        return jsonResponse({
          ok: true,
          status: runRow ? "healthy" : "awaiting_first_ingest",
          threat_count: Number(countRow?.cnt || 0),
          market_signals_count: Number(eqCountRow?.cnt || 0),
          feeds_ok_count: feedsOk.length,
          feeds_total_count: feedsOk.length + feedsFailed.length,
          snapshot_updated_at: snapRow?.updated_at || null,
          snapshot_bytes: Number(snapRow?.payload_bytes || 0),
          ai_status: runRow?.ai_status || null,
          latest_brief: briefRow
            ? {
                brief_date: briefRow.brief_date,
                model_id: briefRow.model_id,
                neurons_used: Number(briefRow.neurons_used || 0),
                created_at: briefRow.created_at,
              }
            : null,
          latest_run: runRow
            ? {
                run_id: runRow.run_id,
                started_at: runRow.started_at,
                duration_ms: runRow.duration_ms,
                feeds_ok: feedsOk,
                feeds_failed: feedsFailed,
                ai_status: runRow.ai_status,
              }
            : null,
        });
      }

      if (request.method === "POST" && url.pathname === "/api/auth") {
        if (!env.WATCHTOWER_PIN || !env.SESSION_SECRET) {
          return jsonResponse({ ok: false, error: "auth_not_configured" }, 503, { "Cache-Control": "no-store" });
        }
        let body = null;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ ok: false, error: "invalid_json" }, 400, { "Cache-Control": "no-store" });
        }
        const pin = typeof body?.pin === "string" ? body.pin.trim() : "";
        const valid = Boolean(pin) && (await timingSafeEqualStrings(pin, env.WATCHTOWER_PIN));
        if (!valid) {
          return jsonResponse({ ok: false, error: "invalid_pin" }, 401, { "Cache-Control": "no-store" });
        }
        const cookie = await createSessionCookie(env.SESSION_SECRET, 86400);
        return jsonResponse({ ok: true }, 200, {
          "Set-Cookie": cookie,
          "Cache-Control": "no-store",
        });
      }

      if (request.method === "POST" && url.pathname === "/api/logout") {
        return jsonResponse({ ok: true }, 200, {
          "Set-Cookie": clearSessionCookie(),
          "Cache-Control": "no-store",
        });
      }

      if (request.method === "GET" && url.pathname === "/api/snapshot") {
        const hasSession = await verifySessionCookie(request, env.SESSION_SECRET);
        const hasBearer = hasSession ? false : await verifyBearerToken(request, env.ADMIN_REFRESH_TOKEN);
        if (!hasSession && !hasBearer) {
          return jsonResponse({ error: "auth_required" }, 401, { "Cache-Control": "no-store" });
        }

        const row = await env.DB.prepare("SELECT payload_json, updated_at FROM snapshots WHERE key = 'latest'").first();
        if (!row?.payload_json) {
          return jsonResponse({ ok: false, error: "Snapshot not generated yet" }, 404, { "Cache-Control": "no-store" });
        }
        return new Response(row.payload_json, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "private, max-age=60",
            ...CORS_HEADERS,
          },
        });
      }

      if (request.method === "GET" && url.pathname === "/api/market-signals") {
        const hasSession = await verifySessionCookie(request, env.SESSION_SECRET);
        const hasBearer = hasSession ? false : await verifyBearerToken(request, env.ADMIN_REFRESH_TOKEN);
        if (!hasSession && !hasBearer) {
          return jsonResponse({ error: "auth_required" }, 401, { "Cache-Control": "no-store" });
        }

        const cutoff14dIso = new Date(Date.now() - 14 * 24 * 60 * 60 * 1000).toISOString();
        const [sigRes, runRow] = await Promise.all([
          env.DB.prepare(
            `SELECT ticker, index_name, company_name, exposure_type,
                    first_seen, last_seen, days_active, current_ops_state,
                    stage, disclosure_filed, kill_switch_risk,
                    incident_start, disclosed_at, earnings_warning, ops_unaffected, funds_safe_confirmed, summary, source_url,
                    headline, cited_threat_ids_json
             FROM equity_signals
             WHERE last_seen >= ?
             ORDER BY
               CASE current_ops_state
                 WHEN 'OPS_FREEZE' THEN 0
                 WHEN 'OFFICIAL_DISCLOSURE' THEN 1
                 WHEN 'RESTORED' THEN 2
                 ELSE 3
               END ASC,
               earnings_warning DESC,
               days_active DESC`
          )
            .bind(cutoff14dIso)
            .all(),
          env.DB.prepare(
            "SELECT started_at, feeds_ok_json, feeds_failed_json, ai_status FROM ingest_runs ORDER BY started_at DESC LIMIT 1"
          ).first(),
        ]);

        const todayUtcMatch = new Date().toISOString().match(/^(\d{4})-(\d{2})-(\d{2})/);
        const todayUtcMs = todayUtcMatch
          ? Date.UTC(Number(todayUtcMatch[1]), Number(todayUtcMatch[2]) - 1, Number(todayUtcMatch[3]))
          : Date.now();
        const signals = (sigRes?.results || []).map((r) => {
          let cited = [];
          try { cited = JSON.parse(r.cited_threat_ids_json || "[]"); } catch {}
          const discStr = r.disclosed_at || r.first_seen?.slice(0, 10) || null;
          const dm = String(discStr || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
          const daysDisclosed = dm
            ? Math.max(1, Math.round((todayUtcMs - Date.UTC(Number(dm[1]), Number(dm[2]) - 1, Number(dm[3]))) / 86400000) + 1)
            : Number(r.days_active || 1);
          return {
            ticker: r.ticker,
            index_name: r.index_name,
            company_name: r.company_name,
            exposure_type: r.exposure_type,
            incident_start: r.incident_start || r.first_seen?.slice(0, 10) || null,
            disclosed_at: discStr,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            days_active: Number(r.days_active || 1),
            days_disclosed: daysDisclosed,
            current_ops_state: r.current_ops_state,
            stage: r.stage,
            disclosure_filed: Boolean(r.disclosure_filed),
            earnings_warning: Boolean(r.earnings_warning),
            ops_unaffected: Boolean(r.ops_unaffected),
            funds_safe_confirmed: Boolean(r.funds_safe_confirmed),
            kill_switch_risk: Boolean(r.kill_switch_risk),
            headline: r.headline,
            summary: r.summary || r.headline,
            source_url: r.source_url || "",
            cited_threat_ids: cited,
          };
        });

        const directVictims = signals.filter((s) => s.exposure_type === "DIRECT_VICTIM");
        const vendorAdvisories = signals.filter((s) => s.exposure_type !== "DIRECT_VICTIM");

        let feedsOk = [];
        let feedsFailed = [];
        if (runRow) {
          try { feedsOk = JSON.parse(runRow.feeds_ok_json || "[]"); } catch {}
          try { feedsFailed = JSON.parse(runRow.feeds_failed_json || "[]"); } catch {}
        }

        return jsonResponse(
          {
            ok: true,
            window_days: 14,
            universe_size: getUniverseSummary().total,
            generated_at: runRow?.started_at || null,
            updated_at: runRow?.started_at || null,
            feeds_ok_count: feedsOk.length,
            feeds_total_count: feedsOk.length + feedsFailed.length,
            feeds_ok: feedsOk,
            feeds_failed: feedsFailed,
            ai_status: runRow?.ai_status || null,
            direct_count: directVictims.length,
            vendor_advisory_count: vendorAdvisories.length,
            count: directVictims.length,
            direct_victims: directVictims,
            vendor_advisories: vendorAdvisories,
          },
          200,
          { "Cache-Control": "private, max-age=60" }
        );
      }

      if (request.method === "POST" && url.pathname === "/api/ask") {
        const hasSession = await verifySessionCookie(request, env.SESSION_SECRET);
        const hasBearer = hasSession ? false : await verifyBearerToken(request, env.ADMIN_REFRESH_TOKEN);
        if (!hasSession && !hasBearer) {
          return jsonResponse({ ok: false, error: "auth_required" }, 401, { "Cache-Control": "no-store" });
        }
        let body = null;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ ok: false, error: "invalid_json" }, 400, { "Cache-Control": "no-store" });
        }
        const query = typeof body?.query === "string" ? body.query.replace(/\s+/g, " ").trim() : "";
        if (!query || query.length > 300) {
          return jsonResponse({ ok: false, error: "Query must be 1–300 characters." }, 400, { "Cache-Control": "no-store" });
        }
        const row = await env.DB.prepare("SELECT payload_json FROM snapshots WHERE key = 'latest'").first();
        if (!row?.payload_json) {
          return jsonResponse({ ok: false, error: "Snapshot not available yet." }, 404, { "Cache-Control": "no-store" });
        }
        const snap = JSON.parse(row.payload_json);
        try {
          const result = await answerAnalystQuery(env, snap.threats || [], query);
          return jsonResponse(result, 200, { "Cache-Control": "no-store" });
        } catch (aiErr) {
          const msg = aiErr instanceof Error ? aiErr.message : String(aiErr);
          return jsonResponse({ ok: false, error: `AI analyst unavailable (${msg.slice(0, 80)})` }, 502, { "Cache-Control": "no-store" });
        }
      }

      if (request.method === "POST" && url.pathname === "/api/admin/refresh") {
        if (!env.ADMIN_REFRESH_TOKEN) {
          return jsonResponse({ ok: false, error: "ADMIN_REFRESH_TOKEN not configured" }, 503);
        }
        const authorized = await verifyBearerToken(request, env.ADMIN_REFRESH_TOKEN);
        if (!authorized) {
          return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
        }
        const summary = await runIngest(env, { trigger: "admin_refresh" });
        return jsonResponse({ ok: true, ...summary });
      }

      if (!url.pathname.startsWith("/api/") && env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return jsonResponse({ ok: false, error: "Not found", path: url.pathname }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(JSON.stringify({ event: "fetch_error", path: url.pathname, error: message }));
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      runIngest(env, { trigger: controller.cron || "scheduled" }).catch((err) => {
        console.error(
          JSON.stringify({
            event: "scheduled_error",
            cron: controller.cron,
            error: err instanceof Error ? err.message : String(err),
          })
        );
        throw err;
      })
    );
  },
};
