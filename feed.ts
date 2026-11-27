// Feed-connector framework: every ingest-* function is a FeedConnector run through runFeed().
import { admin, authorizeCron, json } from "./common.ts";

export type EntityType = "ip" | "domain" | "url" | "hash" | "cve" | "actor" | "malware";

/** One observation handed to ssi_ingest_batch (see migrations/…05_alerts_and_batch.sql). */
export interface Observation {
  type: EntityType;
  value: string;
  source: string;                 // must match a SOURCE id used in the UI (e.g. "threatfox")
  rule?: string;                  // risk rule name from risk_rules; omit for "seen but no verdict"
  text?: string;                  // human-readable evidence
  observed_at?: string;           // ISO timestamp
  name?: string;
  tags?: string[];
  malware?: string[];
  actors?: string[];
  techniques?: string[];
  attrs?: Record<string, unknown>;
  description?: string;
  link?: { type: EntityType; value: string; kind?: string };
  tenant_id?: string | null;      // null = shared intelligence
}

export interface FeedConnector {
  name: string;                   // feed_runs.feed
  /** Yields batches of observations. Keep each batch <= 500. */
  pull(since: Date | null): AsyncGenerator<Observation[]>;
}

const BATCH = 500;

export async function runFeed(req: Request, connector: FeedConnector): Promise<Response> {
  if (!authorizeCron(req)) return json(req, { error: "unauthorized" }, 401);
  const db = admin();
  const { data: last } = await db.from("feed_runs").select("started_at").eq("feed", connector.name).eq("status", "ok")
    .order("started_at", { ascending: false }).limit(1).maybeSingle();
  const { data: run, error } = await db.from("feed_runs").insert({ feed: connector.name }).select("id").single();
  if (error) return json(req, { error: error.message }, 500);

  let fetched = 0, upserted = 0;
  try {
    for await (const batch of connector.pull(last ? new Date(last.started_at) : null)) {
      for (let i = 0; i < batch.length; i += BATCH) {
        const chunk = batch.slice(i, i + BATCH).filter((o) => o.value && o.value.length < 2048);
        fetched += chunk.length;
        const { data, error } = await db.rpc("ssi_ingest_batch", { p: chunk });
        if (error) throw error;
        upserted += data as number;
      }
    }
    await db.rpc("ssi_refresh_actor_risk");
    await db.from("feed_runs").update({ status: "ok", finished_at: new Date().toISOString(), fetched, upserted }).eq("id", run.id);
    return json(req, { feed: connector.name, fetched, upserted });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    await db.from("feed_runs").update({ status: "error", finished_at: new Date().toISOString(), fetched, upserted, error: msg }).eq("id", run.id);
    return json(req, { feed: connector.name, error: msg, fetched, upserted }, 502);
  }
}

// ------------------------------------------------------------------ normalisers
export const isIp = (s: string) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split(".").every((o) => +o <= 255);
export const tldOf = (host: string) => host.split(".").pop()?.toLowerCase() ?? "";
export function hostOf(url: string): string | null { try { return new URL(url).hostname.toLowerCase(); } catch { return null; } }
export function hashType(h: string): "md5" | "sha1" | "sha256" | null {
  return /^[a-f0-9]{32}$/i.test(h) ? "md5" : /^[a-f0-9]{40}$/i.test(h) ? "sha1" : /^[a-f0-9]{64}$/i.test(h) ? "sha256" : null;
}
