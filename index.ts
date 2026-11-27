// Public REST API & feeds for clients' tools (SIEM, SOAR, TIP). Auth: `Authorization: Bearer ssk_…` (per-client API key).
//   POST /v1/search            {"q": "type:ip AND risk>=90", "limit": 100, "offset": 0, "sort": "risk"}
//   GET  /v1/entities/{value}
//   GET  /v1/feeds/{name}.{csv|json|stix}     names: high-confidence, asset-matches, or a saved query's id
import { admin, cors, json, sha256 } from "../_shared/common.ts";
import "../_shared/query-lang.js";
const Q = (globalThis as any).SSQL;

const BUILTIN: Record<string, string> = {
  "high-confidence": "type:[ip, domain, url, hash] AND risk>=80 AND last_seen>=now-14d",
  "asset-matches": "asset_match:true AND risk>=25",
};

async function authenticate(req: Request) {
  const m = /^Bearer\s+(ssk_[A-Za-z0-9_-]{20,})$/.exec(req.headers.get("Authorization") ?? "");
  if (!m) return null;
  const db = admin();
  const { data } = await db.from("api_keys").select("id, tenant_id, role").eq("key_hash", await sha256(m[1])).is("revoked_at", null).maybeSingle();
  if (data) await db.from("api_keys").update({ last_used_at: new Date().toISOString() }).eq("id", data.id);
  return data;
}

const csvCell = (v: unknown) => {
  const s = Array.isArray(v) ? v.join("|") : v == null ? "" : String(v);
  return /[",\n]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : "") + s.replace(/"/g, '""')}"` : s;
};
function toCsv(rows: any[]) {
  const cols = ["type", "value", "risk", "level", "first_seen", "last_seen", "source", "tag", "malware", "actor", "rule"];
  return [cols.join(","), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(","))].join("\n");
}
const PATTERN: Record<string, (v: string, e: any) => string> = {
  ip: (v) => `[ipv4-addr:value = '${v}']`, domain: (v) => `[domain-name:value = '${v}']`, url: (v) => `[url:value = '${v.replace(/'/g, "\\'")}']`,
  hash: (v, e) => `[file:hashes.'${String(e.hash_type ?? "sha256").toUpperCase().replace("SHA", "SHA-")}' = '${v}']`,
};
function toStix(rows: any[]) {
  const now = new Date().toISOString();
  const idt = { type: "identity", spec_version: "2.1", id: `identity--${crypto.randomUUID()}`, created: now, modified: now, name: "ShieldSync Intelligence", identity_class: "organization" };
  const objs: any[] = [idt];
  for (const e of rows) {
    const base = { spec_version: "2.1", created: e.first_seen, modified: e.last_seen, created_by_ref: idt.id, labels: e.tag ?? [], confidence: Math.min(100, e.risk + 1) };
    if (PATTERN[e.type]) objs.push({ ...base, type: "indicator", id: `indicator--${crypto.randomUUID()}`, name: e.value, pattern: PATTERN[e.type](e.value, e), pattern_type: "stix", valid_from: e.first_seen, x_shieldsync_risk: e.risk });
    else if (e.type === "cve") objs.push({ ...base, type: "vulnerability", id: `vulnerability--${crypto.randomUUID()}`, name: e.value, external_references: [{ source_name: "cve", external_id: e.value }], x_shieldsync_risk: e.risk });
  }
  return { type: "bundle", id: `bundle--${crypto.randomUUID()}`, objects: objs };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
  const key = await authenticate(req);
  if (!key) return json(req, { error: "invalid or missing API key" }, 401);
  const db = admin();
  const path = new URL(req.url).pathname.replace(/^.*?\/api(?=\/)/, "");
  const search = async (text: string, opts: any = {}) => {
    const p = Q.parse(text);
    if (p.errors.length) throw Object.assign(new Error(p.errors[0].message), { status: 400 });
    const { data, error } = await db.rpc("search_entities", { p_tenant: key.tenant_id, p_query: p.ast, p_sort: opts.sort ?? "risk", p_dir: opts.dir ?? "desc",
      p_limit: Math.min(Number(opts.limit) || 100, 1000), p_offset: Number(opts.offset) || 0 });
    if (error) throw error;
    return data;
  };
  try {
    if (path === "/v1/search") {
      const body = req.method === "POST" ? await req.json() : Object.fromEntries(new URL(req.url).searchParams);
      return json(req, await search(String(body.q ?? ""), body));
    }
    let m = /^\/v1\/entities\/(.+)$/.exec(path);
    if (m) {
      const { data, error } = await db.rpc("lookup_entity", { p_tenant: key.tenant_id, p_value: decodeURIComponent(m[1]) });
      if (error) throw error;
      return data ? json(req, data) : json(req, { error: "not found" }, 404);
    }
    m = /^\/v1\/feeds\/([\w-]+)\.(csv|json|stix)$/.exec(path);
    if (m) {
      let q = BUILTIN[m[1]];
      if (!q) {
        const { data } = await db.from("saved_queries").select("query").eq("tenant_id", key.tenant_id).eq("id", m[1]).maybeSingle();
        q = data?.query;
      }
      if (!q) return json(req, { error: "unknown feed" }, 404);
      const res = await search(q, { limit: 1000 });
      const cache = { "Cache-Control": "private, max-age=300" };
      if (m[2] === "csv") return new Response(toCsv(res.rows), { headers: { "Content-Type": "text/csv", ...cors(req), ...cache } });
      if (m[2] === "stix") return json(req, toStix(res.rows), 200, { ...cache, "Content-Type": "application/stix+json;version=2.1" });
      return json(req, res, 200, cache);
    }
    return json(req, { error: "not found", endpoints: ["/v1/search", "/v1/entities/{value}", "/v1/feeds/{name}.{csv|json|stix}"] }, 404);
  } catch (e: any) {
    return json(req, { error: e.message ?? String(e) }, e.status ?? 500);
  }
});
