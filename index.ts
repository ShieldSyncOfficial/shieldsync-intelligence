// On-demand enrichment for a value nobody has seen yet. Called by signed-in users from the Lookup page.
// Fans out to OSINT APIs with server-held keys, stores the findings as shared intel, returns the scored entity.
// Secrets (each optional; a missing key just skips that source): ABUSECH_AUTH_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY.
import { admin, asUser, cors, env, fetchJson, json } from "../_shared/common.ts";
import { type Observation, hashType, hostOf, isIp, tldOf } from "../_shared/feed.ts";
import "../_shared/query-lang.js";
const Q = (globalThis as any).SSQL;

const PER_HOUR = 120; // per workspace

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
  const { value: raw, tenant } = await req.json().catch(() => ({}));
  const value = String(raw ?? "").trim();
  const type = Q.detectType(value);
  if (!type || !tenant) return json(req, { error: "Provide a tenant and an IP, domain, URL, hash or CVE" }, 400);

  const user = asUser(req);
  const { data: member } = await user.rpc("has_tenant", { p_tenant: tenant });
  if (!member) return json(req, { error: "forbidden" }, 403);

  const db = admin();
  const { count } = await db.from("audit_log").select("id", { count: "exact", head: true })
    .eq("tenant_id", tenant).eq("action", "enrich").gte("at", new Date(Date.now() - 3600e3).toISOString());
  if ((count ?? 0) >= PER_HOUR) return json(req, { error: "Enrichment limit reached, try again later" }, 429);
  await db.from("audit_log").insert({ tenant_id: tenant, action: "enrich", target: value });

  const obs: Observation[] = [];
  const abuse = env("ABUSECH_AUTH_KEY", false), aipdb = env("ABUSEIPDB_API_KEY", false), otx = env("OTX_API_KEY", false);
  const jobs: Promise<unknown>[] = [];

  if (abuse && type !== "cve") jobs.push(fetchJson<any>("https://threatfox-api.abuse.ch/api/v1/", {
    method: "POST", headers: { "Auth-Key": abuse, "Content-Type": "application/json" },
    body: JSON.stringify(type === "hash" ? { query: "search_hash", hash: value } : { query: "search_ioc", search_term: value.replace(/^https?:\/\//, "").split("/")[0] }),
  }).then((r) => {
    for (const i of (r.query_status === "ok" ? r.data : []) ?? []) {
      obs.push({ type, value, source: "threatfox", rule: type === "hash" ? "Positive Malware Verdict" : i.threat_type === "botnet_cc" ? "Current C&C Server" : "Malware Delivery",
        text: `${i.threat_type_desc}: ${i.malware_printable} (confidence ${i.confidence_level}%).`, malware: i.malware_printable ? [i.malware_printable] : [], tags: i.tags ?? [] });
    }
  }).catch(() => {}));

  if (aipdb && type === "ip") jobs.push(fetchJson<any>(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
    { headers: { Key: aipdb, Accept: "application/json" } }).then((r) => {
      const d = r.data; if (!d) return;
      const o: Observation = { type: "ip", value, source: "abuseipdb", attrs: { country: d.countryCode, asn: d.isp, abuse_confidence: d.abuseConfidenceScore, tor: d.isTor } };
      if (d.abuseConfidenceScore >= 50) Object.assign(o, { rule: d.abuseConfidenceScore >= 100 ? "High-Confidence Abuse Reports" : "Recent Abuse Reports", text: `AbuseIPDB confidence ${d.abuseConfidenceScore}% from ${d.totalReports} reports.` });
      else if (d.isTor) Object.assign(o, { rule: "Tor Exit Node", text: "Listed as a Tor exit node." });
      obs.push(o);
    }).catch(() => {}));

  if (otx) {
    const sect = { ip: "IPv4", domain: "domain", url: "url", hash: "file", cve: "cve" }[type as string];
    jobs.push(fetchJson<any>(`https://otx.alienvault.com/api/v1/indicators/${sect}/${encodeURIComponent(value)}/general`, { headers: { "X-OTX-API-KEY": otx } })
      .then((r) => {
        const n = r.pulse_info?.count ?? 0; if (!n) return;
        obs.push({ type, value, source: "otx", rule: "Reported in OSINT Pulse", text: `Referenced in ${n} OTX pulses.`,
          tags: [...new Set<string>((r.pulse_info?.pulses ?? []).flatMap((p: any) => p.tags ?? []).slice(0, 8))] });
      }).catch(() => {}));
  }
  await Promise.allSettled(jobs);

  // Always record that we looked, so the entity exists even with no verdict.
  const host = type === "url" ? hostOf(value) : type === "domain" ? value : null;
  obs.push({ type, value, source: "shieldsync_research", text: "On-demand enrichment",
    attrs: { ...(host ? { tld: tldOf(host) } : {}), ...(type === "url" && host ? { domain: host } : {}), ...(type === "hash" ? { hash_type: hashType(value) } : {}) },
    ...(type === "url" && host ? { link: { type: isIp(host) ? "ip" : "domain", value: host, kind: "hosted_on" } } : {}) });
  const { error } = await db.rpc("ssi_ingest_batch", { p: obs });
  if (error) return json(req, { error: error.message }, 500);

  const { data: entity } = await user.rpc("lookup_entity", { p_tenant: tenant, p_value: value });
  return json(req, { entity, sources_checked: [abuse && "threatfox", aipdb && type === "ip" && "abuseipdb", otx && "otx"].filter(Boolean) });
});
