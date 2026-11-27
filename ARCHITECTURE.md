# Architecture

```
 Desktop / mobile browser (installable PWA)                 Client tools (SIEM, SOAR, TIP)
 ┌───────────────────────────────────────────┐              ┌──────────────────────────┐
 │ web/  index.html + js/* (no build step)   │              │ REST /v1/search, feeds,  │
 │  query-lang.js  ← same file →  edge fns   │              │ STIX 2.1  (API keys)     │
 │  DemoProvider  | SupabaseProvider         │              └────────────┬─────────────┘
 └──────────┬────────────────────────────────┘                           │
            │ HTTPS (anon key + user JWT)                                │
 ┌──────────▼────────────────────────────────────────────────────────────▼──────────────┐
 │ Supabase                                                                             │
 │  Auth (invite-only, MFA)   PostgREST + RPC   Edge Functions (Deno)   pg_cron + pg_net│
 │  ┌────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ Postgres                                                                       │  │
 │  │  entities (shared: tenant_id NULL | private: tenant_id) · evidence · links     │  │
 │  │  sightings · tenant_assets · watchlists · saved_queries · alert_rules · alerts │  │
 │  │  ssi_compile() SSQL→SQL · ssi_ingest() upsert+score · RLS on every table       │  │
 │  └────────────────────────────────────────────────────────────────────────────────┘  │
 │  ingest-cisa-kev · ingest-nvd(+EPSS) · ingest-urlhaus · ingest-threatfox · ingest-otx │
 │  ingest-abuseipdb · ingest-commercial(template) · enrich · evaluate-alerts · api     │
 └──────────────────────────────────────────────────────────────────────────────────────┘
```

## Key decisions

| Decision | Why |
|---|---|
| **PWA, no build step** | One codebase for desktop, iOS and Android. Hosting is static, on GitHub Pages under a shieldsync.net subdomain. There's no toolchain to maintain, and it matches how your other ShieldSync tools are built. |
| **Provider interface** (`DemoProvider` / `SupabaseProvider`) | The UI runs today on demo data. Going live means swapping the provider, not rewriting views. |
| **Shared intel + tenant-private rows in one table** | One query path. RLS adds `tenant_id IS NULL OR member-of(tenant_id)` to every read. |
| **Query AST is compiled server-side with a whitelist** | Clients get a powerful query language, and none of their text ever reaches SQL unquoted. |
| **Scoring in SQL** (`ssi_recompute_risk`) | There's one source of truth. The score comes from the band of the most critical rule plus a bonus for each extra rule. Evidence older than 90 days caps the score at 64, so stale infrastructure decays automatically. |
| **Feed connectors as small Deno functions on pg_cron** | Each feed is isolated, logs to `feed_runs`, and keeps its key in Supabase secrets, never in the browser. |
| **Alert matching in SQL** (`ssi_evaluate_due_rules`) | Alerts are idempotent per rule and entity. The edge function only handles delivery (webhook or email). |

## Risk score

| Band | Score | Driven by |
|---|---|---|
| Critical | 90–99 | any criticality-4 rule (e.g. *Current C&C Server*, *Listed in CISA KEV*) |
| High | 65–89 | criticality-3 rules (e.g. *Recent Phishing Host*, *Typosquat of Monitored Brand*) |
| Medium | 25–64 | criticality-2 rules, **or** anything with no evidence in 90 days |
| Low | 0–24 | criticality-1 rules only |

## Security model

- **Sign-in:** Supabase Auth, invite-only (`enable_signup = false`), with TOTP MFA available. A signed-in user who doesn't belong to any workspace sees nothing.
- **Roles:**
  - *viewer*: read only
  - *analyst*: can edit watchlists, rules and imports
  - *client_admin*: everything an analyst can do, plus managing users, API keys and notification channels
  - *platform admin* (ShieldSync staff): access to all tenants and feeds
- **Privileged database functions:** the ones that need elevated rights (`ssi_ingest*`, `ssi_evaluate_due_rules`, …) are `SECURITY DEFINER`, and `EXECUTE` on them is revoked from client roles. Permission helpers never return NULL; the test suite covers this after a bug was caught and fixed.
- **API keys:** the plaintext key is shown once. Only its SHA-256 is stored, and keys can be revoked.
- **Browser hardening:** a Content-Security-Policy limits scripts to the app's own origin and network calls to Supabase. CSV exports neutralise spreadsheet formulas.
- **Tests:** `supabase/tests/rls.sql` checks cross-tenant reads and writes, role limits, injection attempts and anonymous/no-membership access.
