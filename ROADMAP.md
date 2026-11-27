# Roadmap

## Phase 1 — Prototype ✅ (this delivery)
- An installable PWA covering every V1 feature, running on demo data. Includes multi-tenant demo personas and role-based UI.
- The Advanced Query Builder: visual and text views kept in sync, templates, saved queries, alert-from-query, and export to CSV/JSON/STIX/Splunk.
- The Supabase backend scaffold:
  - schema and RLS
  - the SSQL compiler
  - ingest and scoring
  - alert evaluation
  - API keys
  - six OSINT connectors plus a template for commercial feeds
  - the REST and feed API
- Tests: the query language, SQL-vs-browser parity, and tenant isolation.

## Phase 2 — Go live (about 2–4 weeks of focused work)
- Replace demo sign-in with Supabase Auth: email magic link or password, TOTP MFA, and invites.
- Wire `SupabaseProvider` into every view, with watchlists, rules, alerts and assets read from and written to the database.
- Turn on the feeds and let about two weeks of history accumulate before onboarding a pilot client.
- Add a UI for creating API keys and for notification channels (webhook and email).
- Move scheduled reports to server-side generation, with PDF rendered by an edge function.
- Add web push for alerts (the service worker already handles `push` events).
- Add an admin console for tenants, memberships, feed health from `feed_runs`, and the audit log.

## Phase 3 — Differentiators
- **TAXII 2.1 server** endpoints, so clients' tools can pull collections natively.
- **Graph view** of entity relationships (the `entity_links` table is already in place).
- **Brand monitoring:** certificate-transparency logs (crt.sh / CertStream) for lookalike certificates, and newly registered domain feeds.
- **Asset-aware CVE matching** from CPE strings, or from SBOM uploads.
- **ShieldSync Research notes** published to clients as finished intelligence, linked to entities.
- **AI analyst assistant:** summarise an entity, explain a score, or draft a client advisory.
- **SafeDrive Technologies** can reuse the tenant and alert framework if it ever needs fleet or telematics threat monitoring.

## Data licensing — read before charging clients
| Source | Commercial use |
|---|---|
| CISA KEV, NVD, FIRST EPSS | Public, fine to use. |
| abuse.ch URLhaus / ThreatFox | Free community API under abuse.ch's terms. A free Auth-Key is required, and requests without one are rejected. |
| AlienVault OTX | Free account. Review the terms before redistributing pulses inside a paid product. |
| AbuseIPDB | Free tier has limits. Check the plan terms for showing its data to clients. |
| **VirusTotal (not included)** | The free public API must not be used in commercial products. A commercial integration needs the paid/premium API. |
| Commercial feeds | Per contract. Many forbid passing the data on to your clients. Ingest with a `tenant_id` or keep it internal. |

## Rough running costs
- **GitHub Pages:** free.
- **Supabase Pro:** $25/month per organization, which includes compute credits covering one Micro project. Bigger compute, extra projects and egress cost more.
- **Feeds:** the OSINT feeds above are free. Commercial feeds vary widely.
