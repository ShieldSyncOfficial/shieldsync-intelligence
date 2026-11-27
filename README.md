# ShieldSync Intelligence

ShieldSync Intelligence is a multi-tenant threat intelligence platform that ShieldSync LLC offers to its clients. It runs as an installable web app (PWA) on desktop and mobile. The pieces:

- **Advanced Query Builder.** Users build queries visually (nested AND/OR groups, with NOT on any condition or group) or type them in the ShieldSync Query Language (SSQL). Both views stay in sync as you edit.
- **Entity lookup.** Look up an IP, domain, URL, file hash, CVE, threat actor or malware family. Each result shows a 0–99 risk score, the risk rules it triggered and the evidence behind them, related entities, MITRE ATT&CK techniques and a timeline.
- **Watchlists and alerts.** Any query can become an alert rule. Rules run on a schedule and notify in-app, by email or by webhook (Slack, Teams or SOAR).
- **Assets and exposure.** Each client registers its domains, IP ranges, brand keywords and technology stack. The platform then surfaces lookalike domains, CVEs that affect that stack, and the client's own IPs showing up in malicious activity.
- **Dashboards and reports.** Includes an executive threat brief, a vulnerability priority report, a brand exposure report and an IOC block package. Each can be printed or saved as PDF, downloaded as CSV or HTML, or scheduled.
- **Integrations.** Import indicators from free text, CSV or STIX. Export to STIX 2.1, CSV, JSON or a Splunk lookup. The project includes Splunk, Sentinel and Elastic snippets, a REST API and per-client API keys.
- **Multi-tenant by design.** Clients only ever see shared intelligence plus their own data. Postgres row-level security enforces this, and the test suite checks it.

```
web/          The PWA (plain HTML/CSS/JS, no build step). Runs today on deterministic demo data.
supabase/     Backend: Postgres schema + RLS, SSQL→SQL compiler, feed connectors & API (Deno edge functions)
docs/         Architecture, query language, deployment, roadmap
tests/        Query-language unit tests (Node)
scripts/      Helpers (sync shared code)
.github/      Pages deploy + CI
```

## Try it now

```bash
cd web && python3 -m http.server 8080     # then open http://localhost:8080
```

To explore, sign in as any demo persona. Signing in as **Jordan Reyes (ShieldSync admin)** lets you switch between client workspaces. **Marcus Webb (Viewer)** shows the read-only experience.

All demo data is fictional. IPs come only from the RFC 5737 documentation ranges, domains use the reserved `.example`, `.test` and `.invalid` TLDs, CVE IDs use the year 2099, and every actor, malware family and vendor is invented. STIX exports made in demo mode carry the label `demo-data-not-real`.

## Tests

```bash
node tests/query-lang.test.js                         # parser / serializer / evaluator
PGHOST=… PGUSER=… supabase/tests/run.sh               # DB: SQL-vs-browser parity (88 queries) + tenant-isolation checks
```

## Next steps

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) to put the app on `intel.shieldsync.net` and stand up the Supabase backend. See [docs/ROADMAP.md](docs/ROADMAP.md) for phase 2 (live data) and later phases.

© ShieldSync LLC. All rights reserved.
