# Deployment

## 1. Put the prototype on `intel.shieldsync.net` (about 15 minutes)

1. Create a new repo **`shieldsyncofficial/shieldsync-intelligence`** (keep it separate from `shieldsync-site`) and push this folder to it.
2. In the repo, go to **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions**. The included workflow, `.github/workflows/pages.yml`, publishes the `web/` folder on every push to `main`.
3. In **Namecheap → Domain List → shieldsync.net → Advanced DNS**, add the record below. Leave the records for `shieldsync.net` and `www` exactly as they are.

   | Type | Host | Value | TTL |
   |---|---|---|---|
   | CNAME | `intel` | `shieldsyncofficial.github.io.` | Automatic |

4. Back in **Settings → Pages**, set the custom domain to `intel.shieldsync.net`. Once the DNS check passes, tick **Enforce HTTPS**. Certificate issuance can take up to an hour.
5. Open `https://intel.shieldsync.net` on your phone and install it:
   - **iPhone:** Share → Add to Home Screen.
   - **Android:** ⋮ → Install app.
   - **Desktop Chrome/Edge:** use the install icon in the address bar.

> Recommended: verify `shieldsync.net` under GitHub **Settings → Pages → Verified domains** (org level). That way nobody else can claim `*.shieldsync.net` on Pages.

## 2. Stand up the backend (phase 2)

### Supabase project
- Create a project. Use the **Pro** plan for anything clients rely on, because Free-plan projects are paused after a week of inactivity.
- Install the [Supabase CLI](https://supabase.com/docs/guides/cli), then run:

```bash
supabase login
supabase link --project-ref YOUR-REF
supabase db push                       # applies supabase/migrations/*
./scripts/sync-shared.sh               # copy query-lang.js into functions/_shared
supabase functions deploy              # deploys every function in supabase/functions
```

### Secrets (stored in Supabase only, never in the browser)

```bash
supabase secrets set CRON_SECRET="$(openssl rand -hex 32)" \
  ABUSECH_AUTH_KEY=…        # free: https://auth.abuse.ch  (URLhaus + ThreatFox)
  OTX_API_KEY=…             # free: https://otx.alienvault.com
  ABUSEIPDB_API_KEY=…       # free tier, paid for volume
  NVD_API_KEY=…             # free, raises NVD rate limits
  ALLOWED_ORIGINS=https://intel.shieldsync.net \
  APP_URL=https://intel.shieldsync.net \
  RESEND_API_KEY=… ALERT_FROM_EMAIL="ShieldSync Intelligence <alerts@shieldsync.net>"   # optional email alerts
```

### Schedules
Open `supabase/cron.sql`, replace the project URL and the cron secret (use the same value as `CRON_SECRET`), and run it once in the SQL editor. This registers the feed and alert jobs with pg_cron.

### Auth
- **Authentication → URL configuration:** set the Site URL to `https://intel.shieldsync.net`.
- **Auth settings:** turn off public sign-ups (already off in `config.toml`). Configure custom SMTP from `shieldsync.net` so invite emails come from your own domain.
- Make yourself a platform admin:
  `insert into platform_admins select id from auth.users where email = 'you@shieldsync.net';`
- **Onboard a client:**
  1. `insert into tenants (id, name, sector) values ('client-slug', 'Client Name', 'Healthcare');`
  2. Invite the client's users from **Authentication → Users**.
  3. Add memberships: `insert into memberships (user_id, tenant_id, role) …`
  4. Add the client's assets to `tenant_assets`.

### Point the app at the backend
In the app, go to **Settings → Backend** and enter the project URL and the **anon** key. Phase 2 of the roadmap wires `SupabaseProvider` into every view and replaces demo sign-in with Supabase Auth.

### Optional: API on your own domain
Clients can call `https://YOUR-REF.supabase.co/functions/v1/api/v1/…` directly. If you want `api.intel.shieldsync.net` instead, either use Supabase's Custom Domain add-on or put a small reverse proxy in front (for example, a Cloudflare Worker).

## 3. Run the tests

```bash
node tests/query-lang.test.js
PGHOST=localhost PGUSER=postgres supabase/tests/run.sh     # any Postgres 15+; no Supabase needed
```

CI (`.github/workflows/ci.yml`) runs both on every push.
