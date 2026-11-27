# ShieldSync Query Language (SSQL)

The visual builder and the text editor are two views of the same query. Each one is a tree of **groups** (AND/OR) and **conditions**, and NOT can be applied to any node in the tree.

```
type:ip AND risk>=80 AND last_seen>=now-7d AND (tag:c2 OR source:threatfox) AND NOT country:ZZ
```

## Syntax

| Write | Meaning |
|---|---|
| `field:value` or `field=value` | is (case-insensitive). `*` is a wildcard: `value:203.0.113.*` |
| `field!=value` | is not |
| `field~text` | contains |
| `field:[a, b, c]` | is any of |
| `risk>=80`, `cvss>9`, `epss<0.1` | number comparisons `> >= < <=` |
| `last_seen>=now-7d` | within the last N `h` / `d` / `w` / `m` (30 days) / `y` |
| `first_seen>2026-01-01`, `first_seen<now-30d` | after / before |
| `"some phrase"` or `heron` | free-text search across value, name, description, tags, aliases, malware and actors |
| `AND`, `OR`, `NOT`, `( )` | AND binds tighter than OR, and two terms side by side mean AND. `-term` is short for `NOT term`. `&&` and `\|\|` also work. |

## Fields

| Field | Type | Applies to |
|---|---|---|
| `type` | ip, domain, url, hash, cve, actor, malware, asset | all |
| `value`, `risk` (0–99), `level` (low/medium/high/critical) | | all |
| `first_seen`, `last_seen`, `references` | | all |
| `source`, `tag`, `rule`, `actor`, `malware`, `technique` | lists | all |
| `asset_match` | true if the entity touches **your** registered assets | all |
| `watchlisted` | true if the entity is on one of your watchlists | all |
| `country`, `asn` | | ip |
| `tld`, `domain` | | domain, url |
| `hash_type`, `file_type` | | hash |
| `cvss`, `epss`, `kev`, `vendor`, `product` | | cve |
| `ransomware` | | cve, actor, malware, hash |
| `motivation`, `origin`, `sector`, `category` | | actor, malware |
| `asset_kind` | | asset |

When a field doesn't apply to an entity, every condition on that field evaluates as false for that entity, except `!=`. So `cvss>=9` never matches an IP, and `cvss!=9` always does.

## Where the language runs

- **Browser** (`web/js/query-lang.js`): parses the text, reports errors with a caret position, serializes queries and evaluates them against demo data.
- **Server** (`supabase/migrations/…03_query_and_ingest.sql`): `ssi_compile()` turns the parsed AST (JSON) into SQL. It only accepts fields from a whitelist, it quotes every value with `format(%L)`, and it casts numbers, booleans and dates, so injection attempts fail. The parity test checks that the browser and the database return identical results for 88 query/tenant combinations, and it includes an injection attempt among them.
- **API / edge functions** use a copy of the same file (`scripts/sync-shared.sh` keeps them identical).

## Examples

```
type:cve AND asset_match:true AND (kev:true OR epss>=0.3)          # patch these first
type:domain AND asset_match:true AND tag:typosquat                 # lookalikes of my brand
type:[ip, domain] AND tag:c2 AND risk>=90 AND last_seen>=now-1d    # fresh C2 to block
type:actor AND motivation:financial AND sector:Healthcare
malware:"Glass*" OR actor:"Cobalt Heron"
type:hash AND ransomware:true AND -source:client_submission
```
