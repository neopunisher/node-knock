![KNOCK](.github/banner.png)

# knock

> Knock, knock. Who's there?

Subdomain enumeration for Node.js. Pulls candidate names from **Certificate
Transparency logs** (passive, via [crt.sh](https://crt.sh)) and a bundled
**31k-entry wordlist** (active DNS brute force), detects wildcard DNS so you
don't drown in false positives, and verifies everything with real lookups.
It also enumerates **mail-server usernames** (SMTP `RCPT`/`VRFY`, with
catch-all detection) and **harvests email addresses** from passive sources.

Use it as a CLI, a library, or an **MCP server** for AI agents. Zero
runtime dependencies. Great for attack-surface audits, pen-test recon,
or checking what a new client actually has exposed.

[![npm version](https://img.shields.io/npm/v/knock.svg)](https://www.npmjs.com/package/knock)
[![CI](https://github.com/neopunisher/node-knock/actions/workflows/ci.yml/badge.svg)](https://github.com/neopunisher/node-knock/actions/workflows/ci.yml)

## Install

```bash
npm install -g knock   # CLI
npm install knock      # library
```

Or run the CLI without installing:

```bash
npx knock example.com
```

Requires Node.js >= 22.

## CLI

```bash
knock example.com
```

```
www.example.com  93.184.216.34  [ct+list]
api.example.com  203.0.113.10  [ct]
mail.example.com  198.51.100.7  [list]
# example.com: 3 found from 31307 candidates, 18 ct names (2 unresolved) in 41.3s
```

Useful flags:

| Flag | Effect |
| --- | --- |
| `-p, --passive` | Certificate Transparency only — no brute force |
| `--no-ct` | wordlist brute force only |
| `--ct-timeout <ms>` | crt.sh timeout per attempt (default 30000; retried once) |
| `--no-verify` | report CT names without resolving them |
| `--full-host` | scan the exact host given (skip the registrable-domain reduction) |
| `-l, --list <path\|subs\|org>` | custom wordlist, or a bundled one by name |
| `-c, --concurrency <n>` | parallel DNS queries (default 64) |
| `-s, --server <ip>` | DNS server to query (repeatable) |
| `-6, --ipv6` | also resolve AAAA records |
| `-w, --web` | probe http/https on each found host |
| `-j, --json` | full report as JSON |
| `-q, --quiet` | hostnames only (pipe-friendly) |
| `--mcp` | run as an MCP server on stdio (see below) |

Found hosts stream to stdout as they resolve; diagnostics go to stderr, so
`knock -q example.com | sort` does what you'd hope.

## Library

```js
import { knock } from 'knock';

const report = await knock('example.com', { concurrency: 128 });

for (const { name, addresses, sources } of report.results) {
  console.log(name, addresses, sources); // 'www.example.com', ['93.184.216.34'], ['ct', 'wordlist']
}
console.log(report.wildcard); // { detected: false, addresses: [] }
console.log(report.ct);       // { enabled: true, names: 18, unresolved: [...], error: null }
console.log(report.stats);    // { words, candidates, queried, found, errors, durationMs }
```

Stream results as they're discovered, or go passive-only:

```js
await knock('example.com', { onResult: (r) => console.log(r.name) });

// Just the Certificate Transparency names, one HTTPS request, no DNS:
import { certSubdomains } from 'knock';
const names = await certSubdomains('example.com');
```

### Options

| Option | Default | Description |
| --- | --- | --- |
| `words` | — | array of labels to try (`[]` for passive-only) |
| `wordlist` | bundled `subs` | path to a wordlist file |
| `ct` | `true` | pull candidates from Certificate Transparency logs |
| `ctTimeout` | `30000` | crt.sh request timeout per attempt (ms); failures retry once |
| `verify` | `true` | resolve CT names over DNS |
| `concurrency` | `64` | parallel DNS queries |
| `timeout` / `tries` | `5000` / `2` | per-query DNS timeout (ms) and retries |
| `servers` | system | DNS servers to query |
| `family` | `4` | `4`, `6`, or `'any'` for A + AAAA |
| `wildcardTests` | `3` | random probes for wildcard detection (`0` disables) |
| `web` / `webTimeout` | `false` / `5000` | probe http/https on found hosts |
| `baseDomainOnly` | `true` | reduce the target to its registrable domain first |
| `icannOnly` | `false` | ignore the PSL's PRIVATE section (github.io, …) |
| `signal` | — | `AbortSignal` to cancel the run |
| `onResult` | — | callback fired per discovery |
| `resolver` / `fetch` / `psl` | built-in | injectable for testing |

The bundled wordlists are exposed as `wordlists.subs` (~31k labels,
popularity-ordered), `wordlists.org`, and `wordlists.users` (~150 usernames
and role accounts), and helpers `loadWordlist(path)` / `parseWordlist(text)` /
`normalizeDomain(input)` are exported too. Full TypeScript types ship with the
package.

## Username & email enumeration

Beyond subdomains, knock can enumerate valid **mailbox usernames** on a
domain's mail servers and **harvest email addresses** from passive sources.

```bash
# Probe the domain's MX hosts for valid usernames (RCPT TO by default).
knock --smtp example.com                 # bundled ~150-name list
knock --smtp --users ./names.txt example.com
knock --smtp --method vrfy example.com   # use VRFY instead of RCPT TO

# Collect addresses @example.com from passive sources (crt.sh today).
knock --emails example.com
knock --emails -q example.com | sort -u
```

```js
import { smtpUsers, harvestEmails } from 'knock';

const smtp = await smtpUsers('example.com', { users: ['admin', 'root', 'info'] });
if (smtp.catchAll) console.log('catch-all server — results unreliable');
else for (const { email } of smtp.results) console.log(email);

const { emails } = await harvestEmails('example.com');
for (const { address, sources } of emails) console.log(address, sources);
```

`smtpUsers()` resolves the domain's MX (falling back to its implicit
A-record MX), then probes each username — but first probes a random baseline
address and, if the server accepts it, reports `catchAll: true` and stops,
since enumeration would be meaningless. It returns `{ domain, mx, host,
method, catchAll, results, stats, error }`; connection and protocol failures
land in `error` rather than throwing. Options: `users` / `userlist`, `method`
(`'rcpt'` | `'vrfy'`), `helo`, `from`, `port` (25), `timeout` (10000 ms per
reply), `servers`, `signal`, `onResult`, and injectable `resolver` / `connect`
for testing.

`harvestEmails()` queries pluggable passive `sources` (default: a crt.sh
source that mines the email identities in S/MIME and client certificates),
restricts addresses to the domain and its subdomains, dedupes, and returns
`{ domain, emails, sources, stats }`. A failing source is recorded in
`report.sources` and does not abort the others. Options: `sources`, `timeout`
(30000 ms), `signal`, `fetch`, `onResult`.

> **SMTP enumeration is intrusive.** It connects to the target's mail servers
> and probes them with `RCPT TO`/`VRFY` — active, not passive. That traffic is
> exactly what spam filters and blocklist operators (Spamhaus, Barracuda, …)
> fingerprint as spammer behaviour, and it can get your **sending IP and HELO
> domain blacklisted**. Only run it against domains you are authorized to
> assess, from an IP you're willing to burn, and expect greylisting, rate
> limits and catch-all configurations to blunt it. When you only need addresses,
> prefer the passive `--emails` / `harvestEmails()` path, which never touches
> the target.

## MCP server

knock ships a [Model Context Protocol](https://modelcontextprotocol.io)
server, so AI agents (Claude Code, Claude Desktop, Cursor, …) can enumerate
subdomains directly. It runs over stdio:

```bash
claude mcp add knock -- npx -y knock --mcp
```

Or in any client's JSON config:

```json
{
  "mcpServers": {
    "knock": { "command": "npx", "args": ["-y", "knock", "--mcp"] }
  }
}
```

| Tool | Does |
| --- | --- |
| `knock_enumerate` | full run (CT + brute force, or `passive: true`), returns the report |
| `knock_ct_lookup` | Certificate Transparency names only — one HTTPS request, no DNS |
| `knock_harvest_emails` | harvest email addresses from passive sources (crt.sh) |
| `knock_smtp_users` | probe the domain's mail servers for valid usernames (active) |
| `knock_registrable_domain` | offline Public Suffix List lookup |

All tools return structured JSON, stream progress where applicable, and honor
cancellation. `knock_smtp_users` connects to the target's mail servers; the
rest are passive or offline. The server is implemented without the MCP SDK,
so the zero-dependency promise holds.

## AI docs

[`llms.txt`](llms.txt) is a compact, agent-oriented reference to the whole
API (library, CLI and MCP tools) and ships in the npm package at
`node_modules/knock/llms.txt`. Contributors' coding agents get repo
conventions from [`AGENTS.md`](AGENTS.md).

## How it works

0. **Public Suffix List** — input like `https://deep.www.example.co.uk/x` is
   first reduced to its registrable domain (`example.co.uk`) using a vendored
   [PSL](https://publicsuffix.org) snapshot (refresh with `npm run
   update-psl`), so private suffixes like `github.io` are handled correctly.
   `--full-host` / `baseDomainOnly: false` scans the host exactly as given,
   and the PSL helpers (`getRegistrableDomain`, `getPublicSuffix`,
   `loadPublicSuffixList`) are exported for standalone use.
1. **Certificate Transparency** — every publicly trusted TLS certificate is
   logged; querying the logs for `%.example.com` reveals names that were ever
   certified, including ones DNS brute forcing would never guess. Names that
   no longer resolve are reported in `ct.unresolved` — often the most
   interesting ones.
2. **Wildcard detection** — a few random labels are resolved first; if the
   zone answers for anything, wordlist hits that merely echo the wildcard
   answer are suppressed (CT-sourced names are kept: the certificate is
   evidence on its own).
3. **Brute force** — wordlist labels are resolved through a bounded worker
   pool using `node:dns` directly against your system resolvers (or servers
   you pick with `-s`).

## Alternatives

| Tool | What it is | How knock differs |
| --- | --- | --- |
| [crt.name](https://crt.name) | Hosted subdomain index built from Certificate Transparency plus other public sources, queried over HTTP (`/v1/search?apex=example.com`) or its MCP endpoint; free tier is 100 requests per IP per day | knock runs locally with no quota, adds a wordlist DNS brute force for names that never had a certificate, filters wildcard DNS, and verifies every name with a real lookup. crt.name's results are unverified and passive-only, so it is closest to `knock --passive --no-verify` |

## Development

TypeScript sources live in `src/` and run directly on Node's native type
stripping — `npm test` executes the `.ts` tests with `node --test`, no build
step needed. `npm run build` compiles `dist/` (what actually ships), and
`npm run knock -- example.com` runs the CLI from source.

## Responsible use

DNS brute forcing generates thousands of queries and CT lookups are logged.
Only scan domains you own or are explicitly authorized to assess.

## Publishing

Releases are published to npm from GitHub Actions via
[trusted publishing](https://docs.npmjs.com/trusted-publishers) (OIDC) — no
long-lived npm tokens — with provenance attestations generated automatically.

## License

MIT © [Carter Cole](https://github.com/neopunisher)
