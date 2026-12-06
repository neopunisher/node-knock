# Changelog

## 1.2.0 (2026-12-06)

### Fixed
- The crt.sh lookup no longer fails a run just because crt.sh is slow. The
  timeout is now 30s per attempt (was 15s), and a timeout, network error or
  429/5xx response is retried once, by which time crt.sh has usually cached
  the query. A timeout reports "crt.sh did not respond within …" rather than
  the bare abort message.
- The CLI and MCP summaries no longer claim "0 ct names" when the CT lookup
  failed.

### Added
- Username enumeration. `smtpUsers(domain, options?)` enumerates valid mailbox
  usernames on a domain's mail servers over SMTP (`RCPT TO` by default, or
  `VRFY`), resolving MX with an implicit A-record fallback and detecting
  catch-all servers via a random baseline probe. Exposed as the `--smtp` CLI
  mode (with `--users`, `--method`, `--helo`, `--from`, `--port`) and the
  `knock_smtp_users` MCP tool. The transport and MX resolver are injectable.
  Because `RCPT`/`VRFY` probing can get the sending IP and HELO domain
  blacklisted, the docs, the CLI help, a stderr caution printed before the
  `--smtp` run, and the MCP tool/server descriptions all flag it as intrusive.
- Passive email harvesting. `harvestEmails(domain, options?)` collects email
  addresses under a domain from pluggable passive sources — shipping a crt.sh
  source that mines certificate email identities — restricted to the domain
  and its subdomains. Exposed as the `--emails` CLI mode and the
  `knock_harvest_emails` MCP tool.
- A bundled `lists/users.txt` username wordlist, exported as `wordlists.users`.
- `crtShQuery(identity, options?)` export: run a raw crt.sh identity query and
  get back the decoded JSON records (shared by the CT and email lookups).
- `--ct-timeout <ms>` CLI flag and `ctTimeout` on the `knock_enumerate` MCP
  tool.

### Changed
- **New default wordlist** (`lists/subs.txt`, still ~31k labels): the 31,000
  subdomain labels most used in the wild, most common first, measured from
  the ip.thc.org October 2026 DNS dump (3.03B hostnames under 505M registrable
  domains). Labels are ranked by how many distinct domains use them, so
  wildcard zones can't skew the order; rDNS and IP-derived labels are
  excluded. Common names the old list missed or ranked last are now near the
  top (`staging`, `smtp`, `autoconfig`, `mta-sts`, `gitlab`, `n8n`,
  `grafana`, `autodiscover`, `test`), so a brute force cut short by
  `AbortSignal` finds more. Only 1,850 labels carry over from the old list.

## 1.1.0 (2026-09-26)

### Added
- **MCP server**: `knock --mcp` serves the Model Context Protocol over stdio
  with `knock_enumerate`, `knock_ct_lookup` and `knock_registrable_domain`
  tools (structured output, progress notifications, cancellation). Hand-rolled
  JSON-RPC, so still zero runtime dependencies.
- `llms.txt`, an agent-oriented API reference shipped in the package, and
  `AGENTS.md` / `CLAUDE.md` contributor guidance for coding agents.

## 1.0.0 (2026)

Complete modernization — a rewrite of the 2014-era `0.1.0`.

### Added
- **Certificate Transparency source**: passive subdomain discovery via crt.sh
  (`certSubdomains()`, on by default in `knock()`), with DNS verification and
  an `unresolved` list for stale/internal certificate names.
- Actual enumeration (the old `lib.js` stopped at normalizing the domain):
  wordlist DNS brute force with a bounded concurrency pool, wildcard DNS
  detection/suppression, optional http/https probing, `AbortSignal` support,
  streaming `onResult` callback, per-run stats.
- Real CLI (`knock <domain>`): `--passive`, `--no-ct`, `--no-verify`,
  `--full-host`, `--list`, `--concurrency`, `--server`, `--ipv6`, `--web`,
  `--json`, `--quiet`.
- Public Suffix List support with a vendored snapshot (`npm run update-psl`):
  targets reduce to their registrable domain by default (what `tldtools` did
  in 0.x), with `getRegistrableDomain` / `getPublicSuffix` /
  `loadPublicSuffixList` exported and `baseDomainOnly` / `icannOnly` / `psl`
  options on `knock()`.
- TypeScript type definitions, `node:test` suite, CI (Node 20/22/24), and npm
  trusted publishing (OIDC) with provenance.

### Changed
- **Breaking**: ESM-only, Node >= 22, and a new API —
  `knock(domain, opts)` returns a Promise of a report instead of taking a
  callback.
- Rewritten in TypeScript (`src/`, compiled to `dist/`; tests run the `.ts`
  sources directly via Node's type stripping).
- Zero runtime dependencies: `request`, `optimist`, `step`, `glob`,
  `tldtools` and the undeclared `underscore` are gone, replaced by
  `node:dns/promises`, `fetch`, `util.parseArgs` and async/await.
- The bundled `subs.txt` / `org.txt` wordlists are unchanged and now exposed
  via the `wordlists` export.
