# Changelog

## Unreleased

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
