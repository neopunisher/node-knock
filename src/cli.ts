#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import process from 'node:process';
import { knock, smtpUsers, harvestEmails, wordlists } from './index.ts';
import type {
  KnockOptions,
  KnockReport,
  KnockResult,
  KnockSource,
  SmtpUsersOptions,
  SmtpUserResult,
  SmtpMethod,
  EmailResult,
} from './index.ts';

const { version } = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { version: string };

const HELP = `knock ${version} — subdomain and user enumeration

Usage
  knock [options] <domain> [domain ...]

Modes (default: subdomain enumeration)
  Subdomain enumeration combines Certificate Transparency logs (crt.sh,
  passive) with a wordlist DNS brute force; wildcard DNS is detected and
  filtered. --smtp and --emails switch to username / email enumeration.

Subdomain options
  -l, --list <path|subs|org>  wordlist file, or a bundled list by name
                              (default: "subs", ~31k entries)
  -p, --passive               skip the wordlist brute force (CT lookup only)
      --no-ct                 skip the Certificate Transparency lookup
      --ct-timeout <ms>       crt.sh timeout per attempt (default: 30000)
      --no-verify             report CT names without resolving them
      --full-host             scan the exact host given, without reducing it
                              to the registrable domain (Public Suffix List)
  -c, --concurrency <n>       parallel DNS queries (default: 64)
  -t, --timeout <ms>          per-query DNS timeout (default: 5000)
  -s, --server <ip>           DNS server to use, repeatable
  -6, --ipv6                  also resolve AAAA records
  -w, --web                   probe http/https on found hosts

SMTP user enumeration (--smtp)
      --smtp                  enumerate usernames on the domain's mail servers
      --users <path>          username wordlist (default: bundled ~150 names)
      --method <rcpt|vrfy>    probe method (default: rcpt)
      --helo <name>           EHLO/HELO name (default: the domain)
      --from <address>        MAIL FROM for the rcpt method (default: postmaster@<helo>)
      --port <n>              SMTP port (default: 25)
  -t, --timeout <ms>          per-reply timeout (default: 10000)
  -s, --server <ip>           DNS server for MX resolution, repeatable
      ! active: connects to the target's MX. RCPT/VRFY probing is what
        spam filters and blocklists (Spamhaus et al.) flag as spammer
        behaviour — it can get your sending IP and HELO domain blacklisted.

Email harvesting (--emails)
      --emails                harvest addresses from passive sources (crt.sh)
      --ct-timeout <ms>       per-source request timeout (default: 30000)

Shared
      --mcp                   run as an MCP server on stdio (for AI agents)
  -j, --json                  print the full report as JSON
  -q, --quiet                 results only, no summary
  -h, --help                  show this help
  -V, --version               print the version

Examples
  knock example.com
  knock --passive --json example.com
  knock --smtp --users ./names.txt example.com
  knock --emails example.com
  claude mcp add knock -- npx -y knock --mcp

Only scan domains you own or are authorized to assess. --smtp connects to
the target's mail servers; that probing can get your IP blacklisted.`;

function fail(message: string): never {
  process.stderr.write(`knock: ${message}\n`);
  process.exit(1);
}

function parseCliArgs() {
  try {
    return parseArgs({
      allowPositionals: true,
      options: {
        list: { type: 'string', short: 'l' },
        passive: { type: 'boolean', short: 'p', default: false },
        'no-ct': { type: 'boolean', default: false },
        'ct-timeout': { type: 'string', default: '30000' },
        'no-verify': { type: 'boolean', default: false },
        'full-host': { type: 'boolean', default: false },
        concurrency: { type: 'string', short: 'c', default: '64' },
        timeout: { type: 'string', short: 't' },
        server: { type: 'string', short: 's', multiple: true },
        ipv6: { type: 'boolean', short: '6', default: false },
        web: { type: 'boolean', short: 'w', default: false },
        smtp: { type: 'boolean', default: false },
        emails: { type: 'boolean', default: false },
        users: { type: 'string' },
        method: { type: 'string' },
        helo: { type: 'string' },
        from: { type: 'string' },
        port: { type: 'string' },
        mcp: { type: 'boolean', default: false },
        json: { type: 'boolean', short: 'j', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'V', default: false },
      },
    });
  } catch (error) {
    return fail(error instanceof Error ? error.message : String(error));
  }
}

const { values: flags, positionals: domains } = parseCliArgs();

if (flags.help) {
  console.log(HELP);
  process.exit(0);
}
if (flags.version) {
  console.log(version);
  process.exit(0);
}
if (flags.mcp) {
  const { serveMcp } = await import('./mcp.ts');
  await serveMcp();
  process.exit(0);
}
if (flags.smtp && flags.emails) {
  fail('--smtp and --emails cannot be combined; pick one');
}
if (domains.length === 0) {
  fail('no domain given (try: knock example.com, or --help)');
}

const integer = (name: string, value: string): number => {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) fail(`--${name} expects a positive integer, got "${value}"`);
  return n;
};

const quiet = flags.quiet;
const json = flags.json;
const reports: unknown[] = [];
let failed = false;

const durationNote = (ms: number) => `${(ms / 1000).toFixed(1)}s`;

async function runSmtp(): Promise<void> {
  if (flags.method && flags.method !== 'rcpt' && flags.method !== 'vrfy') {
    fail('--method must be "rcpt" or "vrfy"');
  }
  const options: SmtpUsersOptions = {
    method: flags.method as SmtpMethod | undefined,
    helo: flags.helo,
    from: flags.from,
    servers: flags.server,
    timeout: flags.timeout ? integer('timeout', flags.timeout) : undefined,
    port: flags.port ? integer('port', flags.port) : undefined,
  };
  if (flags.users) options.userlist = flags.users;

  if (!quiet) {
    process.stderr.write(
      '! --smtp connects to the target MX and probes it with RCPT/VRFY. That is\n' +
        '! classic spammer behaviour: it can get your sending IP and HELO domain\n' +
        '! blacklisted (Spamhaus et al.). Only run it against mail you are authorized\n' +
        '! to assess, from an IP you are willing to burn.\n',
    );
  }

  const printUser = (result: SmtpUserResult): void => {
    if (quiet) console.log(result.email);
    else console.log(`${result.email}  [${result.code}]`);
  };

  for (const domain of domains) {
    try {
      const report = await smtpUsers(domain, {
        ...options,
        onResult: json ? undefined : printUser,
      });
      reports.push(report);
      if (report.error) {
        failed = true;
        process.stderr.write(`! ${report.domain}: ${report.error}\n`);
      }
      if (!json && !quiet) {
        if (report.catchAll) {
          process.stderr.write(
            `! ${report.domain}: ${report.host} accepts any recipient (catch-all) — cannot enumerate\n`,
          );
        }
        process.stderr.write(
          `# ${report.domain}: ${report.stats.found} users from ${report.stats.probed} probed` +
            ` on ${report.host}${report.mx ? '' : ' (implicit MX)'} via ${report.method.toUpperCase()}` +
            ` in ${durationNote(report.stats.durationMs)}\n`,
        );
      }
    } catch (error) {
      failed = true;
      process.stderr.write(`knock: ${domain}: ${error instanceof Error ? error.message : String(error)}\n`);
    }
  }
}

async function runEmails(): Promise<void> {
  const printEmail = (result: EmailResult): void => {
    if (quiet) console.log(result.address);
    else console.log(`${result.address}  [${result.sources.join(',')}]`);
  };

  for (const domain of domains) {
    try {
      const report = await harvestEmails(domain, {
        timeout: integer('ct-timeout', flags['ct-timeout']),
        onResult: json ? undefined : printEmail,
      });
      reports.push(report);
      const errored = report.sources.filter((s) => s.error);
      for (const source of errored) {
        process.stderr.write(`! ${report.domain}: source ${source.name} failed: ${source.error}\n`);
      }
      if (!json && !quiet) {
        const perSource = report.sources
          .map((s) => `${s.name}:${s.error ? 'err' : s.count}`)
          .join(' ');
        process.stderr.write(
          `# ${report.domain}: ${report.stats.emails} emails (${perSource}) in ${durationNote(report.stats.durationMs)}\n`,
        );
      }
    } catch (error) {
      failed = true;
      process.stderr.write(`knock: ${domain}: ${error instanceof Error ? error.message : String(error)}\n`);
    }
  }
}

async function runSubdomains(): Promise<void> {
  const options: KnockOptions = {
    concurrency: integer('concurrency', flags.concurrency),
    timeout: integer('timeout', flags.timeout ?? '5000'),
    servers: flags.server,
    family: flags.ipv6 ? 'any' : 4,
    ct: !flags['no-ct'],
    ctTimeout: integer('ct-timeout', flags['ct-timeout']),
    verify: !flags['no-verify'],
    baseDomainOnly: !flags['full-host'],
    web: flags.web,
  };
  if (flags.passive) options.words = [];
  if (flags.list === 'subs' || flags.list === 'org') options.wordlist = wordlists[flags.list];
  else if (flags.list) options.wordlist = flags.list;

  if (flags.passive && !options.ct) fail('--passive together with --no-ct leaves nothing to do');

  const sourceTag = (sources: KnockSource[]): string =>
    sources.length > 1 ? 'ct+list' : sources[0] === 'ct' ? 'ct' : 'list';

  const printResult = (result: KnockResult): void => {
    if (quiet) {
      console.log(result.name);
      return;
    }
    const addresses = result.addresses.length > 0 ? result.addresses.join(' ') : '-';
    const web = result.web
      ? `  https:${result.web.https ?? '-'} http:${result.web.http ?? '-'}`
      : '';
    console.log(`${result.name}  ${addresses}  [${sourceTag(result.sources)}]${web}`);
  };

  for (const domain of domains) {
    try {
      const report: KnockReport = await knock(domain, {
        ...options,
        onResult: json ? undefined : printResult,
      });
      reports.push(report);
      if (!json && !quiet) {
        const { stats, wildcard, ct } = report;
        if (wildcard.detected) {
          process.stderr.write(
            `! wildcard DNS on ${report.domain} (${wildcard.addresses.join(', ')}) — matching wordlist hits suppressed\n`,
          );
        }
        if (ct.error) process.stderr.write(`! ct lookup failed: ${ct.error}\n`);
        const ctNote = !ct.enabled
          ? ''
          : ct.error
            ? ', ct lookup failed'
            : `, ${ct.names} ct names (${ct.unresolved.length} unresolved)`;
        process.stderr.write(
          `# ${report.domain}: ${stats.found} found from ${stats.candidates} candidates${ctNote} in ${durationNote(stats.durationMs)}\n`,
        );
      }
    } catch (error) {
      failed = true;
      process.stderr.write(`knock: ${domain}: ${error instanceof Error ? error.message : String(error)}\n`);
    }
  }
}

if (flags.smtp) await runSmtp();
else if (flags.emails) await runEmails();
else await runSubdomains();

if (json && reports.length > 0) {
  console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
}
process.exitCode = failed ? 1 : 0;
