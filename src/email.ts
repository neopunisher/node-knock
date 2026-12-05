/**
 * Passive email-address harvesting. Collects addresses under a domain from
 * third-party sources that never contact the target itself. Ships one source
 * — Certificate Transparency (crt.sh), which indexes the email identities in
 * S/MIME and client certificates — and takes a pluggable `sources` list so
 * callers can add their own (keyservers, code-forge commit metadata, ...).
 */
import { normalizeDomain, crtShQuery } from './index.ts';
import type { KnockFetch } from './index.ts';

/** Context handed to each source: the shared fetch double, timeout and signal. */
export interface EmailSourceContext {
  fetch?: KnockFetch;
  /** Per-request timeout in milliseconds. */
  timeout?: number;
  signal?: AbortSignal;
}

/** A passive source of email addresses. `collect` returns raw candidates; the
 * harvester normalizes, scope-filters and dedupes them. */
export interface EmailSource {
  name: string;
  collect(domain: string, ctx: EmailSourceContext): Promise<string[]>;
}

export interface EmailResult {
  address: string;
  /** Names of the sources that reported this address. */
  sources: string[];
}

export interface EmailHarvestReport {
  domain: string;
  /** Unique, in-scope addresses, sorted. */
  emails: EmailResult[];
  /** Per-source outcome; `error` is set when that source failed (others still run). */
  sources: { name: string; count: number; error: string | null }[];
  stats: { emails: number; durationMs: number };
}

export interface HarvestEmailsOptions {
  /** Sources to query. Default: `[crtShEmailSource]`. */
  sources?: EmailSource[];
  /** Per-source request timeout in milliseconds. Default 30000. */
  timeout?: number;
  signal?: AbortSignal;
  /** Injectable fetch implementation, shared by the built-in sources. */
  fetch?: KnockFetch;
  /** Called once per unique in-scope address, in sorted order. */
  onResult?: (result: EmailResult) => void;
}

// Loose extractor; candidates are validated strictly by normalizeEmail afterward.
const EMAIL_PATTERN = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
const VALID_EMAIL = /^[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/;

function normalizeEmail(raw: string): string | null {
  const email = raw.trim().toLowerCase().replace(/\.+$/, '');
  return VALID_EMAIL.test(email) ? email : null;
}

function inScope(email: string, domain: string): boolean {
  const host = email.slice(email.indexOf('@') + 1);
  return host === domain || host.endsWith(`.${domain}`);
}

/**
 * crt.sh email source: certificate records whose subject or SAN carries an
 * `@domain` email identity. One passive HTTPS request to crt.sh, no contact
 * with the target.
 */
export const crtShEmailSource: EmailSource = {
  name: 'crt.sh',
  async collect(domain, { fetch, timeout, signal }) {
    const entries = await crtShQuery(`%@%${domain}`, { fetch, timeout, signal });
    const emails: string[] = [];
    for (const entry of entries) {
      const record = entry as { common_name?: unknown; name_value?: unknown };
      const text = `${record?.common_name ?? ''}\n${record?.name_value ?? ''}`;
      for (const match of text.matchAll(EMAIL_PATTERN)) emails.push(match[0]);
    }
    return emails;
  },
};

/**
 * Harvest email addresses for `domain` from passive sources. Addresses are
 * normalized, restricted to the domain (or its subdomains), deduplicated and
 * returned sorted. A failing source is recorded in `report.sources` and does
 * not abort the others.
 */
export async function harvestEmails(
  domain: string,
  options: HarvestEmailsOptions = {},
): Promise<EmailHarvestReport> {
  const target = normalizeDomain(domain);
  const {
    sources = [crtShEmailSource],
    timeout = 30000,
    signal,
    fetch,
    onResult,
  } = options;
  const started = Date.now();
  const found = new Map<string, Set<string>>();
  const sourceReports: EmailHarvestReport['sources'] = [];

  for (const source of sources) {
    signal?.throwIfAborted();
    const local = new Set<string>();
    let error: string | null = null;
    try {
      const raw = await source.collect(target, { fetch, timeout, signal });
      for (const candidate of raw) {
        const email = normalizeEmail(candidate);
        if (email && inScope(email, target)) local.add(email);
      }
    } catch (err) {
      if (signal?.aborted) throw err;
      error = err instanceof Error ? err.message : String(err);
    }
    for (const email of local) {
      let names = found.get(email);
      if (!names) found.set(email, (names = new Set()));
      names.add(source.name);
    }
    sourceReports.push({ name: source.name, count: local.size, error });
  }

  const emails: EmailResult[] = [...found.entries()]
    .map(([address, names]) => ({ address, sources: [...names].sort() }))
    .sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
  for (const result of emails) onResult?.(result);

  return {
    domain: target,
    emails,
    sources: sourceReports,
    stats: { emails: emails.length, durationMs: Date.now() - started },
  };
}
