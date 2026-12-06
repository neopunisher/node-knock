/**
 * SMTP username enumeration. Resolves a domain's mail exchangers, opens an
 * SMTP session, and probes a username wordlist with RCPT TO (default) or VRFY,
 * classifying each address as present or absent by the server's reply code.
 *
 * A server that accepts every recipient (a catch-all) makes the results
 * meaningless, so a random baseline address is probed first; if it is
 * accepted, enumeration is skipped and `catchAll` is reported instead.
 *
 * The transport and the MX resolver are injectable so the logic is tested
 * without touching the network, matching the `fetch`/`resolver` doubles used
 * elsewhere in the package.
 */
import net from 'node:net';
import { Resolver } from 'node:dns/promises';
import { randomBytes } from 'node:crypto';
import { normalizeDomain, wordlists, loadWordlist } from './index.ts';

export type SmtpMethod = 'rcpt' | 'vrfy';

/** A full-duplex text transport over one SMTP connection. */
export interface SmtpConnection {
  /** Next chunk of server text, or `null` once the server closes the stream. Rejects on a transport error. */
  read(): Promise<string | null>;
  /** Write a command (CRLF included by the caller). */
  write(data: string): void;
  /** Close the connection. */
  close(): void;
}

export type SmtpConnect = (opts: {
  host: string;
  port: number;
  signal?: AbortSignal;
}) => Promise<SmtpConnection>;

/** Minimal MX/A resolver surface; satisfied by dns.promises.Resolver or a double. */
export interface MxResolver {
  resolveMx(hostname: string): Promise<Array<{ exchange: string; priority: number }>>;
}

export interface SmtpUserResult {
  user: string;
  email: string;
  /** SMTP reply code that accepted the address. */
  code: number;
  /** SMTP reply text. */
  message: string;
}

export interface SmtpUserReport {
  domain: string;
  /** MX host used, or null when falling back to the domain's implicit A-record MX. */
  mx: string | null;
  /** Host actually connected to. */
  host: string;
  method: SmtpMethod;
  /** The server accepted a random baseline recipient; enumeration was skipped. */
  catchAll: boolean;
  /** Users the server reported as present (empty when `catchAll`). */
  results: SmtpUserResult[];
  stats: { users: number; probed: number; found: number; durationMs: number };
  /** Fatal error (connection or protocol); partial results may still be present. */
  error: string | null;
}

export interface SmtpUsersOptions {
  /** Usernames to try. Takes precedence over `userlist`. */
  users?: string[];
  /** Path to a username wordlist. Defaults to the bundled `wordlists.users`. */
  userlist?: string;
  /** Probe method: 'rcpt' (RCPT TO, default) or 'vrfy' (VRFY). */
  method?: SmtpMethod;
  /** Name sent in EHLO/HELO. Defaults to the target domain. */
  helo?: string;
  /** MAIL FROM address used by the 'rcpt' method. Defaults to `postmaster@<helo>`. */
  from?: string;
  /** TCP port. Default 25. */
  port?: number;
  /** Per-reply timeout in milliseconds. Default 10000. */
  timeout?: number;
  /** DNS servers for MX resolution instead of the system resolvers. */
  servers?: string[];
  signal?: AbortSignal;
  /** Injectable MX resolver, mainly for testing. */
  resolver?: MxResolver;
  /** Injectable transport, mainly for testing. */
  connect?: SmtpConnect;
  /** Called with each present user as it is discovered. */
  onResult?: (result: SmtpUserResult) => void;
}

interface Reply {
  code: number;
  text: string;
}

const NO_MX_CODES = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN']);

/** Real TCP transport backed by node:net. */
export const tcpConnect: SmtpConnect = ({ host, port, signal }) =>
  new Promise<SmtpConnection>((resolve, reject) => {
    signal?.throwIfAborted();
    const socket = net.connect({ host, port });
    socket.setEncoding('utf8');

    const buffer: string[] = [];
    let waiter: { resolve: (v: string | null) => void; reject: (e: unknown) => void } | null = null;
    let failure: Error | null = null;
    let eof = false;
    let connected = false;

    const deliver = () => {
      if (!waiter) return;
      if (buffer.length > 0) {
        const w = waiter;
        waiter = null;
        w.resolve(buffer.shift()!);
      } else if (failure) {
        const w = waiter;
        waiter = null;
        w.reject(failure);
      } else if (eof) {
        const w = waiter;
        waiter = null;
        w.resolve(null);
      }
    };

    const onAbort = () => socket.destroy(abortReason(signal));

    socket.on('data', (chunk: string) => {
      buffer.push(chunk);
      deliver();
    });
    socket.on('end', () => {
      eof = true;
      deliver();
    });
    socket.on('close', () => {
      eof = true;
      deliver();
    });
    socket.on('error', (err: Error) => {
      if (!connected) {
        reject(err);
        return;
      }
      failure = err;
      deliver();
    });
    socket.on('connect', () => {
      connected = true;
      signal?.addEventListener('abort', onAbort, { once: true });
      resolve({
        read() {
          if (buffer.length > 0) return Promise.resolve(buffer.shift()!);
          if (failure) return Promise.reject(failure);
          if (eof) return Promise.resolve(null);
          return new Promise<string | null>((res, rej) => {
            waiter = { resolve: res, reject: rej };
          });
        },
        write(data) {
          socket.write(data);
        },
        close() {
          signal?.removeEventListener('abort', onAbort);
          socket.destroy();
        },
      });
    });
  });

function abortReason(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  return reason instanceof Error ? reason : new Error('aborted');
}

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Reads complete SMTP replies (joining `250-` continuation lines) off a connection. */
class ReplyReader {
  private buf = '';
  private readonly conn: SmtpConnection;
  constructor(conn: SmtpConnection) {
    this.conn = conn;
  }

  async read(): Promise<Reply> {
    for (;;) {
      const reply = this.take();
      if (reply) return reply;
      const chunk = await this.conn.read();
      if (chunk === null) {
        const leftover = this.buf.trim();
        if (leftover) {
          this.buf = '';
          const m = /^(\d{3})/.exec(leftover);
          return { code: m ? Number(m[1]) : 0, text: leftover };
        }
        throw new Error('connection closed by server');
      }
      this.buf += chunk;
    }
  }

  private take(): Reply | null {
    const lines: string[] = [];
    let rest = this.buf;
    let consumed = 0;
    for (;;) {
      const nl = rest.indexOf('\n');
      if (nl === -1) return null;
      const line = rest.slice(0, nl).replace(/\r$/, '');
      rest = rest.slice(nl + 1);
      consumed += nl + 1;
      lines.push(line);
      const m = /^(\d{3})([ -])/.exec(line);
      if (m && m[2] === ' ') {
        this.buf = this.buf.slice(consumed);
        return {
          code: Number(m[1]),
          text: lines.map((l) => l.replace(/^\d{3}[ -]?/, '')).join(' ').trim(),
        };
      }
    }
  }
}

function raceTimeout<T>(promise: Promise<T>, ms: number, note: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(note)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer)) as Promise<T>;
}

const is2xx = (reply: Reply) => reply.code >= 200 && reply.code < 300;
// 250/251 = recipient OK / will forward. 252 (VRFY) means "cannot verify" — not proof of existence.
const accepted = (reply: Reply) => reply.code === 250 || reply.code === 251;

function fmt(reply: Reply): string {
  return `${reply.code}${reply.text ? ` ${reply.text}` : ''}`;
}

interface ConverseParams {
  helo: string;
  from: string;
  method: SmtpMethod;
  users: string[];
  domain: string;
  timeout: number;
  signal?: AbortSignal;
  onResult?: (result: SmtpUserResult) => void;
}

async function converse(
  conn: SmtpConnection,
  params: ConverseParams,
): Promise<{ catchAll: boolean; results: SmtpUserResult[]; probed: number }> {
  const reader = new ReplyReader(conn);
  const read = () => raceTimeout(reader.read(), params.timeout, 'SMTP read timed out');
  const cmd = (line: string) => {
    params.signal?.throwIfAborted();
    conn.write(`${line}\r\n`);
    return read();
  };

  const banner = await read();
  if (!is2xx(banner)) throw new Error(`unexpected SMTP banner: ${fmt(banner)}`);

  let greeting = await cmd(`EHLO ${params.helo}`);
  if (!is2xx(greeting)) {
    greeting = await cmd(`HELO ${params.helo}`);
    if (!is2xx(greeting)) throw new Error(`EHLO/HELO rejected: ${fmt(greeting)}`);
  }

  if (params.method === 'rcpt') {
    const mailFrom = await cmd(`MAIL FROM:<${params.from}>`);
    if (!is2xx(mailFrom)) throw new Error(`MAIL FROM rejected: ${fmt(mailFrom)}`);
  }

  let probed = 0;
  const probe = (user: string) => {
    probed += 1;
    return params.method === 'vrfy'
      ? cmd(`VRFY ${user}`)
      : cmd(`RCPT TO:<${user}@${params.domain}>`);
  };

  const quit = async () => {
    try {
      await cmd('QUIT');
    } catch {
      // best effort; the connection is closed regardless
    }
    conn.close();
  };

  // Baseline: a random local-part that should not exist. If the server accepts
  // it, every address will be accepted too, so enumeration tells us nothing.
  const baseline = await probe(`knock-${randomBytes(6).toString('hex')}`);
  if (params.method === 'vrfy' && (baseline.code === 500 || baseline.code === 502)) {
    await quit();
    throw new Error(`VRFY not supported (${fmt(baseline)}); try method "rcpt"`);
  }
  if (accepted(baseline)) {
    await quit();
    return { catchAll: true, results: [], probed };
  }

  const results: SmtpUserResult[] = [];
  for (const user of params.users) {
    params.signal?.throwIfAborted();
    const reply = await probe(user);
    if (accepted(reply)) {
      const result: SmtpUserResult = {
        user,
        email: `${user}@${params.domain}`,
        code: reply.code,
        message: reply.text,
      };
      results.push(result);
      params.onResult?.(result);
    }
  }
  await quit();
  return { catchAll: false, results, probed };
}

function makeMxResolver(servers?: string[]): MxResolver {
  const resolver = new Resolver();
  if (servers && servers.length > 0) resolver.setServers(servers);
  return resolver;
}

/**
 * Enumerate valid usernames on `domain`'s mail servers.
 *
 * Resolves the domain's MX records (falling back to the domain itself as an
 * implicit MX), connects, and probes each username. Connection and protocol
 * failures are captured in `report.error` rather than thrown; an aborted
 * `signal` rejects.
 */
export async function smtpUsers(
  domain: string,
  options: SmtpUsersOptions = {},
): Promise<SmtpUserReport> {
  const target = normalizeDomain(domain);
  const method: SmtpMethod = options.method ?? 'rcpt';
  const helo = options.helo ?? target;
  const from = options.from ?? `postmaster@${helo}`;
  const port = options.port ?? 25;
  const timeout = options.timeout ?? 10000;
  const { signal, onResult } = options;
  const resolver = options.resolver ?? makeMxResolver(options.servers);
  const connect = options.connect ?? tcpConnect;
  const started = Date.now();
  signal?.throwIfAborted();

  const users = options.users ?? (await loadWordlist(options.userlist ?? wordlists.users));

  const report: SmtpUserReport = {
    domain: target,
    mx: null,
    host: target,
    method,
    catchAll: false,
    results: [],
    stats: { users: users.length, probed: 0, found: 0, durationMs: 0 },
    error: null,
  };

  const finish = (): SmtpUserReport => {
    report.stats.found = report.results.length;
    report.stats.durationMs = Date.now() - started;
    return report;
  };

  try {
    const mx = await resolver.resolveMx(target);
    const best = [...mx].sort((a, b) => a.priority - b.priority)[0];
    if (best) {
      report.mx = best.exchange;
      report.host = best.exchange;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code ?? '';
    if (!NO_MX_CODES.has(code)) {
      report.error = `MX lookup for ${target} failed: ${message(err)}`;
      return finish();
    }
    // No MX record: fall back to the domain's implicit A-record MX (host = target).
  }

  signal?.throwIfAborted();

  let conn: SmtpConnection;
  try {
    conn = await connect({ host: report.host, port, signal });
  } catch (err) {
    if (signal?.aborted) throw err;
    report.error = `connect to ${report.host}:${port} failed: ${message(err)}`;
    return finish();
  }

  try {
    const outcome = await converse(conn, {
      helo,
      from,
      method,
      users,
      domain: target,
      timeout,
      signal,
      onResult,
    });
    report.catchAll = outcome.catchAll;
    report.results = outcome.results;
    report.stats.probed = outcome.probed;
  } catch (err) {
    try {
      conn.close();
    } catch {
      // already closed
    }
    if (signal?.aborted) throw err;
    report.error = message(err);
  }

  return finish();
}
