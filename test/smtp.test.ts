import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { smtpUsers } from '../src/index.ts';
import type { SmtpConnect, SmtpConnection, MxResolver } from '../src/index.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

/** In-memory SMTP server double. `reply(verb, line)` returns the reply text (CRLF optional). */
function fakeSmtp(reply: (verb: string, line: string) => string, banner = '220 mail.test ESMTP') {
  const commands: string[] = [];
  const buffer: string[] = [];
  const state = { closed: false };
  let waiter: ((v: string | null) => void) | null = null;

  const push = (line: string) => {
    const chunk = /\r?\n$/.test(line) ? line : `${line}\r\n`;
    if (waiter) {
      const w = waiter;
      waiter = null;
      w(chunk);
    } else {
      buffer.push(chunk);
    }
  };
  push(banner);

  const conn: SmtpConnection = {
    read() {
      if (buffer.length) return Promise.resolve(buffer.shift()!);
      if (state.closed) return Promise.resolve(null);
      return new Promise<string | null>((resolve) => {
        waiter = resolve;
      });
    },
    write(data) {
      const line = data.replace(/\r?\n$/, '');
      commands.push(line);
      const verb = line.split(/\s+/)[0]!.toUpperCase();
      push(reply(verb, line));
    },
    close() {
      state.closed = true;
      if (waiter) {
        const w = waiter;
        waiter = null;
        w(null);
      }
    },
  };
  return Object.assign(conn, { commands, state });
}

/** A conventional server that knows a fixed set of users. */
function server(users: string[], { catchAll = false }: { catchAll?: boolean } = {}) {
  const known = new Set(users.map((u) => u.toLowerCase()));
  return (verb: string, line: string): string => {
    switch (verb) {
      case 'EHLO':
        return '250-mail.test greets you\r\n250-PIPELINING\r\n250 SIZE 10240000';
      case 'HELO':
        return '250 mail.test';
      case 'MAIL':
        return '250 2.1.0 Sender ok';
      case 'RCPT': {
        const user = /<([^@>]+)@/.exec(line)?.[1]?.toLowerCase() ?? '';
        return catchAll || known.has(user) ? '250 2.1.5 Recipient ok' : '550 5.1.1 User unknown';
      }
      case 'VRFY': {
        const user = line.slice(4).trim().toLowerCase();
        return catchAll || known.has(user)
          ? `250 Full Name <${user}@test>`
          : '550 5.1.1 User unknown';
      }
      case 'QUIT':
        return '221 Bye';
      default:
        return '500 unrecognized';
    }
  };
}

const mxResolver = (records: Array<{ exchange: string; priority: number }>): MxResolver => ({
  async resolveMx() {
    return records;
  },
});

const noMx: MxResolver = {
  async resolveMx() {
    throw Object.assign(new Error('no MX'), { code: 'ENODATA' });
  },
};

const connectTo = (conn: SmtpConnection): SmtpConnect => async () => conn;

test('smtpUsers finds users via RCPT, skipping the catch-all baseline', async () => {
  const conn = fakeSmtp(server(['admin', 'root']));
  const seen: string[] = [];
  const report = await smtpUsers('example.com', {
    users: ['admin', 'ghost', 'root'],
    resolver: mxResolver([
      { exchange: 'mx2.example.com', priority: 20 },
      { exchange: 'mx1.example.com', priority: 10 },
    ]),
    connect: connectTo(conn),
    onResult: (r) => seen.push(r.email),
  });

  assert.equal(report.mx, 'mx1.example.com'); // lowest priority wins
  assert.equal(report.host, 'mx1.example.com');
  assert.equal(report.method, 'rcpt');
  assert.equal(report.catchAll, false);
  assert.equal(report.error, null);
  assert.deepEqual(
    report.results.map((r) => r.email),
    ['admin@example.com', 'root@example.com'],
  );
  assert.equal(report.results[0]?.code, 250);
  assert.equal(report.stats.users, 3);
  assert.equal(report.stats.probed, 4); // baseline + 3 users
  assert.equal(report.stats.found, 2);
  assert.deepEqual(seen, ['admin@example.com', 'root@example.com']);
  // One MAIL FROM, a baseline RCPT, then one RCPT per user, then QUIT.
  assert.equal(conn.commands.filter((c) => c.startsWith('RCPT')).length, 4);
  assert.ok(conn.commands.some((c) => c.startsWith('MAIL FROM:<postmaster@example.com>')));
  assert.ok(conn.commands.includes('QUIT'));
  assert.equal(conn.state.closed, true);
});

test('smtpUsers reports a catch-all server and skips enumeration', async () => {
  const conn = fakeSmtp(server([], { catchAll: true }));
  const report = await smtpUsers('example.com', {
    users: ['admin', 'root'],
    resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
    connect: connectTo(conn),
  });
  assert.equal(report.catchAll, true);
  assert.deepEqual(report.results, []);
  assert.equal(report.stats.found, 0);
  assert.equal(report.stats.probed, 1); // only the baseline
  // No per-user RCPTs after the baseline was accepted.
  assert.equal(conn.commands.filter((c) => c.startsWith('RCPT')).length, 1);
});

test('smtpUsers supports the VRFY method', async () => {
  const conn = fakeSmtp(server(['jsmith']));
  const report = await smtpUsers('example.com', {
    users: ['jsmith', 'nobody'],
    method: 'vrfy',
    resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
    connect: connectTo(conn),
  });
  assert.equal(report.method, 'vrfy');
  assert.deepEqual(
    report.results.map((r) => r.user),
    ['jsmith'],
  );
  assert.ok(conn.commands.some((c) => c === 'VRFY jsmith'));
  assert.ok(!conn.commands.some((c) => c.startsWith('MAIL FROM')));
});

test('smtpUsers errors clearly when VRFY is unsupported', async () => {
  const conn = fakeSmtp((verb) => {
    if (verb === 'EHLO' || verb === 'HELO') return '250 mail.test';
    if (verb === 'VRFY') return '502 5.5.1 VRFY command is disabled';
    if (verb === 'QUIT') return '221 Bye';
    return '500 no';
  });
  const report = await smtpUsers('example.com', {
    users: ['admin'],
    method: 'vrfy',
    resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
    connect: connectTo(conn),
  });
  assert.match(report.error ?? '', /VRFY not supported/);
  assert.deepEqual(report.results, []);
});

test('smtpUsers falls back to the implicit A-record MX when there is no MX', async () => {
  const conn = fakeSmtp(server(['admin']));
  const report = await smtpUsers('example.com', {
    users: ['admin'],
    resolver: noMx,
    connect: connectTo(conn),
  });
  assert.equal(report.mx, null);
  assert.equal(report.host, 'example.com');
  assert.deepEqual(
    report.results.map((r) => r.user),
    ['admin'],
  );
});

test('smtpUsers reports a hard MX failure without throwing', async () => {
  const report = await smtpUsers('example.com', {
    users: ['admin'],
    resolver: {
      async resolveMx() {
        throw Object.assign(new Error('server failure'), { code: 'ESERVFAIL' });
      },
    },
    connect: connectTo(fakeSmtp(server(['admin']))),
  });
  assert.match(report.error ?? '', /MX lookup for example\.com failed/);
  assert.deepEqual(report.results, []);
});

test('smtpUsers reports a connection failure without throwing', async () => {
  const report = await smtpUsers('example.com', {
    users: ['admin'],
    resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
    connect: async () => {
      throw new Error('ECONNREFUSED');
    },
  });
  assert.match(report.error ?? '', /connect to mx\.example\.com:25 failed: ECONNREFUSED/);
  assert.equal(report.stats.found, 0);
});

test('smtpUsers times out a silent server', async () => {
  // Server sends the banner but never answers EHLO.
  const conn = fakeSmtp((verb) => (verb === 'QUIT' ? '221 Bye' : ''), '220 mail.test');
  // Override write so nothing is ever pushed back for EHLO.
  const silent: SmtpConnection = {
    read: conn.read.bind(conn),
    write() {
      /* swallow: no reply */
    },
    close: conn.close.bind(conn),
  };
  const report = await smtpUsers('example.com', {
    users: ['admin'],
    timeout: 20,
    resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
    connect: connectTo(silent),
  });
  assert.match(report.error ?? '', /timed out/);
});

test('smtpUsers rejects when the signal is already aborted', async () => {
  const controller = new AbortController();
  controller.abort(new Error('stop'));
  await assert.rejects(
    smtpUsers('example.com', {
      users: ['admin'],
      signal: controller.signal,
      resolver: mxResolver([{ exchange: 'mx.example.com', priority: 10 }]),
      connect: connectTo(fakeSmtp(server(['admin']))),
    }),
    /stop/,
  );
});

test('CLI: --smtp and --emails cannot be combined', () => {
  const run = spawnSync(process.execPath, [CLI, '--smtp', '--emails', 'example.com'], {
    encoding: 'utf8',
  });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /cannot be combined/);
});

test('CLI: --smtp validates --method and --port before any network', () => {
  const method = spawnSync(process.execPath, [CLI, '--smtp', '--method', 'nope', 'example.com'], {
    encoding: 'utf8',
  });
  assert.equal(method.status, 1);
  assert.match(method.stderr, /--method must be "rcpt" or "vrfy"/);

  const port = spawnSync(process.execPath, [CLI, '--smtp', '--port', 'zero', 'example.com'], {
    encoding: 'utf8',
  });
  assert.equal(port.status, 1);
  assert.match(port.stderr, /--port expects a positive integer/);
});
