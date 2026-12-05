import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { harvestEmails } from '../src/index.ts';
import type { KnockFetch, EmailSource } from '../src/index.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));

const crtResponse = (entries: unknown): KnockFetch =>
  async () => ({
    ok: true,
    status: 200,
    async json() {
      return entries;
    },
  });

test('harvestEmails extracts in-scope addresses from crt.sh and filters the rest', async () => {
  const seen: string[] = [];
  const report = await harvestEmails('example.com', {
    fetch: crtResponse([
      { common_name: 'IT Department', name_value: 'Admin@example.com\nsales@example.com' },
      { common_name: 'root@example.com.', name_value: '' },
      { name_value: 'dev@sub.example.com\nmallory@notexample.com\nextern@other.org' },
    ]),
    onResult: (r) => seen.push(r.address),
  });

  assert.equal(report.domain, 'example.com');
  assert.deepEqual(
    report.emails.map((e) => e.address),
    ['admin@example.com', 'dev@sub.example.com', 'root@example.com', 'sales@example.com'],
  );
  assert.deepEqual(report.emails[0]?.sources, ['crt.sh']);
  assert.deepEqual(report.sources, [{ name: 'crt.sh', count: 4, error: null }]);
  assert.equal(report.stats.emails, 4);
  // Streamed in the same sorted order.
  assert.deepEqual(seen, report.emails.map((e) => e.address));
});

test('harvestEmails records a source failure without aborting the run', async () => {
  const report = await harvestEmails('example.com', {
    fetch: async () => {
      throw new Error('network down');
    },
  });
  assert.deepEqual(report.emails, []);
  assert.equal(report.sources[0]?.error, 'network down');
});

test('harvestEmails merges and dedupes across multiple sources', async () => {
  const sourceA: EmailSource = {
    name: 'a',
    async collect() {
      return ['shared@example.com', 'only-a@example.com'];
    },
  };
  const sourceB: EmailSource = {
    name: 'b',
    async collect() {
      return ['SHARED@example.com', 'bad@elsewhere.net'];
    },
  };
  const report = await harvestEmails('example.com', { sources: [sourceA, sourceB] });
  const byAddress = new Map(report.emails.map((e) => [e.address, e.sources]));
  assert.deepEqual(byAddress.get('shared@example.com'), ['a', 'b']);
  assert.deepEqual(byAddress.get('only-a@example.com'), ['a']);
  assert.equal(byAddress.has('bad@elsewhere.net'), false);
  assert.deepEqual(
    report.sources.map((s) => [s.name, s.count]),
    [
      ['a', 2],
      ['b', 1],
    ],
  );
});

test('harvestEmails rejects when the signal is already aborted', async () => {
  const controller = new AbortController();
  controller.abort(new Error('stop'));
  await assert.rejects(
    harvestEmails('example.com', { signal: controller.signal, fetch: crtResponse([]) }),
    /stop/,
  );
});

test('CLI: --emails validates --ct-timeout before any network', () => {
  const run = spawnSync(process.execPath, [CLI, '--emails', '--ct-timeout', 'soon', 'example.com'], {
    encoding: 'utf8',
  });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /--ct-timeout expects a positive integer/);
});
