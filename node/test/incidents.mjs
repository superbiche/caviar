// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
import assert from 'node:assert/strict';
import {mkdtemp, readFile, readdir, rm} from 'node:fs/promises';
import {performance} from 'node:perf_hooks';
import {setTimeout as delay} from 'node:timers/promises';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const {IncidentWriter, Client, filterOrOriginal} = await import(pathToFileURL((process.env.CAVIAR_NODE_PACKAGE ?? new URL('..', import.meta.url).pathname) + '/lib/index.js'));
const root = await mkdtemp(join('/tmp', 'caviar-node-incidents-'));
try {
  const directory = join(root, 'sink'), writer = new IncidentWriter({consumer: 'test', instance: 'scratch', trustDomain: 'test', directory});
  const original = {ordinary: 'unchanged'}, client = Client.fromSocket(join(root, 'absent'));
  const result = await filterOrOriginal(client, original, {mode: 'value', writer});
  assert.strictEqual(result.content, original); assert.equal(result.error, 'unavailable'); assert.equal(result.incidents.length, 1);
  const rejected = writer.emit({kind: 'redaction_failed', priority: 1, context: {value: 'disallowed'}});
  assert.equal(rejected.status, 'failed');
  const cutoff=performance.now()+2000;
  while(writer.health.written!==1 && performance.now()<cutoff) await delay(5);
  assert.equal(writer.health.written,1); // enqueue/close do not promise durability
  await writer.close(); await client.close();
  const files = await readdir(directory); assert.deepEqual(files.sort(), ['.append.lock','events.open.jsonl']);
  const event = JSON.parse(await readFile(join(directory, 'events.open.jsonl'), 'utf8'));
  assert.equal(event.data.code, 'unavailable'); assert.equal(event.data.fingerprint, null);
  assert(!Object.hasOwn(event.data, 'value')); assert.equal(event.id, result.incidents[0].eventId);
} finally { await rm(root, {recursive: true, force: true}); }
console.log('incident vectors: PASS');

const bounded=new IncidentWriter({consumer:'test',instance:'close-budget',trustDomain:'scratch'});
let refs=0,unrefs=0;
bounded.worker={ref(){refs++;},unref(){unrefs++;},postMessage(){}}; // test-only stalled disk worker
const began=performance.now();
await bounded.close();
assert(performance.now()-began<150);
assert.equal(refs,1);assert.equal(unrefs,1);
