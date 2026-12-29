// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {mkdtemp, readFile, readdir, rm, mkdir} from 'node:fs/promises';
import {performance} from 'node:perf_hooks';
import {setTimeout as delay} from 'node:timers/promises';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const {IncidentWriter, Client, filterOrOriginal} = await import(pathToFileURL((process.env.CAVIAR_NODE_PACKAGE ?? new URL('..', import.meta.url).pathname) + '/lib/index.js'));

// The sink kills an append helper after 100 ms and reports its record failed,
// never retried, whether or not it reached the spool (docs/INCIDENTS.md). A
// loaded host makes that common (#2512), so no vector rests on the fate of one
// record: each presents records until the sink had its time for one. A failure
// sooner than that is a defect of the sink or of its helper, and fails the test
// at once. The guard only stops a hung test, before scripts/test_node.py does.
const guard = performance.now() + 100000;
const early = 95; // the 100 ms, less the rounding of two clocks
const settled = health => health.written + health.failed;
async function until(condition, what) {
  while (!condition()) { assert(performance.now() < guard, what); await delay(5); }
}
async function queued(present) {
  for (let refused = 0;; refused++) {
    const presented = performance.now(), receipt = await present();
    if (receipt.status === 'queued') return {id: receipt.eventId, presented, refused};
    // An emit refuses metadata whose snapshot takes 10 ms, and nothing else here.
    assert(performance.now() - presented >= 10, 'valid metadata refused');
    assert(performance.now() < guard, 'no record queued');
    await delay(5);
  }
}
async function untilWritten(writer, present) {
  for (const emitted = [];;) {
    const before = writer.health;
    const {id, presented, refused} = await queued(present);
    emitted.push(id);
    await until(() => settled(writer.health) > settled(before) + refused, 'no record written');
    if (writer.health.written > before.written) return {id, emitted};
    assert(performance.now() - presented >= early, 'record failed before the helper cutoff');
  }
}
async function spooled(directory) {
  const rows = (await readFile(join(directory, 'events.open.jsonl'), 'utf8')).trim().split('\n').map(line => JSON.parse(line));
  assert.equal(new Set(rows.map(row => row.id)).size, rows.length); // each record at most once
  return rows;
}

const root = await mkdtemp(join('/tmp', 'caviar-node-incidents-'));
try {
  const directory = join(root, 'sink'), writer = new IncidentWriter({consumer: 'test', instance: 'scratch', trustDomain: 'test', directory});
  const original = {ordinary: 'unchanged'}, client = Client.fromSocket(join(root, 'absent'));
  const rejected = writer.emit({kind: 'redaction_failed', priority: 1, context: {value: 'disallowed'}});
  assert.equal(rejected.status, 'failed');
  const {id, emitted} = await untilWritten(writer, async () => {
    const result = await filterOrOriginal(client, original, {mode: 'value', writer});
    assert.strictEqual(result.content, original); assert.equal(result.error, 'unavailable'); assert.equal(result.incidents.length, 1);
    return result.incidents[0];
  });
  await writer.close(); await client.close(); // enqueue/close do not promise durability
  const files = await readdir(directory); assert.deepEqual(files.sort(), ['.append.lock','events.open.jsonl']);
  const rows = await spooled(directory);
  assert(rows.some(row => row.id === id)); // a killed helper may have left its record too
  for (const event of rows) {
    assert(emitted.includes(event.id));
    assert.equal(event.data.code, 'unavailable'); assert.equal(event.data.fingerprint, null);
    assert(!Object.hasOwn(event.data, 'value'));
  }
} finally { await rm(root, {recursive: true, force: true}); }
console.log('incident vectors: PASS');

const bounded=new IncidentWriter({consumer:'test',instance:'close-budget',trustDomain:'scratch'});
let refs=0,unrefs=0;
bounded.worker={ref(){refs++;},unref(){unrefs++;},postMessage(){}}; // test-only stalled disk worker
// Timers of one loop end in the order of their deadlines, however late it runs.
assert.equal(await Promise.race([bounded.close().then(()=>'closed'),delay(150,'late')]),'closed');
assert.equal(refs,1);assert.equal(unrefs,1);

// Omitted fingerprints are metadata incompleteness, not a sink failure.
const captured=[];
const incomplete=await filterOrOriginal({_call:async()=>['masked',[],{identity:{},rule_profile:{},key_scope:{domain:'scratch',epoch:'one'},findings:[],findings_omitted:3}]},'ordinary',{writer:{emit(m){captured.push(m);return {eventId:null,status:'queued'};}}});
assert.equal(incomplete.incidents.length,1);
assert.equal(captured[0].kind,'metadata_incomplete');assert.equal(captured[0].signal,'findings_omitted');assert.equal(captured[0].findingsOmitted,3);assert.equal(captured[0].fingerprint,undefined);

// A record that meets the spool lock is tried again until the lock is free, for
// longer than one helper may live, and the records behind it keep their turn.
const contendedRoot = await mkdtemp(join('/tmp', 'caviar-node-contended-'));
try {
  const directory = join(contendedRoot, 'sink'); await mkdir(directory, {mode: 0o700});
  const holder = spawn('python3', ['-c', `import fcntl, os, sys
lock = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
for order in sys.stdin:
    fcntl.flock(lock, fcntl.LOCK_EX if order == "hold\\n" else fcntl.LOCK_UN)
    print(order, end="", flush=True)
`, join(directory, '.append.lock')], {stdio: ['pipe', 'pipe', 'ignore']});
  const gone = once(holder, 'close');
  const lock = async order => {
    const answer = once(holder.stdout, 'data'); holder.stdin.write(order + '\n');
    assert.equal((await Promise.race([answer, gone])).toString(), order + '\n');
  };
  const w = new IncidentWriter({consumer: 'test', instance: 'contended', trustDomain: 'scratch', directory});
  const unavailable = () => w.emit({kind: 'redaction_failed', priority: 1, failureClass: 1, code: 'unavailable'});
  try {
    const emitted = [], written = [];
    while (!written.length) {
      await lock('hold');
      let before, first;
      for (let outlived = false; !outlived;) {
        first = await queued(unavailable); before = w.health; emitted.push(first.id);
        await until(() => settled(w.health) > settled(before) || performance.now() - first.presented >= 180, 'contended record lost');
        assert.equal(w.health.written, before.written, 'record written under a held lock');
        outlived = w.health.failed === before.failed;
        assert(outlived || performance.now() - first.presented >= early, 'contended record failed instead of tried again');
      }
      const second = await queued(unavailable); emitted.push(second.id);
      await lock('release');
      await until(() => settled(w.health) >= settled(before) + second.refused + 2, 'queue stopped after a contended record');
      if (w.health.written === before.written + 2) written.push(first.id, second.id);
    }
    const last = await untilWritten(w, () => w.emit({kind: 'metadata_incomplete', priority: 1, signal: 'findings_omitted', findingsOmitted: 3}));
    emitted.push(...last.emitted); written.push(last.id);
    const ids = (await spooled(directory)).map(row => row.id);
    assert(ids.every(id => emitted.includes(id)));
    assert.deepEqual(ids.filter(id => written.includes(id)), written); // in the order of the queue
  } finally { await w.close(); }
  holder.stdin.end(); await gone;
} finally { await rm(contendedRoot, {recursive: true, force: true}); }
console.log('contention retry and incomplete metadata vectors: PASS');

// One call reserves the first queue position for a final policy omission count.
for(const failAfter of [0,4,64]) {
  const events=[];
  const findings=Array.from({length:70},(_,i)=>({rule:'github-token',fingerprint:'hmac-sha256:v1:'+i.toString(16).padStart(64,'0'),count:1}));
  const outcome=await filterOrOriginal({_call:async()=>['masked',[],{identity:{},rule_profile:{},key_scope:{domain:'scratch',epoch:'one'},findings,findings_omitted:3}]},'ordinary',{
    writer:{emit(metadata){events.push(metadata);return {eventId:null,status:events.length<=failAfter?'queued':'failed'};}}
  });
  assert.equal(events.length,64);assert.equal(events[0].kind,'metadata_incomplete');
  assert.equal(events[0].count,10);assert.equal(events[0].findingsOmitted,10);
  assert(events.slice(1).every(e=>e.kind==='secret_observed'));
  assert.equal(outcome.incidents.filter(d=>d.status==='failed').length,64-failAfter);
}
console.log('marker-first policy burst vectors: PASS');
