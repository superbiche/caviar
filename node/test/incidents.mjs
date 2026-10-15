// SPDX-License-Identifier: AGPL-3.0-only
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

// Omitted fingerprints are metadata incompleteness, not a sink failure.
const captured=[];
const incomplete=await filterOrOriginal({_call:async()=>['masked',[],{identity:{},rule_profile:{},key_scope:{domain:'scratch',epoch:'one'},findings:[],findings_omitted:3}]},'ordinary',{writer:{emit(m){captured.push(m);return {eventId:null,status:'queued'};}}});
assert.equal(incomplete.incidents.length,1);
assert.equal(captured[0].kind,'metadata_incomplete');assert.equal(captured[0].signal,'findings_omitted');assert.equal(captured[0].findingsOmitted,3);assert.equal(captured[0].fingerprint,undefined);

const contendedRoot=await mkdtemp(join('/tmp','caviar-node-contended-'));
let holder;
try {
  const directory=join(contendedRoot,'sink');await mkdir(directory,{mode:0o700});
  holder=spawn('python3',['-c','import fcntl,os,sys,time; f=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600); fcntl.flock(f,fcntl.LOCK_EX); print("ready",flush=True); time.sleep(5)',join(directory,'.append.lock')],{stdio:['ignore','pipe','ignore']});
  const waitReady=new Promise((resolve,reject)=>{holder.once('error',reject);holder.stdout.once('data',b=>b.toString().trim()==='ready'?resolve():reject(new Error('scratch lock not ready')));});
  await waitReady;
  const w=new IncidentWriter({consumer:'test',instance:'contended',trustDomain:'scratch',directory});
  try {
    for(let i=0;i<2;i++)assert.equal(w.emit({kind:'redaction_failed',priority:1,failureClass:1,code:'unavailable'}).status,'queued');
    await delay(180);assert.deepEqual(w.health,{written:0,failed:0});
    assert(Number.isInteger(holder.pid)&&holder.pid>0);const exited=once(holder,'exit');holder.kill('SIGKILL');await exited;
    const until=performance.now()+3000;
    while(w.health.written<2 && performance.now()<until)await delay(5);
    assert.deepEqual(w.health,{written:2,failed:0});
    assert.equal(w.emit({kind:'metadata_incomplete',priority:1,signal:'findings_omitted',findingsOmitted:3}).status,'queued');
    const last=performance.now()+3000;
    while(w.health.written<3 && performance.now()<last)await delay(5);
    assert.deepEqual(w.health,{written:3,failed:0});
    const rows=(await readFile(join(directory,'events.open.jsonl'),'utf8')).trim().split('\n').map(JSON.parse);
    assert.equal(new Set(rows.map(r=>r.id)).size,3);assert.equal(rows.at(-1).data.kind,'metadata_incomplete');
  }finally{await w.close();}
}finally{
  if(Number.isInteger(holder?.pid)&&holder.pid>0 && holder.exitCode===null && holder.signalCode===null){const exited=once(holder,'exit');holder.kill('SIGKILL');await exited;}
  await rm(contendedRoot,{recursive:true,force:true});
}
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
