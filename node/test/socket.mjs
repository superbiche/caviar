// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
import assert from 'node:assert/strict';
import {createHash, createHmac} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {pathToFileURL} from 'node:url';
const {Client, Pool, expectedIdentity, maxValueBytes, serverBinary, IncidentWriter} = await import(pathToFileURL((process.env.CAVIAR_NODE_PACKAGE ?? new URL('..', import.meta.url).pathname) + '/lib/index.js'));
const path = process.argv[2];
const identity = await expectedIdentity();
assert.equal(identity.release, '0.4.2');
assert(Object.isFrozen(identity));
assert((await serverBinary()).endsWith('caviar-redact-worker'));
assert(maxValueBytes() < 2 ** 21 && maxValueBytes() > 2000000);
const client = Client.fromSocket(path);
try {
  assert.deepEqual(await client.health(), identity);
  const ordinary = 'ordinary socket sentence';
  assert.deepEqual(await client.string(ordinary), [ordinary, []]);
  const witness = 'Authorization: Bearer ' + createHash('sha256').update('caviar-node-socket-witness').digest('hex').slice(0, 40);
  const [result, hits] = await client.string(witness);
  assert.notEqual(result, witness); assert.equal(hits.length, 1);
  assert.deepEqual(await client.string(result), [result, []]);
  const [value] = await client.value({huge: 123456789012345678901234567890n, ordinary});
  assert.equal(value.huge, 123456789012345678901234567890n);
  await assert.rejects(client.string(ordinary, {deadline: performance.now() - 1}), {code: 'deadline'});
} finally { await client.close(); }
const pool = Pool.fromSocket(path, 2);
try {
  const output = await Promise.all(Array.from({length: 4}, (_, i) => pool.string('ordinary ' + i)));
  assert.equal(output.length, 4); assert(output.every(([, hits]) => hits.length === 0));
} finally { await pool.close(); }
console.log('socket vectors: PASS');

// The scratch harness for this vector deliberately uses bytes 0..31, never a managed key.
const key=Buffer.from(Array.from({length:32},(_,i)=>i)), escaped='F1x9"Q7\\z4suffix';
const cases=[['text','{"password":123456789012345678901234567890}','123456789012345678901234567890'],
 ['value',{password:123456789012345678901234567890n},'123456789012345678901234567890'],
 ['text','{"password":'+JSON.stringify(escaped)+'}',JSON.stringify(escaped).slice(1,-1)],
 ['value',{password:escaped},escaped],['value',{password:1.23456789e-9},'1.23456789e-09']];
const records=[];
class Capture extends IncidentWriter {
 emit(data) { records.push(data); return {eventId:'scratch-vector',status:'queued'}; }
}
const capture=new Capture({consumer:'test',instance:'vectors',trustDomain:'scratch'}), vectors=Client.fromSocket(path);
try {
 for(const [mode,value,bytes] of cases) {
  records.length=0;
  const outcome=await vectors.filterOrOriginal(value,{mode,writer:capture});
  assert.equal(outcome.status,'redacted'); assert.equal(records.length,1);
  assert.equal(records[0].fingerprint,'hmac-sha256:v1:'+createHmac('sha256',key).update(bytes).digest('hex'));
  assert(!Object.hasOwn(records[0],'value'));
 }
}finally{await vectors.close();await capture.close();}

const fast = Client.fromSocket(path, {ruleProfile: 'fast-1'});
try {
  await fast.health();
  const ordinary = 'Authorization: Bearer ' + createHash('sha256').update('fast-omitted').digest('hex');
  assert.deepEqual(await fast.string(ordinary), [ordinary, []]);
  const witness = 'lbx1' + '_' + createHash('sha256').update('fast-retained').digest('hex');
  const [redacted,hits] = await fast.value({password:'ordinaryidentifier', secret:123456789, nested:{default:witness}});
  assert.equal(redacted.password,'ordinaryidentifier'); assert.equal(redacted.secret,123456789);
  assert.deepEqual(hits,[{rule:'liaison-letterbox-token',count:1}]);
  const assignmentBody = createHash('sha256').update('caviar-node-fast-assignment').digest('hex');
  const assignment = 'CAVIAR_API_TOKEN=' + assignmentBody;
  const assignmentEvents = [];
  const assignmentWriter = {emit(metadata) { assignmentEvents.push(metadata); return Object.freeze({eventId: null, status: 'queued'}); }};
  const observed = await fast.filterOrOriginal(assignment, {writer: assignmentWriter, exposure: 'local_only'});
  assert.equal(observed.status, 'redacted'); assert(observed.content !== assignment, 'assignment must be rewritten');
  assert.deepEqual(observed.hits, [{rule: 'env-secret-assignment', count: 1}]);
  assert.equal(assignmentEvents.length, 1); assert.equal(assignmentEvents[0].rule, 'env-secret-assignment');
  assert.equal(assignmentEvents[0].fingerprint, 'hmac-sha256:v1:' + createHmac('sha256', key).update(assignmentBody).digest('hex'));
  assert.equal(assignmentEvents[0].priority, 2);
  const [keptAssignmentValue, keptAssignmentHits] = await fast.value({token: assignmentBody});
  assert(keptAssignmentValue.token === assignmentBody, 'structural receiver must remain omitted'); assert.deepEqual(keptAssignmentHits, []);
} finally { await fast.close(); }

for(const profile of ['full-1','fast-1']) {
  const client=Client.fromSocket(path,{ruleProfile:profile}),events=[];
  const text=Array.from({length:70},(_,i)=>'lbx1'+'_'+createHash('sha256').update('policy-burst-'+i).digest('hex')).join(' ');
  try {
    const result=await client.filterOrOriginal(text,{writer:{emit(m){events.push(m);return {eventId:null,status:'queued'};}}});
    assert.equal(result.status,'redacted');assert.equal(events.length,64);
    assert.equal(events[0].kind,'metadata_incomplete');assert.equal(events[0].count,7);assert.equal(events[0].findingsOmitted,7);
    assert(events.slice(1).every(e=>e.kind==='secret_observed'));
  }finally{await client.close();}
}
console.log('real worker marker-first burst: PASS');
