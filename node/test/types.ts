// SPDX-License-Identifier: AGPL-3.0-only
import {Client,Pool,CaviarError, type Json, type Result} from '../lib/index.js';
const c = new Client(new Uint8Array(32));
const p = new Pool(null,2,{allowPlain:true,acquireTimeout:0});
const t: Promise<Result<string>> = c.string('ordinary');
const value: Json = {ordinary:9007199254740993n};
const v: Promise<Result> = p.value(value);
const closed: Promise<void> = c.close();
const code: string = new CaviarError('closed').code;
// @ts-expect-error string() does not accept structured input
c.string({ordinary:true});
// @ts-expect-error caller must opt into byte keys, not strings
new Client('key');
// @ts-expect-error Pool admission timeout is required
new Pool(null,2,{});
void [t,v,closed,code];

import { decodeJson } from '../lib/index.js';
const internalDecoded = decodeJson(new Uint8Array(), 123);
// @ts-expect-error internal decoder still has a typed byte input
decodeJson("unsupported");

import {SocketClient, SocketPool, IncidentWriter, filterOrOriginal, expectedIdentity, serverBinary, maxValueBytes, type FilterOutcome} from '../lib/index.js';
const socket: SocketClient = Client.fromSocket('/tmp/caviar-test/socket', {timeout: 3});
const socketPool: SocketPool = Pool.fromSocket('/tmp/caviar-test/socket', 2, {acquireTimeout: .25});
const sink = new IncidentWriter({consumer:'test',instance:'type-check',trustDomain:'scratch',directory:'/tmp/caviar-test/sink'});
const outcome: Promise<FilterOutcome> = socket.filterOrOriginal('ordinary',{writer:sink,deadline:123});
const pooled: Promise<Result> = socketPool.value(value,{deadline:123});
void [outcome,pooled,expectedIdentity(),serverBinary(),maxValueBytes(),filterOrOriginal(socket,'ordinary')];
// @ts-expect-error socket clients never take a key
Client.fromSocket(new Uint8Array(32));
// @ts-expect-error arbitrary payloads are not incident metadata
sink.emit({kind:'redaction_failed',priority:1,value:'forbidden'});

const fastSocket: SocketClient = Client.fromSocket('/tmp/caviar-test/socket', {ruleProfile:'fast-1'});
const fastPool: SocketPool = Pool.fromSocket('/tmp/caviar-test/socket', 2, {ruleProfile:'fast-1'});
void [fastSocket, fastPool];
// @ts-expect-error a misspelled coverage profile is never accepted
Client.fromSocket('/tmp/caviar-test/socket', {ruleProfile:'fast'});
