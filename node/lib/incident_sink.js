// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
// Internal keyless delivery worker. Disk append lives in the one bundled binary.
import {parentPort, workerData} from 'node:worker_threads';
import {spawn} from 'node:child_process';
import {isAbsolute} from 'node:path';
import {serverBinary, decodeJson} from './index.js';
if (!parentPort || !workerData || typeof workerData.directory !== 'string' || !isAbsolute(workerData.directory)) throw new Error('invalid incident sink');
const port = parentPort, directory = workerData.directory;
const queue        = [];
let bytes = 0, running = false, closed = false, blocked = 0;
async function append(data        )                {
  const binary = await serverBinary();
  const body = Buffer.from(JSON.stringify({kind: 'append', directory, record: data.toString('base64')}));
  if (body.length > 16384) throw new Error('invalid append frame');
  const header = Buffer.alloc(8); header.writeBigUInt64BE(BigInt(body.length));
  await new Promise      ((resolve, reject) => {
    const child = spawn(binary, ['incident-append'], {stdio: ['pipe', 'pipe', 'ignore'], env: {GOMAXPROCS: '1'}});
    let finished = false, output = Buffer.alloc(0);
    const timer = setTimeout(() => finish('failed'), 100);
    const finish = (status        ) => {
      const success = status === 'written';
      if (finished) return; finished = true; clearTimeout(timer);
      if (!success && Number.isInteger(child.pid) && child.pid  > 0) child.kill('SIGKILL');
      child.stdin?.destroy(); child.stdout?.destroy(); child.unref();
      if (success) resolve(); else reject(new Error(status));
    };
    // Failed spawn may have no stdio or PID. Register errors first; never signal
    // an uninitialized process handle (the direct-client F6 corrective too).
    child.on('error', () => finish('failed'));
    child.on('close', code => {
      try {
        if (code !== 0 || output.length < 8 || output.readBigUInt64BE() !== BigInt(output.length - 8)) throw new Error();
        const reply      = decodeJson(output.subarray(8));
        finish(!!reply && Object.keys(reply).length === 1 && ['written','retry','blocked','failed'].includes(reply.status) ? reply.status : 'failed');
      } catch { finish('failed'); }
    });
    if (!child.stdin || !child.stdout) { finish('failed'); return; }
    child.stdin.on('error', () => finish('failed')); child.stdout.on('error', () => finish('failed'));
    child.stdout.on('data', (chunk        ) => {
      if (output.length + chunk.length > 136) { finish('failed'); return; }
      output = Buffer.concat([output, chunk]);
    });
    child.once('spawn', () => { if (!finished) child.stdin .end(Buffer.concat([header, body])); });
  });
}
async function drain()                {
  if (running) return; running = true;
  try {
    while (queue.length) {
      const message = queue.shift(), data = Buffer.from(message.data);
      try {
        while (true) {
          try {
            if (performance.now() < blocked) throw new Error('blocked');
            await append(data);
            port.postMessage({kind: 'written', id: message.id});
            break;
          } catch (error     ) {
            if (error?.message === 'retry') { await new Promise(resolve => setTimeout(resolve, 5)); continue; }
            if (performance.now() >= blocked) process.stderr.write('caviar: incident_delivery_failed\n');
            if (error?.message === 'blocked') blocked = performance.now() + 60000;
            port.postMessage({kind: 'failed', id: message.id, persistent: error?.message === 'blocked'});
            break;
          }
        }
      } finally { bytes -= data.length; }
    }
    if (closed) { port.postMessage({kind: 'closed'}); port.close(); }
  } finally { running = false; if (queue.length) void drain(); }
}
port.on('message', (message     ) => {
  if (message?.kind === 'close') { closed = true; void drain(); return; }
  if (closed || message?.kind !== 'event' || typeof message.id !== 'string' || !/^[a-f0-9-]{36}$/.test(message.id)
      || !(message.data instanceof Uint8Array) || message.data.length > 8192 || queue.length >= 64 || bytes + message.data.length > (256 << 10)) throw new Error('invalid sink frame');
  queue.push(message); bytes += message.data.length; void drain();
});
