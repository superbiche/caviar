// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFile, lstat } from 'node:fs/promises';
import {Worker} from 'node:worker_threads';
import {homedir} from 'node:os';
import { createConnection } from 'node:net';
import { dirname, isAbsolute, join, parse, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';

export type Json = null | boolean | string | number | bigint | Json[] | { [key: string]: Json };
export type Hit = { rule: string; count: number };
export type Result<T = Json> = [T, Hit[]];
export type Options = { timeout?: number; allowPlain?: boolean };
export type PoolOptions = Options & { acquireTimeout: number };
const REQUEST_CAP = 2 << 20, RESPONSE_CAP = 8 << 20;
const processes = new Set<any>();
process.once('exit', () => { for (const child of processes) if (Number.isInteger(child.pid) && child.pid > 0) child.kill('SIGKILL'); });
export class CaviarError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.name = 'CaviarError'; this.code = code; }
}
function fail(code: string): never { throw new CaviarError(code); }
function remaining(deadline: number): number {
  const left = deadline - performance.now();
  if (left <= 0) fail('deadline');
  return left;
}
function options(key: Uint8Array | null, opts: Options): {key: Buffer | null; timeout: number} {
  if (!opts || typeof opts !== 'object') fail('invalid_timeout');
  if (key !== null && typeof key === 'object' && types.isProxy(key)) fail('invalid_key');
  if (key === null) { if (opts.allowPlain !== true) fail('key_required'); }
  else if (!(key instanceof Uint8Array) || key.length < 16 || key.length > 65536) fail('invalid_key');
  const timeout = opts.timeout ?? 5;
  if (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout <= 0 || timeout > 60) fail('invalid_timeout');
  return {key: key === null ? null : Buffer.from(key), timeout};
}
// Snapshot only JSON representations, never invoke getters, toJSON or custom prototypes.
function domain(value: unknown, cap: number, deadline: number): Json {
  let budget = 0;
  const active = new Set<object>();
  function visit(item: any, depth: number): Json {
    remaining(deadline);
    if (depth > 500) fail('unsupported_value');
    if (++budget > cap) fail('request_too_large');
    if (item === null || typeof item === 'boolean') return item;
    if (typeof item === 'string') {
      if (!item.isWellFormed()) fail('unsupported_value');
      if (item.length > cap) fail('request_too_large');
      budget += Buffer.byteLength(item);
    } else if (typeof item === 'bigint') {
      if (item > (1n << 14000n) || item < -(1n << 14000n)) fail('unsupported_value');
      budget += item.toString().length;
    } else if (typeof item === 'number') {
      if (!Number.isFinite(item) || (Number.isInteger(item) && !Number.isSafeInteger(item))) fail('unsupported_value');
      budget += String(item).length;
    } else if (typeof item === 'object') {
      if (types.isProxy(item)) fail('unsupported_value');
      if (active.has(item)) fail('unsupported_value');
      const array = Array.isArray(item), proto = Object.getPrototypeOf(item);
      if ((!array && proto !== Object.prototype && proto !== null) || (array && proto !== Array.prototype)) fail('unsupported_value');
      const descriptors = Object.getOwnPropertyDescriptors(item);
      const keys = Reflect.ownKeys(descriptors);
      if (keys.length > cap) fail('request_too_large');
      if (keys.some(k => typeof k !== 'string')) fail('unsupported_value');
      if (array && (item.length > cap || keys.length !== item.length + 1)) fail('unsupported_value');
      active.add(item);
      const result: any = array ? [] : Object.create(null);
      for (const key of keys as string[]) {
        if (array && key === 'length') continue;
        const d = descriptors[key];
        if (!('value' in d) || !d.enumerable || (array && !/^(0|[1-9][0-9]*)$/.test(key))) fail('unsupported_value');
        visit(key, depth + 1);
        result[key] = visit(d.value, depth + 1);
      }
      active.delete(item);
      return result;
    } else fail('unsupported_value');
    if (budget > cap) fail('request_too_large');
    return item;
  }
  return visit(value, 0);
}
function encode(value: unknown, deadline: number): Buffer {
  remaining(deadline);
  const data = Buffer.from(JSON.stringify(value, (_, v) => typeof v === 'bigint' ? JSON.rawJSON(v.toString()) : v));
  remaining(deadline);
  if (data.length > REQUEST_CAP) fail('request_too_large');
  const header = Buffer.alloc(8); header.writeBigUInt64BE(BigInt(data.length));
  return Buffer.concat([header, data]);
}
// JSON.parse supplies syntax and exact numeric source; this overlay refuses duplicate keys.
function uniqueKeys(text: string): void {
  let i = 0;
  const ws = () => { while (/\s/.test(text[i] ?? '') && i < text.length) i++; };
  const quoted = () => {
    const start = i++;
    while (i < text.length) { if (text[i++] === '"') return JSON.parse(text.slice(start, i)); if (text[i - 1] === '\\') i++; }
    fail('protocol');
  };
  function value(depth: number): void {
    if (depth > 500) fail('protocol');
    ws();
    if (text[i] === '"') { quoted(); return; }
    const open = text[i];
    if (open === '{' || open === '[') {
      i++; ws(); const close = open === '{' ? '}' : ']'; const seen = new Set();
      if (text[i] === close) { i++; return; }
      while (i < text.length) {
        ws();
        if (open === '{') {
          if (text[i] !== '"') fail('protocol');
          const k = quoted(); if (seen.has(k)) fail('protocol'); seen.add(k);
          ws(); if (text[i++] !== ':') fail('protocol');
        }
        value(depth + 1); ws();
        if (text[i] === close) { i++; return; }
        if (text[i++] !== ',') fail('protocol');
      }
      fail('protocol');
    }
    const start = i;
    while (i < text.length && !/[\s,\]}]/.test(text[i])) i++;
    if (start === i) fail('protocol');
  }
  value(0); ws(); if (i !== text.length) fail('protocol');
}
/** @internal Protocol tooling hook; not a supported consumer API. */
export function decodeJson(data: Uint8Array, deadline: number = performance.now() + 60000): Json {
  try {
    const text = new TextDecoder('utf-8', {fatal: true}).decode(data);
    uniqueKeys(text);
    const value = JSON.parse(text, (_, v, c) => {
      if (typeof v === 'number') {
        if (!Number.isFinite(v)) fail('protocol');
        if (/^-?(0|[1-9][0-9]*)$/.test(c.source) && !Number.isSafeInteger(v)) return BigInt(c.source);
      }
      return v;
    });
    domain(value, RESPONSE_CAP, deadline);
    return value;
  } catch (e) { if (e instanceof CaviarError && e.code === 'deadline') throw e; fail('protocol'); }
}
function exact(value: any, names: string[]): boolean {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === names.length && names.every(n => Object.hasOwn(value, n));
}
export class Client {
  static fromSocket(path?: string, opts: SocketOptions = {}): SocketClient { return new SocketClient(path, opts); }
  private key: Buffer | null;
  private timeout: number;
  private closed = false;
  private busy = false;
  private child: any = null;
  private generation = '';
  private seq = 0n;
  private pending: any = null;
  private chunks: Buffer[] = [];
  private buffered = 0;
  private expected: number | null = null;
  private timer: any = null;
  private deadline = 0;
  private reaping: Promise<void> = Promise.resolve();
  constructor(key: Uint8Array | null, opts: Options = {}) {
    const validated = options(key, opts); this.key = validated.key; this.timeout = validated.timeout;
  }
  async string(text: string): Promise<Result<string>> {
    if (typeof text !== 'string') fail('unsupported_value');
    return this.call('text', text) as Promise<Result<string>>;
  }
  async value(value: Json): Promise<Result> { return this.call('value', value); }
  close(): Promise<void> {
    this.closed = true; this.key?.fill(0); this.key = null;
    this.stop('closed'); return this.reaping;
  }
  private stop(code: string): void {
    clearTimeout(this.timer); this.timer = null;
    const pending = this.pending; this.pending = null;
    pending?.reject(new CaviarError(code));
    const child = this.child; this.child = null;
    this.chunks = []; this.buffered = 0; this.expected = null; this.seq = 0n;
    if (child) {
      if (!Number.isInteger(child.pid) || child.pid <= 0) {
        // Failed spawn: there is no child to signal/reap. In particular, never
        // pass an uninitialized native process handle to kill().
        processes.delete(child); this.reaping = Promise.resolve();
        child.stdin?.on('error', () => {}); child.stdout?.on('error', () => {});
        child.stdin?.destroy(); child.stdout?.destroy(); child.unref();
        return;
      }
      this.reaping = new Promise(resolve => {
        if (child._caviarClosed || child.exitCode !== null || child.signalCode !== null) { processes.delete(child); resolve(); }
        else child.once('close', () => { processes.delete(child); resolve(); });
      });
      // Keep the event loop alive until close/reaping completes.
      child.ref(); child.stdin?.ref?.(); child.stdout?.ref?.();
      child.kill('SIGKILL');
    }
  }
  private receive(child: any, chunk: Buffer): void {
    if (this.child !== child) return;
    if (!this.pending || this.buffered + chunk.length > RESPONSE_CAP + 8) { this.stop('protocol'); return; }
    this.chunks.push(chunk); this.buffered += chunk.length;
    // Assemble at most one frame. No data survives to a future exchange.
    if (this.expected === null && this.buffered >= 8) {
      const joined = Buffer.concat(this.chunks, this.buffered);
      const n = joined.readBigUInt64BE();
      if (n === 0n || n > BigInt(RESPONSE_CAP)) { this.stop('protocol'); return; }
      this.expected = Number(n); this.chunks = [joined.subarray(8)]; this.buffered -= 8;
    }
    if (this.expected !== null && this.buffered >= this.expected) {
      if (this.buffered !== this.expected) { this.stop('protocol'); return; }
      const pending = this.pending; this.pending = null;
      const data = Buffer.concat(this.chunks, this.buffered);
      this.chunks = []; this.buffered = 0; this.expected = null;
      try { pending.resolve(decodeJson(data, this.deadline)); }
      catch (e) { pending.reject(new CaviarError(e instanceof CaviarError && e.code === 'deadline' ? 'deadline' : 'protocol')); }
    }
  }
  private exchange(child: any, frame: Buffer): Promise<any> {
    return new Promise((resolve, reject) => {
      this.pending = {resolve, reject};
      child.stdin.write(frame, (error: any) => { if (error && this.child === child) this.stop('worker_failure'); });
    });
  }
  private async start(deadline: number): Promise<void> {
    if (Number(process.versions.node.split('.')[0]) < 24) fail('unsupported_target');
    if (process.platform !== 'linux' || process.arch !== 'x64') fail('unsupported_target');
    const directory = new URL('../_bin/', import.meta.url);
    const executable = fileURLToPath(new URL('caviar-redact-worker', directory));
    let manifest: any;
    try {
      const manifestPath = fileURLToPath(new URL('manifest.json', directory));
      const ms = await lstat(manifestPath);
      if (!ms.isFile() || ms.isSymbolicLink() || ms.size > 16384) fail('artifact');
      manifest = decodeJson(await readFile(manifestPath), deadline);
      const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
      const id = manifest.identity, up = manifest.upstream;
      if (!exact(id, ['protocol', 'release', 'rules', 'source', 'corpus']) || id.protocol !== 1 || pkg.name !== '@superbiche-private/caviar'
          || typeof pkg.workerRelease !== 'string' || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(pkg.workerRelease) || id.release !== pkg.workerRelease
          || !/^redact-v[0-9]+$/.test(id.rules) || !/^[a-f0-9]{40}$/.test(id.source) || !/^[a-f0-9]{64}$/.test(id.corpus)
          || up?.owner !== 'Caviar' || up?.source_kind !== 'git-tree' || up?.source_path !== 'redact'
          || up?.source !== id.source || up?.corpus_sha256 !== id.corpus || up?.rules !== id.rules
          || manifest.target !== 'linux/amd64' || manifest.goamd64 !== 'v1' || manifest.cgo !== false) fail('artifact');
      const stat = await lstat(executable);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== manifest.size || stat.size <= 0 || stat.size > (32 << 20)) fail('artifact');
      const bytes = await readFile(executable);
      if (createHash('sha256').update(bytes).digest('hex') !== manifest.sha256) fail('artifact');
    } catch (e) { if (e instanceof CaviarError && e.code === 'deadline') throw e; fail('artifact'); }
    remaining(deadline); if (this.closed) fail('closed');
    const child = spawn(executable, [], {stdio: ['pipe', 'pipe', 'ignore'], env: {GOMAXPROCS: '1'}});
    this.child = child; if (Number.isInteger(child.pid) && child.pid > 0) processes.add(child); this.generation = randomBytes(16).toString('hex'); this.seq = 0n;
    // Register spawn/error before touching optional stdio: EMFILE may leave no pipes.
    let spawned = false;
    child.on('error', () => { if (this.child === child) this.stop(spawned ? 'worker_failure' : 'artifact'); });
    child.on('close', () => { child._caviarClosed = true; processes.delete(child); if (this.child === child) this.stop('worker_failure'); });
    if (!child.stdin || !child.stdout) fail('artifact');
    child.stdout.on('data', (data: Buffer) => this.receive(child, data));
    child.stdin.on('error', () => { if (this.child === child) this.stop('worker_failure'); });
    child.stdout.on('error', () => { if (this.child === child) this.stop('worker_failure'); });
    await new Promise<void>((resolve, reject) => {
      const onError = () => { child.removeListener('spawn', onSpawn); reject(new CaviarError('artifact')); };
      const onSpawn = () => { spawned = true; child.removeListener('error', onError); resolve(); };
      child.once('error', onError); child.once('spawn', onSpawn);
    });
    remaining(deadline); if (this.closed) fail('closed');
    if (this.child !== child) fail('worker_failure');
    const ready = await this.exchange(child, encode({kind: 'init', generation: this.generation, protocol: 1,
      plain: this.key === null, key: this.key === null ? null : this.key.toString('base64')}, deadline));
    if (!exact(ready, ['kind', 'generation', ...Object.keys(manifest.identity)]) || ready.kind !== 'ready'
        || ready.generation !== this.generation || Object.keys(manifest.identity).some(k => ready[k] !== manifest.identity[k])) fail('identity');
  }
  private async call(mode: string, value: unknown): Promise<Result> {
    if (this.closed) fail('closed');
    if (this.busy) fail('busy');
    this.busy = true;
    const deadline = performance.now() + this.timeout * 1000;
    this.deadline = deadline;
    this.child?.ref(); this.child?.stdin?.ref?.(); this.child?.stdout?.ref?.();
    this.timer = setTimeout(() => this.stop(this.closed ? 'closed' : 'deadline'), this.timeout * 1000);
    try {
      const snapshot = domain(value, REQUEST_CAP, deadline);
      await this.reaping;
      remaining(deadline); if (this.closed) fail('closed');
      if (!this.child) await this.start(deadline);
      remaining(deadline); if (this.closed) fail('closed');
      const id = String(++this.seq);
      const frame = encode({kind: 'redact', generation: this.generation, id, mode, [mode === 'text' ? 'text' : 'value']: snapshot}, deadline);
      const reply = await this.exchange(this.child, frame);
      if (!reply || typeof reply !== 'object' || Array.isArray(reply)) fail('protocol');
      if (reply.kind !== 'result' || reply.generation !== this.generation || reply.id !== id) fail('protocol');
      if (exact(reply, ['kind', 'generation', 'id', 'error']) && reply.error === 'core_failure') fail('core_failure');
      if (!exact(reply, ['kind', 'generation', 'id', 'result', 'hits']) || (mode === 'text' && typeof reply.result !== 'string') || !Array.isArray(reply.hits)) fail('protocol');
      const seen = new Set();
      for (const hit of reply.hits) {
        if (!exact(hit, ['rule', 'count']) || typeof hit.rule !== 'string' || !hit.rule || !Number.isSafeInteger(hit.count) || hit.count <= 0 || seen.has(hit.rule)) fail('protocol');
        seen.add(hit.rule);
      }
      remaining(deadline); if (this.closed) fail('closed');
      return [reply.result, reply.hits];
    } catch (e) {
      const code = this.closed ? 'closed' : (e instanceof CaviarError ? e.code : 'worker_failure');
      this.stop(code); await this.reaping; throw new CaviarError(code);
    } finally {
      clearTimeout(this.timer); this.timer = null; this.busy = false;
      // Idle persistent workers must not prevent natural host exit.
      this.child?.unref(); this.child?.stdin?.unref?.(); this.child?.stdout?.unref?.();
    }
  }
}
export class Pool {
  static fromSocket(path?: string, size = 2, opts: SocketPoolOptions = {}): SocketPool { return new SocketPool(path, size, opts); }
  private clients: Client[];
  private free: Client[];
  private waiters: any[] = [];
  private closed = false;
  private acquireTimeout: number;
  constructor(key: Uint8Array | null, size: number, opts: PoolOptions) {
    if (!Number.isInteger(size) || size < 1 || size > 32) fail('invalid_size');
    if (!opts || typeof opts.acquireTimeout !== 'number' || !Number.isFinite(opts.acquireTimeout) || opts.acquireTimeout < 0 || opts.acquireTimeout > 60) fail('invalid_acquire_timeout');
    options(key, opts); this.acquireTimeout = opts.acquireTimeout;
    this.clients = Array.from({length: size}, () => new Client(key, opts)); this.free = [...this.clients];
  }
  string(text: string): Promise<Result<string>> { return this.dispatch('string', text) as Promise<Result<string>>; }
  value(value: Json): Promise<Result> { return this.dispatch('value', value); }
  close(): Promise<void> {
    this.closed = true; this.free = [];
    for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.reject(new CaviarError('closed')); }
    return Promise.all(this.clients.map(c => c.close())).then(() => undefined);
  }
  private acquire(): Promise<Client> {
    if (this.closed) fail('closed');
    const client = this.free.shift(); if (client) return Promise.resolve(client);
    if (!this.acquireTimeout) fail('busy');
    return new Promise((resolve, reject) => {
      const waiter: any = {resolve, reject, deadline: performance.now() + this.acquireTimeout * 1000};
      waiter.timer = setTimeout(() => { this.waiters = this.waiters.filter(w => w !== waiter); reject(new CaviarError(this.closed ? 'closed' : 'busy')); }, this.acquireTimeout * 1000);
      this.waiters.push(waiter);
    });
  }
  private release(client: Client): void {
    if (this.closed) return;
    while (this.waiters.length) {
      const waiter = this.waiters.shift(); clearTimeout(waiter.timer);
      if (performance.now() >= waiter.deadline) { waiter.reject(new CaviarError('busy')); continue; }
      waiter.resolve(client); return;
    }
    this.free.push(client);
  }
  private async dispatch(method: 'string' | 'value', data: any): Promise<Result> {
    const client = await this.acquire();
    try { const result = await client[method](data); if (this.closed) fail('closed'); return result; }
    catch (e) { if (this.closed) fail('closed'); throw e; }
    finally { this.release(client); }
  }
}

export type Identity = Readonly<{release: string; rules: string; source: string; corpus: string}>;
export type SocketOptions = {timeout?: number; ruleProfile?: 'full-1' | 'fast-1'};
export type CallOptions = {deadline?: number}; // absolute performance.now(), milliseconds
export type SocketPoolOptions = SocketOptions & {acquireTimeout?: number};
const SOCKET_PROFILE = 'egress-socket-1';
const SOCKET_CODES = new Set(['key_missing', 'key_invalid', 'unavailable', 'artifact', 'rules_mismatch', 'busy',
  'deadline', 'worker_failure', 'core_failure', 'protocol', 'request_too_large', 'response_too_large', 'unsupported_value']);
async function socketManifest(): Promise<any> {
  try {
    const path = new URL('../_bin/manifest.json', import.meta.url), stat = await lstat(path);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size <= 0 || stat.size > 16384) fail('artifact');
    const manifest: any = decodeJson(await readFile(path));
    const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
    const id = manifest.identity, up = manifest.upstream;
    if (!exact(id, ['protocol', 'release', 'rules', 'source', 'corpus']) || id.protocol !== 1
        || pkg.name !== '@superbiche-private/caviar' || id.release !== pkg.workerRelease
        || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(id.release) || !/^redact-v[0-9]+$/.test(id.rules)
        || !/^[a-f0-9]{40}$/.test(id.source) || !/^[a-f0-9]{64}$/.test(id.corpus)
        || up?.owner !== 'Caviar' || up?.source_kind !== 'git-tree' || up?.source_path !== 'redact'
        || up?.source !== id.source || up?.corpus_sha256 !== id.corpus || up?.rules !== id.rules
        || manifest.target !== 'linux/amd64' || manifest.goamd64 !== 'v1' || manifest.cgo !== false
        || !/^[a-f0-9]{64}$/.test(manifest.rule_profiles?.['full-1'])) fail('artifact');
    return manifest;
  } catch { fail('artifact'); }
}
export async function expectedIdentity(): Promise<Identity> {
  const id = (await socketManifest()).identity;
  return Object.freeze({release: id.release, rules: id.rules, source: id.source, corpus: id.corpus});
}
export async function expectedRuleProfile(name = 'full-1'): Promise<Readonly<{name: string; digest: string}>> {
  if (typeof name !== 'string' || (name !== 'full-1' && name !== 'fast-1')) fail('rules_mismatch');
  const manifest = await socketManifest();
  const digest = manifest.rule_profiles?.[name];
  if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) fail('artifact');
  return Object.freeze({name, digest});
}
export async function serverBinary(): Promise<string> {
  const manifest = await socketManifest(), path = fileURLToPath(new URL('../_bin/caviar-redact-worker', import.meta.url));
  try {
    const stat = await lstat(path);
    if (!stat.isFile() || stat.isSymbolicLink() || !(stat.mode & 0o111) || stat.size !== manifest.size
        || stat.size <= 0 || stat.size > (32 << 20)
        || createHash('sha256').update(await readFile(path)).digest('hex') !== manifest.sha256) fail('artifact');
    return path;
  } catch { fail('artifact'); }
}
export function maxValueBytes(): number {
  const envelope = {kind: 'filter', connection: '0'.repeat(32), generation: '0'.repeat(32), id: '9'.repeat(20), budget_ms: 7500, mode: 'value', value: null};
  return REQUEST_CAP - Buffer.byteLength(JSON.stringify(envelope)) + 4;
}
function socketPath(path?: string): string {
  path ??= join(process.env.XDG_RUNTIME_DIR ?? `/run/user/${process.geteuid!()}`, 'caviar/egress.sock');
  if (typeof path !== 'string' || !path.isWellFormed() || !isAbsolute(path) || path.includes('\0') || Buffer.byteLength(path) >= 108
      || path.split(sep).some(p => p === '..' || p === '.')) fail('invalid_socket_path');
  return path;
}
async function socketEndpoint(path: string): Promise<void> {
  try {
    let current = parse(path).root;
    for (const part of path.slice(current.length).split(sep)) {
      current = join(current, part);
      if ((await lstat(current)).isSymbolicLink()) fail('invalid_socket_path');
    }
    const parent = await lstat(dirname(path)), endpoint = await lstat(path), uid = process.geteuid!();
    if (!parent.isDirectory() || parent.uid !== uid || (parent.mode & 0o777) !== 0o700
        || !endpoint.isSocket() || endpoint.uid !== uid || (endpoint.mode & 0o777) !== 0o600) fail('invalid_socket_path');
  } catch (e) { if (e instanceof CaviarError) throw e; fail('unavailable'); }
}
export class SocketClient {
  private path: string;
  private timeout: number;
  private closed = false;
  private busy = false;
  private socket: any = null;
  private pending: any = null;
  private buffered = Buffer.alloc(0);
  private timer: any = null;
  private cutoff = 0;
  private sequence = 0n;
  private connection = '';
  private generation = '';
  private profileName: string;
  private identity: any = null;
  private profile: any = null;
  private scope: any = null;
  constructor(path?: string, opts: SocketOptions = {}) {
    if (!opts || typeof opts !== 'object') fail('invalid_timeout');
    this.path = socketPath(path); this.timeout = opts.timeout ?? 8;
    if (!Number.isFinite(this.timeout) || this.timeout <= 0 || this.timeout > 8) fail('invalid_timeout');
    this.profileName = opts.ruleProfile ?? 'full-1';
    if (this.profileName !== 'full-1' && this.profileName !== 'fast-1') fail('rules_mismatch');
  }
  private drop(code: string): void {
    const pending = this.pending; this.pending = null;
    const socket = this.socket; this.socket = null; this.buffered = Buffer.alloc(0);
    socket?.destroy(); pending?.reject(new CaviarError(code));
    this.identity = this.scope = this.profile = null;
  }
  async close(): Promise<void> { this.closed = true; this.drop('closed'); }
  private exchange(message: any, cap: number): Promise<any> {
    const frame = encode(message, this.cutoff), socket = this.socket;
    if (!socket || socket.destroyed) fail('worker_failure');
    return new Promise((resolve, reject) => {
      this.pending = {resolve, reject, cap};
      socket.write(frame, (error: any) => { if (error && this.socket === socket) this.drop('worker_failure'); });
    });
  }
  private receive(socket: any, chunk: Buffer): void {
    if (this.socket !== socket) return;
    const pending = this.pending;
    if (!pending || this.buffered.length + chunk.length > pending.cap + 8) { this.drop('protocol'); return; }
    this.buffered = Buffer.concat([this.buffered, chunk]);
    if (this.buffered.length < 8) return;
    const n = this.buffered.readBigUInt64BE();
    if (n === 0n || n > BigInt(pending.cap)) { this.drop(n === 0n ? 'protocol' : 'response_too_large'); return; }
    if (this.buffered.length < Number(n) + 8) return;
    if (this.buffered.length !== Number(n) + 8) { this.drop('protocol'); return; }
    const data = this.buffered.subarray(8); this.buffered = Buffer.alloc(0); this.pending = null;
    try { pending.resolve(decodeJson(data, this.cutoff)); } catch (e) { pending.reject(e); }
  }
  private async start(): Promise<void> {
    const manifest = await socketManifest(); remaining(this.cutoff);
    const id = manifest.identity;
    const identity = {release: id.release, rules: id.rules, source: id.source, corpus: id.corpus};
    const profile = await expectedRuleProfile(this.profileName);
    await socketEndpoint(this.path); remaining(this.cutoff); if (this.closed) fail('closed');
    const socket = createConnection({path: this.path}); this.socket = socket;
    socket.on('data', (chunk: Buffer) => this.receive(socket, chunk));
    socket.on('error', () => { if (this.socket === socket) this.drop(this.identity ? 'worker_failure' : 'unavailable'); });
    socket.on('close', () => { if (this.socket === socket) this.drop(this.identity ? 'worker_failure' : 'unavailable'); });
    await new Promise<void>((resolve, reject) => {
      this.pending = {reject, cap: 16384};
      socket.once('connect', () => { if (this.socket !== socket) return; this.pending = null; resolve(); });
    });
    remaining(this.cutoff); if (this.closed) fail('closed');
    this.connection = randomBytes(16).toString('hex'); this.sequence = 0n;
    const reply = await this.exchange({kind: 'init', profile: SOCKET_PROFILE, connection: this.connection, identity, rule_profile: profile}, 16384);
    if (exact(reply, ['kind', 'profile', 'connection', 'code']) && reply.kind === 'error'
        && reply.profile === SOCKET_PROFILE && reply.connection === this.connection) fail(SOCKET_CODES.has(reply.code) ? reply.code : 'protocol');
    if (!exact(reply, ['kind', 'profile', 'connection', 'generation', 'identity', 'rule_profile', 'key_scope'])
        || reply.kind !== 'ready' || reply.profile !== SOCKET_PROFILE || reply.connection !== this.connection
        || !/^[a-f0-9]{32}$/.test(reply.generation) || !exact(reply.key_scope, ['domain', 'epoch'])
        || !Object.values(reply.key_scope).every(v => typeof v === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(v))) fail('protocol');
    if (!exact(reply.identity, Object.keys(identity)) || Object.keys(identity).some(k => reply.identity[k] !== identity[k as keyof typeof identity])
        || !exact(reply.rule_profile, ['name', 'digest']) || reply.rule_profile.name !== profile.name || reply.rule_profile.digest !== profile.digest) fail('rules_mismatch');
    this.identity = identity; this.profile = profile; this.scope = reply.key_scope; this.generation = reply.generation;
  }
  async _call(mode: string, input: unknown = null, opts: CallOptions = {}, details = false): Promise<any> {
    if (this.closed) fail('closed'); if (this.busy) fail('busy');
    if (opts.deadline !== undefined && !Number.isFinite(opts.deadline)) fail('invalid_deadline');
    this.cutoff = Math.min(performance.now() + Math.min(this.timeout, mode === 'health' ? 3 : 8) * 1000, opts.deadline ?? Infinity);
    remaining(this.cutoff); this.busy = true;
    this.socket?.ref();
    this.timer = setTimeout(() => this.drop('deadline'), remaining(this.cutoff));
    try {
      if (mode !== 'health' && mode !== 'text' && mode !== 'value') fail('unsupported_value');
      if (mode === 'text' && typeof input !== 'string') fail('unsupported_value');
      const value = mode === 'health' ? null : domain(input, REQUEST_CAP, this.cutoff);
      if (!this.socket) await this.start();
      if (this.closed) fail('closed'); remaining(this.cutoff);
      if (++this.sequence >= 10n ** 20n) fail('protocol');
      const base = {connection: this.connection, generation: this.generation, id: String(this.sequence)};
      const budget = Math.min(7500, Math.floor(remaining(this.cutoff))); if (budget < 1) fail('deadline');
      const request: any = {...base, kind: mode === 'health' ? 'health' : 'filter', budget_ms: budget};
      if (mode !== 'health') { request.mode = mode; request[mode] = value; }
      const reply = await this.exchange(request, mode === 'health' ? 16384 : RESPONSE_CAP);
      if (!reply || Object.keys(base).some(k => reply[k] !== base[k as keyof typeof base])) fail('protocol');
      if (exact(reply, [...Object.keys(base), 'kind', 'code']) && reply.kind === 'error') fail(SOCKET_CODES.has(reply.code) ? reply.code : 'protocol');
      if (mode === 'health') {
        remaining(this.cutoff); if (this.closed) fail('closed');
        if (!exact(reply, [...Object.keys(base), 'kind', 'status', 'identity', 'rule_profile', 'key_scope', 'live_workers', 'workers'])
            || !Number.isSafeInteger(reply.workers) || reply.workers < 1 || reply.workers > 32
            || !Number.isSafeInteger(reply.live_workers) || reply.live_workers < 0 || reply.live_workers > reply.workers
            || reply.kind !== 'health' || reply.status !== (reply.live_workers === reply.workers ? 'ready' : 'degraded') || !sameObject(reply.identity, this.identity)
            || !sameObject(reply.rule_profile, this.profile) || !sameObject(reply.key_scope, this.scope)) fail('protocol');
        if (reply.live_workers === 0) fail('unavailable');
        return Object.freeze({...this.identity});
      }
      if (!exact(reply, [...Object.keys(base), 'kind', 'result', 'hits', 'findings', 'findings_omitted']) || reply.kind !== 'result'
          || (mode === 'text' && typeof reply.result !== 'string') || !Array.isArray(reply.hits) || !Array.isArray(reply.findings)
          || !Number.isSafeInteger(reply.findings_omitted) || reply.findings_omitted < 0) fail('protocol');
      const counts = new Map<string, number>();
      for (const hit of reply.hits) {
        if (!exact(hit, ['rule', 'count']) || typeof hit.rule !== 'string' || !/^[a-z0-9-]{1,80}$/.test(hit.rule)
            || !Number.isSafeInteger(hit.count) || hit.count < 1 || hit.count > REQUEST_CAP || counts.has(hit.rule)) fail('protocol');
        counts.set(hit.rule, hit.count);
      }
      if (reply.findings.length > 1024 || Buffer.byteLength(JSON.stringify({findings: reply.findings})) > 65536) fail('protocol');
      const total=[...counts.values()].reduce((a,b)=>a+b,0);
      if (total>REQUEST_CAP || reply.findings_omitted>REQUEST_CAP) fail('protocol');
      const fingerprints = new Set<string>(); let reported = 0;
      const perRule=new Map<string,number>();
      for (const f of reply.findings) {
        if (!exact(f, ['rule', 'fingerprint', 'count']) || typeof f.rule !== 'string' || !counts.has(f.rule)
            || typeof f.fingerprint !== 'string' || !/^hmac-sha256:v1:[a-f0-9]{64}$/.test(f.fingerprint)
            || !Number.isSafeInteger(f.count) || f.count < 1 || fingerprints.has(f.rule + f.fingerprint)) fail('protocol');
        fingerprints.add(f.rule+f.fingerprint); reported+=f.count;
        const count=(perRule.get(f.rule)??0)+f.count;
        if (count>counts.get(f.rule)!) fail('protocol');
        perRule.set(f.rule,count);
      }
      if (reported + reply.findings_omitted !== [...counts.values()].reduce((a, b) => a + b, 0)) fail('protocol');
      remaining(this.cutoff); if (this.closed) fail('closed');
      return details ? [reply.result, reply.hits, {identity: {...this.identity}, rule_profile: {...this.profile}, key_scope: {...this.scope},
        findings: reply.findings, findings_omitted: reply.findings_omitted}] : [reply.result, reply.hits];
    } catch (e) {
      const code = this.closed ? 'closed' : e instanceof CaviarError ? e.code : 'worker_failure'; this.drop(code); throw new CaviarError(code);
    } finally { clearTimeout(this.timer); this.timer = null; this.busy = false; this.socket?.unref(); }
  }
  string(text: string, opts: CallOptions = {}): Promise<Result<string>> { return this._call('text', text, opts); }
  value(value: Json, opts: CallOptions = {}): Promise<Result> { return this._call('value', value, opts); }
  health(opts: CallOptions = {}): Promise<Identity> { return this._call('health', null, opts); }
  filterOrOriginal(value: unknown, opts: FilterOptions = {}): Promise<FilterOutcome> { return filterOrOriginal(this, value, opts); }
}
function sameObject(a: any, b: any): boolean { return exact(a, Object.keys(b)) && Object.keys(b).every(k => a[k] === b[k]); }
export class SocketPool {
  private clients: SocketClient[];
  private free: SocketClient[];
  private waiters: any[] = [];
  private closed = false;
  private acquireTimeout: number;
  private timeout: number;
  constructor(path?: string, size = 2, opts: SocketPoolOptions = {}) {
    if (!Number.isInteger(size) || size < 1 || size > 32) fail('invalid_size');
    if (!opts || typeof opts !== 'object') fail('invalid_acquire_timeout');
    this.acquireTimeout = opts.acquireTimeout ?? .25; this.timeout = opts.timeout ?? 8;
    if (!Number.isFinite(this.acquireTimeout) || this.acquireTimeout < 0 || this.acquireTimeout > .25) fail('invalid_acquire_timeout');
    this.clients = Array.from({length: size}, () => new SocketClient(path, opts)); this.free = [...this.clients];
  }
  async _call(mode: string, input: unknown = null, opts: CallOptions = {}, details = false): Promise<any> {
    if (this.closed) fail('closed');
    if (opts.deadline !== undefined && !Number.isFinite(opts.deadline)) fail('invalid_deadline');
    const deadline = Math.min(opts.deadline ?? Infinity, performance.now() + this.timeout * 1000);
    remaining(deadline);
    let client = this.free.shift();
    if (!client) {
      if (this.waiters.length >= 32 || !this.acquireTimeout) fail('busy');
      client = await new Promise<SocketClient>((resolve, reject) => {
        const cutoff = Math.min(deadline, performance.now() + this.acquireTimeout * 1000), waiter: any = {resolve, reject, cutoff};
        waiter.timer = setTimeout(() => { this.waiters = this.waiters.filter(w => w !== waiter); reject(new CaviarError(performance.now() >= deadline ? 'deadline' : 'busy')); }, remaining(cutoff));
        this.waiters.push(waiter);
      });
    }
    try { const result = await client!._call(mode, input, {deadline}, details); if (this.closed) fail('closed'); return result; }
    finally {
      if (!this.closed) {
        let handed = false;
        for (let waiter; (waiter = this.waiters.shift());) {
          clearTimeout(waiter.timer);
          if (performance.now() >= waiter.cutoff) { waiter.reject(new CaviarError('busy')); continue; }
          waiter.resolve(client); handed = true; break;
        }
        if (!handed) this.free.push(client!);
      }
    }
  }
  string(text: string, opts: CallOptions = {}): Promise<Result<string>> { return this._call('text', text, opts); }
  value(value: Json, opts: CallOptions = {}): Promise<Result> { return this._call('value', value, opts); }
  health(opts: CallOptions = {}): Promise<Identity> { return this._call('health', null, opts); }
  filterOrOriginal(value: unknown, opts: FilterOptions = {}): Promise<FilterOutcome> { return filterOrOriginal(this, value, opts); }
  async close(): Promise<void> {
    this.closed = true; this.free = [];
    for (const waiter of this.waiters.splice(0)) { clearTimeout(waiter.timer); waiter.reject(new CaviarError('closed')); }
    await Promise.all(this.clients.map(c => c.close()));
  }
}

export type Delivery = Readonly<{eventId: string | null; status: 'queued' | 'failed'}>;
const INCIDENT_QUEUE_EVENTS = 64;
export type IncidentOptions = {consumer: string; instance: string; trustDomain: string; directory?: string};
export type Incident = {
  kind: 'secret_observed' | 'redaction_failed' | 'boundary_unrewritable' | 'incident_delivery_failed' | 'metadata_incomplete' | 'sweep_signal';
  failureClass?: 1 | 2 | 3 | null; priority: 1 | 2; storeSource?: string | null; subject?: string | null;
  code?: string | null; rule?: string | null; fingerprint?: string | null; count?: number; identity?: Identity | null;
  ruleProfile?: {name: string; digest: string} | null; keyEpoch?: string | null;
  exposure?: 'local_only' | 'storage_seen' | 'unknown'; context?: Record<string, string>; passNumber?: 1 | 2;
  findingsOmitted?: number; signal?: string | null; observedDomain?: string;
};
const metadataToken = (v: unknown) => typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const incidentKinds = new Set(['secret_observed', 'redaction_failed', 'boundary_unrewritable', 'incident_delivery_failed', 'metadata_incomplete', 'sweep_signal']);
const incidentCodes = new Set([...SOCKET_CODES, 'closed', 'invalid_timeout', 'invalid_deadline', 'invalid_socket_path',
  'forked_client', 'invalid_size', 'invalid_acquire_timeout']);
const incidentSignals = new Set(['sweep_none', 'owner_missing', 'subject_missing', 'targeted_unavailable', 'job_failed',
  'distribution_unavailable', 'registry_invalid', 'retry_exhausted', 'delivery_failed', 'findings_omitted']);
const contextNames = new Set(['tool', 'hook', 'session', 'job', 'target', 'registry_digest']);
export class IncidentWriter {
  private opts: IncidentOptions;
  private directory: string;
  private worker: any = null;
  private pending = new Map<string, number>();
  private bytes = 0;
  private closed = false;
  private written = 0;
  private failed = 0;
  private blockedUntil = 0;
  private finishClose: (() => void) | null = null;
  constructor(opts: IncidentOptions) {
    if (!opts || ![opts.consumer, opts.instance, opts.trustDomain].every(metadataToken)) throw new TypeError('invalid incident configuration');
    this.opts = {...opts}; this.directory = opts.directory ?? join(process.env.XDG_STATE_HOME || join(homedir(), '.local/state'), 'caviar/incidents');
    if (!isAbsolute(this.directory)) throw new TypeError('invalid incident directory');
  }
  get health(): Readonly<{written: number; failed: number}> { return Object.freeze({written: this.written, failed: this.failed}); }
  emit(input: Incident): Delivery {
    if (this.closed || performance.now() < this.blockedUntil) return Object.freeze({eventId: null, status: 'failed'});
    try {
      // Snapshot own JSON data before validation; getters/proxies never become a metadata channel.
      const m: any = domain(input, 8192, performance.now() + 10);
      const names = ['kind', 'failureClass', 'priority', 'storeSource', 'subject', 'code', 'rule', 'fingerprint', 'count', 'identity',
        'ruleProfile', 'keyEpoch', 'exposure', 'context', 'passNumber', 'findingsOmitted', 'signal', 'observedDomain'];
      if (!m || typeof m !== 'object' || Array.isArray(m) || Object.keys(m).some(k => !names.includes(k))
          || !incidentKinds.has(m.kind) || ![null, undefined, 1, 2, 3].includes(m.failureClass)
          || ![1, 2].includes(m.priority) || ![1, 2].includes(m.passNumber ?? 1)
          || !['local_only', 'storage_seen', 'unknown'].includes(m.exposure ?? 'unknown')
          || !Number.isSafeInteger(m.count ?? 1) || (m.count ?? 1) < 1
          || !Number.isSafeInteger(m.findingsOmitted ?? 0) || (m.findingsOmitted ?? 0) < 0) throw new Error();
      for (const k of ['storeSource', 'subject', 'code', 'rule', 'keyEpoch', 'signal', 'observedDomain']) if (m[k] != null && !metadataToken(m[k])) throw new Error();
      if ((m.code != null && !incidentCodes.has(m.code)) || (m.signal != null && !incidentSignals.has(m.signal))) throw new Error();
      if (m.fingerprint != null && (typeof m.fingerprint !== 'string' || !/^hmac-sha256:v1:[a-f0-9]{64}$/.test(m.fingerprint))) throw new Error();
      if (m.identity != null && (!exact(m.identity, ['release', 'rules', 'source', 'corpus']) || !Object.values(m.identity).every(metadataToken))) throw new Error();
      if (m.ruleProfile != null && (!exact(m.ruleProfile, ['name', 'digest']) || !['full-1', 'fast-1'].includes(m.ruleProfile.name)
          || typeof m.ruleProfile.digest !== 'string' || !/^[a-f0-9]{64}$/.test(m.ruleProfile.digest))) throw new Error();
      if (m.context != null && (typeof m.context !== 'object' || Array.isArray(m.context)
          || Object.keys(m.context).some(k => !contextNames.has(k)) || !Object.values(m.context).every(metadataToken))) throw new Error();
      const id = cryptoUuid(), now = new Date().toISOString();
      const event = {specversion: '1.0', id, source: 'urn:caviar:instance:' + this.opts.instance, type: 'me.superbiche.caviar.incident.v1',
        time: now, datacontenttype: 'application/json', subject: m.subject ?? null,
        data: {schema: 'caviar-incident/1', kind: m.kind, class: m.failureClass ?? null, prio: m.priority, pass: m.passNumber ?? 1,
          consumer: this.opts.consumer, instance: this.opts.instance, store_source: m.storeSource ?? null,
          trust_domain: m.observedDomain ?? this.opts.trustDomain, key_epoch: m.keyEpoch ?? null,
          identity: m.identity ?? null, rule_profile: m.ruleProfile ?? null, rule: m.rule ?? null,
          fingerprint: m.fingerprint ?? null, count: m.count ?? 1, code: m.code ?? null, signal: m.signal ?? null,
          exposure: m.exposure ?? 'unknown', context: m.context ?? {}, occurred_at: null, observed_at: now, findings_omitted: m.findingsOmitted ?? 0}};
      const data = Buffer.from(JSON.stringify(event) + '\n');
      if (data.length > 8192 || this.pending.size >= INCIDENT_QUEUE_EVENTS || this.bytes + data.length > (256 << 10)) throw new Error();
      if (!this.worker) this.start();
      this.pending.set(id, data.length); this.bytes += data.length;
      try { this.worker.postMessage({kind: 'event', id, data}); }
      catch { this.pending.delete(id); this.bytes -= data.length; throw new Error(); }
      return Object.freeze({eventId: id, status: 'queued'});
    } catch { this.failed++; return Object.freeze({eventId: null, status: 'failed'}); }
  }
  private start(): void {
    // Node fs requests keep a CLI alive even when their Promise is not awaited.
    // An unref'd standard Worker isolates that disk lifetime from the caller loop.
    const worker = new Worker(new URL('./incident_sink.js', import.meta.url), {
      workerData: {directory: this.directory}, env: {}, execArgv: [], resourceLimits: {maxOldGenerationSizeMb: 32}
    });
    this.worker = worker;
    const failed = () => {
      if (this.worker !== worker) return;
      this.failed += this.pending.size; this.pending.clear(); this.bytes = 0;
      this.worker = null;
      this.finishClose?.(); this.finishClose = null;
    };
    worker.on('error', failed);
    worker.on('exit', () => { if (this.pending.size || !this.closed) failed(); });
    worker.on('message', (message: any) => {
      if (this.worker !== worker) return;
      if (message.kind === 'closed') { this.finishClose?.(); this.finishClose = null; return; }
      const size = this.pending.get(message.id);
      if (size === undefined || !['written', 'failed'].includes(message.kind)) { failed(); void worker.terminate(); return; }
      this.pending.delete(message.id); this.bytes -= size;
      if (message.kind === 'written') this.written++; else { this.failed++; if (message.persistent === true) this.blockedUntil = performance.now() + 60000; }
    });
    worker.unref();
  }
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const worker = this.worker;
    if (!worker) return;
    await new Promise<void>(resolve => {
      const finish = () => { clearTimeout(timer); worker.unref(); resolve(); };
      const timer = setTimeout(finish, 50);
      this.finishClose = finish;
      worker.ref();
      try { worker.postMessage({kind: 'close'}); } catch { finish(); }
    });
  }
}
function cryptoUuid(): string {
  const data = randomBytes(16); data[6] = (data[6] & 15) | 64; data[8] = (data[8] & 63) | 128;
  const h = data.toString('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
export type FilterOptions = CallOptions & {mode?: 'text' | 'value'; writer?: IncidentWriter; storeSource?: string; subject?: string; exposure?: 'local_only' | 'storage_seen' | 'unknown'};
export type FilterOutcome = Readonly<{content: unknown; status: 'redacted' | 'unchanged' | 'unprocessed'; hits: Hit[]; error: string | null; incidents: Delivery[]}>;
let defaultIncidentWriter: IncidentWriter | null = null;
export async function filterOrOriginal(client: SocketClient | SocketPool, input: unknown, opts: FilterOptions = {}): Promise<FilterOutcome> {
  const deliveries: Delivery[] = [];
  const emit = (incident: Incident) => {
    try {
      const writer = opts.writer ?? (defaultIncidentWriter ??= new IncidentWriter({consumer: 'caviar-node', instance: cryptoUuid(), trustDomain: 'unknown'}));
      deliveries.push(writer.emit({...incident, storeSource: opts.storeSource ?? null, subject: opts.subject ?? null, exposure: opts.exposure ?? 'unknown'}));
    } catch { deliveries.push(Object.freeze({eventId: null, status: 'failed'})); }
  };
  let response;
  try { response = await client._call(opts.mode ?? 'text', input, {deadline: opts.deadline}, true); }
  catch (e) {
    const code = e instanceof CaviarError && incidentCodes.has(e.code) ? e.code : 'worker_failure';
    emit({kind: 'redaction_failed', priority: 1, failureClass: ['protocol', 'unsupported_value', 'request_too_large', 'response_too_large'].includes(code) ? 2 : 1, code});
    return Object.freeze({content: input, status: 'unprocessed', hits: [], error: code, incidents: deliveries});
  }
  const [content, hits, metadata] = response;
  const findings = metadata.findings.slice(0, INCIDENT_QUEUE_EVENTS - 1);
  const omitted = metadata.findings_omitted + metadata.findings.length - findings.length;
  if (omitted) emit({kind: 'metadata_incomplete', priority: 1, count: omitted, signal: 'findings_omitted', findingsOmitted: omitted});
  for (const finding of findings) emit({kind: 'secret_observed', priority: opts.exposure === 'storage_seen' ? 1 : 2,
    rule: finding.rule, fingerprint: finding.fingerprint, count: finding.count, identity: metadata.identity,
    ruleProfile: metadata.rule_profile, keyEpoch: metadata.key_scope.epoch, observedDomain: metadata.key_scope.domain});
  return Object.freeze({content, status: hits.length ? 'redacted' : 'unchanged', hits, error: null, incidents: deliveries});
}
