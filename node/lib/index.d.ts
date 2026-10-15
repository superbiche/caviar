// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
export type Json = null | boolean | string | number | bigint | Json[] | { [key: string]: Json };
export type Hit = { rule: string; count: number };
export type Result<T = Json> = [T, Hit[]];
export type Options = { timeout?: number; allowPlain?: boolean };
export type PoolOptions = Options & { acquireTimeout: number };
export declare class CaviarError extends Error {
  readonly code: string;
  constructor(code: string);
}
export declare class Client {
  static fromSocket(path?: string, options?: SocketOptions): SocketClient;
  constructor(key: Uint8Array | null, options?: Options);
  string(text: string): Promise<Result<string>>;
  value(value: Json): Promise<Result>;
  close(): Promise<void>;
}
export declare class Pool {
  static fromSocket(path?: string, size?: number, options?: SocketPoolOptions): SocketPool;
  constructor(key: Uint8Array | null, size: number, options: PoolOptions);
  string(text: string): Promise<Result<string>>;
  value(value: Json): Promise<Result>;
  close(): Promise<void>;
}

/** @internal Protocol tooling hook; not a supported consumer API. */
export declare function decodeJson(data: Uint8Array, deadline?: number): Json;

export type Identity = Readonly<{release: string; rules: string; source: string; corpus: string}>;
export type SocketOptions = {timeout?: number; ruleProfile?: 'full-1' | 'fast-1'};
/** Absolute performance.now() timestamp in milliseconds, including acquisition and handshake. */
export type CallOptions = {deadline?: number};
export type SocketPoolOptions = SocketOptions & {acquireTimeout?: number};
export declare function expectedIdentity(): Promise<Identity>;
export declare function expectedRuleProfile(name?: 'full-1' | 'fast-1'): Promise<Readonly<{name: string; digest: string}>>;
export declare function serverBinary(): Promise<string>;
export declare function maxValueBytes(): number;
export declare class SocketClient {
  constructor(path?: string, options?: SocketOptions);
  string(text: string, options?: CallOptions): Promise<Result<string>>;
  value(value: Json, options?: CallOptions): Promise<Result>;
  health(options?: CallOptions): Promise<Identity>;
  filterOrOriginal(value: unknown, options?: FilterOptions): Promise<FilterOutcome>;
  close(): Promise<void>;
}
export declare class SocketPool {
  constructor(path?: string, size?: number, options?: SocketPoolOptions);
  string(text: string, options?: CallOptions): Promise<Result<string>>;
  value(value: Json, options?: CallOptions): Promise<Result>;
  health(options?: CallOptions): Promise<Identity>;
  filterOrOriginal(value: unknown, options?: FilterOptions): Promise<FilterOutcome>;
  close(): Promise<void>;
}

export type Delivery = Readonly<{eventId: string | null; status: 'queued' | 'failed'}>;
export type IncidentOptions = {consumer: string; instance: string; trustDomain: string; directory?: string};
export type Incident = {
  kind: 'secret_observed' | 'redaction_failed' | 'boundary_unrewritable' | 'incident_delivery_failed' | 'metadata_incomplete' | 'sweep_signal';
  failureClass?: 1 | 2 | 3 | null; priority: 1 | 2; storeSource?: string | null; subject?: string | null;
  code?: string | null; rule?: string | null; fingerprint?: string | null; count?: number; identity?: Identity | null;
  ruleProfile?: {name: string; digest: string} | null; keyEpoch?: string | null;
  exposure?: 'local_only' | 'storage_seen' | 'unknown'; context?: Record<string, string>; passNumber?: 1 | 2;
  findingsOmitted?: number; signal?: string | null; observedDomain?: string;
};
export declare class IncidentWriter {
  constructor(options: IncidentOptions);
  get health(): Readonly<{written: number; failed: number}>;
  emit(incident: Incident): Delivery;
  close(): Promise<void>;
}
export type FilterOptions = CallOptions & {mode?: 'text' | 'value'; writer?: IncidentWriter; storeSource?: string; subject?: string; exposure?: 'local_only' | 'storage_seen' | 'unknown'};
export type FilterOutcome = Readonly<{content: unknown; status: 'redacted' | 'unchanged' | 'unprocessed'; hits: Hit[]; error: string | null; incidents: Delivery[]}>;
export declare function filterOrOriginal(client: SocketClient | SocketPool, input: unknown, options?: FilterOptions): Promise<FilterOutcome>;
