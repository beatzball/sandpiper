export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

export interface SandpiperOptions {
  /** The host's HTTP(S) URL, for example `http://127.0.0.1:7171`. */
  baseUrl: string;
  /** The host's bearer token: printable ASCII, no spaces. */
  token: string;
}

export interface RequestOptions {
  /** Cancel the HTTP request. An accepted exec continues on the host. */
  signal?: AbortSignal | undefined;
}

/** One host a machine may reach (§7). */
export interface NetRule {
  /** An exact name, or `*.` and a suffix, which covers one label or more. */
  host: string;
  /** Left out means 443. A resolved policy always has it. */
  port?: number | undefined;
  /** HTTP only. Left out means any method. */
  methods?: readonly string[] | undefined;
  /** HTTP only. Left out means `/`. */
  pathPrefix?: string | undefined;
}

/**
 * A resolved policy: every field is given (§7). The host returns it in
 * `MachineInfo` and in the `machine.created` event.
 */
export interface Policy {
  /** Absolute path prefixes in the guest. Write implies read, and deny wins over both. */
  fs: { read: string[]; write: string[]; deny: string[] };
  net: { egress: 'none' | 'allowlist'; allow: NetRule[]; expose: boolean };
  /** Grant IDs (§8). */
  secrets: string[];
  resources: { cpus: number; memoryMb: number; diskMb: number; pids: number };
  /** Milliseconds. */
  time: { idleMs: number; maxMs: number; execMaxMs: number };
}

/**
 * One layer of a policy (§7.1). Every field may be left out, at every
 * level; a field left out keeps the value of the layer above. A layer may
 * only narrow: the host answers a wider one with a 400 that names the layer
 * and the field.
 */
export interface PolicyLayer {
  fs?: {
    read?: readonly string[] | undefined;
    write?: readonly string[] | undefined;
    deny?: readonly string[] | undefined;
  } | undefined;
  net?: {
    egress?: 'none' | 'allowlist' | undefined;
    allow?: readonly NetRule[] | undefined;
    expose?: boolean | undefined;
  } | undefined;
  secrets?: readonly string[] | undefined;
  resources?: {
    cpus?: number | undefined;
    memoryMb?: number | undefined;
    diskMb?: number | undefined;
    pids?: number | undefined;
  } | undefined;
  time?: {
    idleMs?: number | undefined;
    maxMs?: number | undefined;
    execMaxMs?: number | undefined;
  } | undefined;
}

export interface CreateMachineOptions {
  template: string;
  /** The short form of `policy.time.idleMs` and `maxMs` (D12). Give this or those, not both. */
  ttl?: { idleMs?: number | undefined; maxMs?: number | undefined } | undefined;
  /** The machine layer (§7.1). It narrows the host's pool and the template. */
  policy?: PolicyLayer | undefined;
  metadata?: JsonValue | undefined;
}

export interface ExecOptions extends RequestOptions {
  cwd?: string | undefined;
  env?: Record<string, string> | undefined;
  /** UTF-8 text or raw bytes; bytes travel as stdinBase64. */
  stdin?: string | Uint8Array | undefined;
  /**
   * The host's deadline for the command. The host caps it. The short form
   * of `policy.time.execMaxMs` (D12): give this or that, not both.
   */
  timeoutMs?: number | undefined;
  /**
   * The exec layer (§7.1), for this command only. It may narrow only `fs`,
   * `resources.pids`, `time.execMaxMs` and `net.egress` (§7.2); the host
   * refuses any other field.
   */
  policy?: PolicyLayer | undefined;
  /**
   * Failed reconnects in a row before a dropped exec stream throws the last
   * `ConnectionError`. A received event resets the count. Defaults to 10.
   * `Infinity` resumes until `signal` aborts.
   */
  maxRetries?: number | undefined;
}

export interface EventsOptions extends RequestOptions {
  /** Inclusive per-machine sequence number. Defaults to 1. */
  from?: number | undefined;
  /**
   * Failed connections in a row before `events()` throws the last
   * `ConnectionError`. A received event resets the count. Defaults to
   * `Infinity`: reconnect until `signal` aborts.
   */
  maxRetries?: number | undefined;
  /** Called before each reconnect with the error and the attempt number. */
  onRetry?: ((error: Error, attempt: number) => void) | undefined;
}

export interface MachineInfo {
  id: string;
  state: 'starting' | 'running' | 'stopping' | 'destroyed' | 'failed';
  reason: string | null;
  template: string | null;
  createdAt: number | null;
  /** Present while the machine is in memory on the host. */
  expiresAt?: number;
  idleMs?: number;
  /** The resolved policy. Present while the machine is in memory on a host that has policies. */
  policy?: Policy;
}

export interface Health {
  /** Whether the host can start machines. */
  ok: boolean;
  /** Why not, when `ok` is false. */
  reason?: string;
}

export interface ExecResult {
  /** Null when the host ends the exec with exec.timedout. */
  exitCode: number | null;
  stdout: string;
  stderr: string;
  /** Whether the host cut the output. Null after a timeout: the host does not say. */
  stdoutTruncated: boolean | null;
  stderrTruncated: boolean | null;
  timedOut: boolean;
  /** Messages from exec.error events, for example why the command could not start. */
  errors: string[];
}

export interface EventBase {
  machine: string;
  seq: number;
  /** Milliseconds since the Unix epoch. */
  time: number;
}

type Event<T extends string, Fields = object> = EventBase & { type: T } & Fields;

export type MachineEvent =
  // `policy` is absent from events that a host without policies wrote.
  | Event<'machine.created', { template: string; metadata: JsonValue; policy?: Policy }>
  | Event<'machine.checked', { walls: string[] }>
  | Event<'machine.running', { readyMs: number }>
  | Event<'machine.failed', { reason: string }>
  | Event<'machine.destroyed', { reason: string }>
  | NetEvent;

/** What an `allowlist` machine did on the network (§7.3). */
export type NetEvent =
  // Allowed, not connected: an upstream that does not answer adds no event.
  | Event<'net.allowed', { host: string; port: number; address: string }>
  // `reason` is any string, so a newer host can add reasons.
  | Event<'net.denied', { kind: 'name' | 'connect'; host?: string; port?: number; address?: string; reason: string }>
  // New packets dropped since the last such event. `connections` counts
  // connection attempts over the rate limit.
  | Event<'net.dropped', { udp: number; icmp: number; ipv6: number; connections: number; other: number }>
  // The host took the machine's network away.
  | Event<'net.down', { reason: string }>;

export type ExecEvent =
  | Event<'exec.started', { exec: string; cmd: string[] }>
  | Event<'exec.stdout' | 'exec.stderr', { exec: string; data: string }>
  | Event<'exec.error', { exec: string; message: string }>
  | Event<'exec.exited', { exec: string; code: number; stdoutTruncated: boolean; stderrTruncated: boolean }>
  | Event<'exec.timedout', { exec: string; timeoutMs: number }>
  | Event<'exec.failed', { exec: string; reason: string }>;

/** Every event type this client knows. Unknown types from a newer host are skipped. */
export type SandpiperEvent = MachineEvent | ExecEvent;
export type MachineDestroyedEvent = Extract<MachineEvent, { type: 'machine.destroyed' }>;
export type ExecStreamEvent = ExecEvent | MachineDestroyedEvent;
/** The terminal events that mean the command did not complete. */
export type ExecFailureEvent = Extract<ExecEvent, { type: 'exec.failed' }> | MachineDestroyedEvent;
