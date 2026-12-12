import { withModule } from '@c2pig/lab-runtime';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { OpaDecision } from '../../src/contracts/devsecopsContract.ts';

interface OpaExports {
  opa_eval: (reserved: number, entrypoint: number, data: number, input: number, inputLen: number, heapPtr: number, format: number) => number;
  opa_malloc: (size: number) => number;
  opa_json_parse: (addr: number, len: number) => number;
  opa_json_dump: (addr: number) => number;
  opa_heap_ptr_get: () => number;
  opa_heap_ptr_set: (ptr: number) => void;
  builtins: () => number;
  entrypoints: () => number;
}

function resolveWasmPath(): string {
  const candidates = [
    resolve(process.cwd(), 'policies/admission.wasm'),
    resolve(dirname(fileURLToPath(import.meta.url)), '../../policies/admission.wasm')
  ];
  for (const c of candidates) if (existsSync(c)) return c;
  throw new Error(`OPA_WASM_NOT_FOUND: Checked ${candidates.join(', ')}`);
}

function readCString(memory: WebAssembly.Memory, addr: number): string {
  const buf = new Uint8Array(memory.buffer);
  let end = addr;
  while (end < buf.length && buf[end] !== 0) end++;
  return new TextDecoder().decode(buf.subarray(addr, end));
}

function writeString(memory: WebAssembly.Memory, exp: OpaExports, str: string): { addr: number; len: number } {
  const enc = new TextEncoder().encode(str);
  const addr = exp.opa_malloc(enc.length);
  new Uint8Array(memory.buffer).set(enc, addr);
  return { addr, len: enc.length };
}

class LoadedPolicy {
  private readonly baseHeap: number;
  private readonly dataAddr: number;
  private readonly entrypointId: number;
  private readonly memory: WebAssembly.Memory;
  private readonly exp: OpaExports;
  readonly sha256: string;

  constructor(memory: WebAssembly.Memory, exp: OpaExports, sha256: string) {
    this.memory = memory;
    this.exp = exp;
    this.sha256 = sha256;
    const empty = writeString(memory, exp, '{}');
    this.dataAddr = exp.opa_json_parse(empty.addr, empty.len);
    this.baseHeap = exp.opa_heap_ptr_get();
    const eps = JSON.parse(readCString(memory, exp.opa_json_dump(exp.entrypoints()))) as Record<string, number>;
    this.entrypointId = eps['zerotrust/supplychain/decision'] ?? 0;
  }

  evaluate(input: unknown): OpaDecision {
    const t0 = performance.now();
    this.exp.opa_heap_ptr_set(this.baseHeap);
    const { addr, len } = writeString(this.memory, this.exp, JSON.stringify(input));
    const resultAddr = this.exp.opa_eval(0, this.entrypointId, this.dataAddr, addr, len, this.exp.opa_heap_ptr_get(), 0);
    const parsed = JSON.parse(readCString(this.memory, resultAddr)) as Array<{ result?: Partial<OpaDecision> & { outcome_code?: string } }>;
    const r = parsed[0]?.result;
    if (!r) throw new Error('OPA_WASM_EMPTY_RESULT');
    return {
      allow: Boolean(r.allow),
      http_status: Number(r.http_status ?? 500),
      outcome_code: (r.outcome_code ?? 'OPA_EVAL_ERROR') as OpaDecision['outcome_code'],
      violations: (Array.isArray(r.violations) ? r.violations : []) as OpaDecision['violations'],
      engine: 'opa-wasm',
      policy_sha256: this.sha256,
      evaluation_ms: Math.max(0.01, Number((performance.now() - t0).toFixed(2)))
    };
  }
}

async function load(): Promise<LoadedPolicy> {
  const bytes = readFileSync(resolveWasmPath());
  const d = await crypto.subtle.digest('SHA-256', bytes);
  const sha = `sha256:${Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('')}`;
  const memory = new WebAssembly.Memory({ initial: 5 });
  const holder: { exp?: OpaExports; builtinNames: Record<number, string> } = { builtinNames: {} };

  // Host-implemented OPA builtins used by admission.rego (everything else is native to the wasm module).
  const callBuiltin = (id: number, ...args: number[]): number => {
    const exp = holder.exp!;
    const name = holder.builtinNames[id];
    const vals = args.map((a) => JSON.parse(readCString(memory, exp.opa_json_dump(a))) as unknown);
    let out: unknown;
    if (name === 'regex.match') {
      out = new RegExp(String(vals[0])).test(String(vals[1]));
    } else {
      throw new Error(`UNSUPPORTED_OPA_BUILTIN_${name ?? id}`);
    }
    const s = writeString(memory, exp, JSON.stringify(out));
    return exp.opa_json_parse(s.addr, s.len);
  };

  const imports: WebAssembly.Imports = {
    env: {
      memory,
      opa_abort: (addr: number) => {
        throw new Error(`OPA_WASM_ABORT: ${readCString(memory, addr)}`);
      },
      opa_println: () => undefined,
      opa_builtin0: (id: number) => callBuiltin(id),
      opa_builtin1: (id: number, _ctx: number, a: number) => callBuiltin(id, a),
      opa_builtin2: (id: number, _ctx: number, a: number, b: number) => callBuiltin(id, a, b),
      opa_builtin3: (id: number, _ctx: number, a: number, b: number, c: number) => callBuiltin(id, a, b, c),
      opa_builtin4: (id: number, _ctx: number, a: number, b: number, c: number, d: number) => callBuiltin(id, a, b, c, d)
    }
  };
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  const exp = instance.exports as unknown as OpaExports;
  holder.exp = exp;
  const names = JSON.parse(readCString(memory, exp.opa_json_dump(exp.builtins()))) as Record<string, number>;
  for (const [n, id] of Object.entries(names)) holder.builtinNames[id] = n;
  return new LoadedPolicy(memory, exp, sha);
}

let cached: Promise<LoadedPolicy> | null = null;

async function evaluateAdmissionWasmInner(input: unknown): Promise<OpaDecision> {
  if (!cached) cached = load();
  return (await cached).evaluate(input);
}

/** Module-level span for the service map. */
export function evaluateAdmissionWasm(...args: Parameters<typeof evaluateAdmissionWasmInner>) {
  return withModule('policy', () => evaluateAdmissionWasmInner(...args));
}
