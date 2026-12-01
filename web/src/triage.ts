import withoutCapa from "../../binfera/src/triage/linear-without-capa.json";
import withCapa from "../../binfera/src/triage/linear-with-capa.json";
import capaPolicy from "../../binfera/src/triage/capa_feature_policy.json";
import { scorer, type TriageModel } from "./triage-model";
import type { CapaRule } from "./types";

export interface TriageFunction {
  address: number;
  calls: readonly number[];
}

/** Serialized by Rust from the native recovery's model inputs and exact instruction starts. */
export interface TriageProfile {
  features: number[];
  sites: [number, string][];
  library?: boolean;
}

export interface Contribution {
  feature: string;
  label: string;
  value: number;
  contribution: number;
}

export interface TriageScore {
  score: number;
  reasons: Contribution[];
}

const preCapa = scorer(withoutCapa as TriageModel);
const postCapa = scorer(withCapa as TriageModel);
const labels: Record<string, string> = {
  indirect_calls: "indirect calls",
  immediates: "immediate operands",
  magic_crypto: "crypto constants or instructions",
  peb_access: "PEB access",
  untrusted_strings: "untrusted strings",
  api_crypto: "crypto APIs",
  api_network: "network APIs",
  api_process: "process APIs",
  api_persistence: "persistence APIs",
  api_filesystem: "filesystem APIs",
  api_loader: "runtime loader",
  entry_reachable: "reachable from entry",
  back_edges: "back edges",
  instructions: "size",
  blocks: "size",
  conditional_ratio: "branching",
  bitwise_crypto_ratio: "bitwise arithmetic",
  arithmetic_ratio: "arithmetic",
  indirect_jumps: "indirect jumps",
  memory_ratio: "memory access",
  string_refs: "strings",
  high_entropy_strings: "high-entropy strings",
  import_refs: "imported APIs",
  api_anti_debug: "anti-debugging APIs",
  callers: "callers",
  callees: "calls",
  call_depth: "call depth",
  leaf: "leaf function",
};

export function triageScore(features: ArrayLike<number>, withCapabilities: boolean): TriageScore {
  const reasons: Contribution[] = [];
  const score = (withCapabilities ? postCapa : preCapa)(features, (feature, value, contribution) => {
    const index = reasons.findIndex((r) => contribution > r.contribution);
    if (index < 0 && reasons.length === 3) return;
    const label = feature === "capa_rules" ? `${value} ${value === 1 ? "capability" : "capabilities"}` : labels[feature] ?? feature;
    reasons.splice(index < 0 ? reasons.length : index, 0, { feature, label, value, contribution });
    if (reasons.length > 3) reasons.pop();
  });
  return { score, reasons };
}

function capabilitySites(rules: readonly CapaRule[]): Map<number, number[]> {
  const sites = new Map<number, number[]>();
  rules.forEach((rule, id) => {
    if (rule.lib || rule.subscope || rule.scope === "file" || rule.staticScope === false
      || rule.namespace === capaPolicy.excluded_namespace
      || rule.namespace?.startsWith(`${capaPolicy.excluded_namespace}/`)
      || capaPolicy.excluded_rules.includes(rule.name)) return;
    for (const address of rule.addresses) {
      const at = sites.get(address);
      if (at) at.push(id);
      else sites.set(address, [id]);
    }
  });
  return sites;
}

export function importance(profiles: ReadonlyMap<number, TriageProfile>, rules?: readonly CapaRule[]): Map<number, TriageScore> {
  const sites = rules && capabilitySites(rules);
  const addresses = sites && [...sites.keys()].sort((a, b) => a - b);
  const scores = new Map<number, TriageScore>();
  for (const [address, profile] of profiles) {
    if (!sites || !addresses) {
      scores.set(address, triageScore(profile.features, false));
      continue;
    }
    const matches = new Set(sites.get(address));
    for (const [start, deltas] of profile.sites) {
      let lo = 0, hi = addresses.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (addresses[mid] < start) lo = mid + 1;
        else hi = mid;
      }
      if (lo === addresses.length || addresses[lo] > start + 15 * deltas.length) continue;
      let at = start;
      for (let i = 0; lo < addresses.length && i <= deltas.length; i++) {
        while (lo < addresses.length && addresses[lo] < at) lo++;
        if (addresses[lo] === at) {
          for (const id of sites.get(at)!) matches.add(id);
          lo++;
        }
        if (i === deltas.length) break;
        const digit = deltas.charCodeAt(i);
        at += digit < 97 ? digit - 48 : digit - 87;
      }
    }
    scores.set(address, triageScore([...profile.features, matches.size], true));
  }
  return scores;
}

export function compareImportance(scores: ReadonlyMap<number, TriageScore>, a: number, b: number): number {
  return ((scores.get(b)?.score ?? -Infinity) - (scores.get(a)?.score ?? -Infinity)) || a - b;
}

/** Call-graph depth, leaves first, so callees are named before their callers. Calls into a cycle count as depth 0. */
export function callDepths(functions: readonly TriageFunction[]): Map<number, number> {
  const known = new Map(functions.map((f) => [f.address, f]));
  const memo = new Map<number, number>();
  const active = new Set<number>();
  // Iterative post-order walk: a deep call chain must not overflow the stack.
  for (const root of functions) {
    if (memo.has(root.address)) continue;
    const stack: { address: number; next: number; depth: number }[] = [{ address: root.address, next: 0, depth: 0 }];
    active.add(root.address);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const calls = known.get(top.address)!.calls;
      if (top.next < calls.length) {
        const callee = calls[top.next++];
        if (!known.has(callee)) continue;
        const done = memo.get(callee);
        if (done !== undefined) top.depth = Math.max(top.depth, 1 + done);
        else if (!active.has(callee)) { active.add(callee); stack.push({ address: callee, next: 0, depth: 0 }); }
        continue;
      }
      stack.pop();
      active.delete(top.address);
      memo.set(top.address, top.depth);
      const parent = stack[stack.length - 1];
      if (parent) parent.depth = Math.max(parent.depth, 1 + top.depth);
    }
  }
  return memo;
}

export interface Progress {
  total: number;
  /** Functions the analyst opened. */
  examined: number;
  /** Functions with a name, comment or variable name of the analyst's own. */
  documented: number;
}

/** Library functions are not the analyst's to read; progress counts the rest. */
export function progress(order: readonly number[], library: ReadonlySet<number>, examined: (ad: number) => boolean, documented: (ad: number) => boolean): Progress {
  let total = 0, e = 0, d = 0;
  for (const ad of order) {
    if (library.has(ad)) continue;
    total++;
    if (examined(ad)) e++;
    if (documented(ad)) d++;
  }
  return { total, examined: e, documented: d };
}

export type FnSort = "address" | "importance" | "bottom_up" | "caps" | "name";

/** Calls come from the references pass once it has settled, else from recovery. */
export function triageFunctions(
  a: { order: readonly number[]; functions: ReadonlyMap<number, { calls?: number[] }> },
  callees: ReadonlyMap<number, readonly number[]>,
): TriageFunction[] {
  return a.order.map((address) => ({ address, calls: callees.get(address) ?? a.functions.get(address)?.calls ?? [] }));
}
