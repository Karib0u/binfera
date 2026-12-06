import type { DemoSample } from "./demos";
import type { ImageInfo } from "./engine/image";
import type { RawCodeOptions } from "./engine/engine.worker";
import type { ShellcodeEncoding } from "./engine/shellcode";

export type Arch = "x86" | "x64" | "aarch64" | "arm" | "mips" | "mipsel" | "cil" | null;
export type AsmRow = [number, string, string];

export interface ResolvedApiHash {
  variant: string;
  xor_key: number | null;
  module: string;
  name: string;
  module_alternatives: string[];
  address: number;
  site_rva: number;
  function: number;
  value: string;
  reference_address: number | null;
  resolver_call: number | null;
  indirect_call_target: number | null;
  indirect_call_site: number | null;
}

export interface DecompiledFunction {
  address: number;
  name?: string | null;
  text?: string;
  resolved_api_hashes?: ResolvedApiHash[];
  /** Gaps only; each one makes the output incomplete. */
  warnings?: string[];
  /** Informational (modeled effects, inferred types); not shown in the banner. */
  notes?: string[];
  incomplete?: boolean;
  unknown_callees?: boolean;
  error?: string;
  retry_pending?: boolean;
  /** Instruction listing: [address, hex bytes, text]. */
  asm?: [number, string, string][];
  /** Recovery graph and references, independent of printed code and architecture syntax. */
  cfg?: FunctionGraph;
  calls?: number[];
  data_refs?: { from: number; to: number }[];
  /** Exception funclets that belong to this function's body. */
  labels?: Record<string, string>;
  /** Per line of `text`: instruction addresses of the operations printed on it. Empty when unknown. */
  lines?: number[][];
  /** Stack symbols by offset, from the decompiler. */
  frame?: StackSlot[];
  /** The named parameters of each call, and where the caller puts each argument. */
  call_args?: CallArgument[];
  /** x86 calls with a known stack effect: the call and the bytes its callee pops besides the return address. */
  call_pops?: [number, number][];
  /** The data symbols the text names, with the type class the decompiler gave each. */
  globals?: GlobalSymbol[];
}

export interface CallArgument {
  /** The call instruction. */
  call: number;
  index: number;
  name: string;
  type: string;
  /** The register holding the argument, as the decompiler names it (`RCX`, `R8D`, `x0`). */
  register?: string;
  /** From the stack pointer at the call instruction, for an argument on the stack. */
  stack?: number;
}

export interface GlobalSymbol {
  name: string;
  address: number;
  size: number;
  kind: "float" | "signed" | "unsigned" | "bool" | "pointer" | "unknown";
}

export interface StackSlot {
  name: string;
  /** The register holding a parameter passed in one; `offset` means nothing then. */
  register?: string;
  /** From the stack pointer at entry. */
  offset: number;
  size: number;
  type: string;
  parameter: boolean;
  /** Instruction addresses. */
  reads: number[];
  writes: number[];
  references: number[];
}

export interface FunctionGraph {
  blocks: { address: number; instructions: number[] }[];
  edges: { from: number; to: number; kind: "true" | "false" | "jump" }[];
}

export type PackingKind = "packed_in_place" | "stager_embedded" | "bundler_installer";

export interface Packing {
  /** Older engine output implies in-place packing. */
  kind?: PackingKind;
  packer: string | null;
  location?: string;
  evidence: string[];
}

export interface CapaRule {
  name: string;
  namespace: string | null;
  scope: string;
  /** Generated subscopes and rules without a static scope do not count toward triage. */
  subscope?: boolean;
  staticScope?: boolean;
  lib: boolean;
  attack: { id: string; tactic: string; technique: string; subtechnique: string }[];
  mbc: { id: string; objective: string; behavior: string; method: string }[];
  description: string;
  count: number;
  addresses: number[];
  /** Addresses of matched features, keyed by the rule match address. */
  evidence: ReadonlyMap<number, readonly number[]>;
}

export interface CapaResult {
  sample: { md5: string; sha256: string };
  format: string;
  arch: string;
  os: string;
  baseAddress: number | null;
  rules: CapaRule[];
  /** Entry points the signature matcher (FLIRT, Function ID) identified as library code. */
  library: number[];
}

export interface StringEntry {
  a: number;
  s: string;
  /** UTF-16 rather than ASCII. */
  w: boolean;
  /** Built on the stack by the code at `a`, rather than stored in the file. */
  stack?: StackOrigin;
}

/** Where a stack string's bytes come from; spans are `[start, end)`. */
export interface StackOrigin {
  /** `stack_xmm_xor`: at least one piece was decoded with an SSE XOR. */
  kind: "stack" | "stack_xmm_xor";
  /** The function start the scanner saw before the writes. */
  fn?: number;
  pieces: { code: [number, number]; data?: [number, number]; xorKey?: number }[];
}

export type FamilyMatchKind = "exact_content" | "exact_shape" | { fuzzy_band: { bands: number } };

export interface FamilyMatchedFunction {
  address: number;
  instructions: number;
  kind: FamilyMatchKind;
  exclusivity: number;
  sample_count: number;
  contribution: number;
  /** The layered pack that contributed this match (BXFAM003 engines). */
  pack_name?: string;
}

export interface FamilyMatch {
  family: string;
  score: number;
  exclusive_functions: number;
  exact_content_hits: number;
  exact_shape_hits: number;
  fuzzy_hits: number;
  matched_instructions: number;
  coverage: number;
  functions: FamilyMatchedFunction[];
}

export interface TrustedSourceHit {
  source: string;
  functions: number;
  instructions: number;
  addresses: number[];
}

export interface CodeBreakdown {
  trusted_pct: number;
  malware_pct: number;
  shared_pct: number;
  unique_pct: number;
}

/** A Trusted function's symbol name, from a BXFAM003 pack. */
export interface TrustedSymbolHit {
  address: number;
  trusted_symbol: string;
  source?: string;
  pack_name?: string;
}

export type StringOriginKind = "malware" | "shared" | "unique" | "trusted";

export interface StringMatch {
  /** Normalized value (whitespace collapsed), at most 200 characters. */
  value: string;
  hash: string;
  kind: StringOriginKind;
  families?: string[];
  encoding: "ascii" | "utf16le";
  offset: number;
}

export interface StringFamilyHit {
  family: string;
  exclusive_strings: number;
  shared_strings: number;
  corroborates_code: boolean;
}

/** String Reuse attribution and candidate evidence. */
export interface StringOriginReport {
  total_strings: number;
  trusted_strings: number;
  malware_strings: number;
  shared_strings: number;
  unique_strings: number;
  breakdown: CodeBreakdown;
  families: StringFamilyHit[];
  /** Malware and Shared strings first, then Trusted; Unique strings are only counted. */
  entries: StringMatch[];
  entries_truncated: boolean;
  /** Heuristic lead when code attribution abstained. The calibrated decision is in verdict. */
  string_only_hint?: { family: string; exclusive_strings: number };
}

/** A pack in the active layer stack, base first. */
export interface FamilyPackInfo {
  name: string;
  /** Bytes, when known. */
  size?: number;
  /** "BXFAM002" or "BXFAM003", read from the pack header. */
  format?: string;
  role: "base" | "overlay";
}

export type EvidenceBasis = "code_and_strings" | "code_only" | "strings_only";
export type AbstentionReason = "no_candidates" | "below_threshold" | "ambiguous_tie";
export type FamilyVerdict =
  | { status: "matched"; family: string; confidence: number; evidence_basis: EvidenceBasis; reasons: string[] }
  | { status: "abstained"; reason: AbstentionReason };

export interface FamilyReport {
  total_functions: number;
  eligible_functions: number;
  trusted_functions: number;
  shared_malware_functions: number;
  family_matched_functions: number;
  unique_functions: number;
  breakdown: CodeBreakdown;
  trusted_sources: TrustedSourceHit[];
  shared_addresses: number[];
  unique_addresses: number[];
  families: FamilyMatch[];
  /** BXFAM003: names for Trusted functions. */
  trusted_symbols?: TrustedSymbolHit[];
  /** BXFAM003: String Reuse evidence, absent with BXFAM002 packs. */
  strings?: StringOriginReport;
  /** Calibrated decision when the pack set and query support evidence fusion. */
  verdict?: FamilyVerdict;
}

export interface Analysis {
  shellcode?: RawCodeOptions & { guessed: boolean; ambiguous: boolean; evidence: string[]; osDetected: boolean; encoding: ShellcodeEncoding; inputSize: number };
  fileWarnings?: string[];
  strings: StringEntry[];
  /** Number found before the address-ordered display limit. */
  stringsTotal: number;
  /** Strings the code builds on the stack; `a` is the first instruction that writes one. */
  stackStrings?: StringEntry[];
  /** Raw bytes, sections, imports and exports; null until the file is read. */
  image: ImageInfo | null;
  /** Program entry point, when known. */
  entry: number | null;
  fileName: string;
  /** The packed demo this file is, shown by name instead of its SHA-256 file name. */
  demo?: DemoSample;
  size: number;
  /** Signs the file is packed, from the decompiler's first record; null when there are none. */
  packed: Packing | null;
  /** Named by the decompiler's first record; the listing's syntax depends on it. */
  arch: Arch;
  /** Sorted function entry points, known once recovery finishes. */
  order: number[];
  triageProfiles?: ReadonlyMap<number, import("./triage").TriageProfile>;
  functions: Map<number, DecompiledFunction>;
  names: Map<number, string>;
  /** Globals the program fills with `GetProcAddress` and a literal name, by address: the API each holds. Shown like imports. */
  resolved?: Map<number, string>;
  resolved_api_hashes?: ResolvedApiHash[];
  /** Retry one browser function with longer limits, retaining its listing and references. */
  retryFunction?: (address: number) => Promise<void>;
  /**
   * Runs one isolated emulation request (JSON, see engine/emulate.ts) of the function at `address`,
   * or of its call sites when `callSites` is set, and returns the engine's JSON. Imports are stubs.
   */
  emulate?: (address: number, request: string, callSites: number | undefined, signal: AbortSignal) => Promise<string>;
  capa: CapaResult | null;
  capaError: string | null;
  /** Offline family and trusted-software code-origin breakdown (BXFAM002/BXFAM003 pack match). */
  family: FamilyReport | null;
  familyError: string | null;
  familyPackName?: string;
  /** The packs the last match used, base first. */
  familyPacks?: FamilyPackInfo[];
  /** Layer one more pack over the active ones and re-run matching (browser: the picked file; desktop: a dialog). */
  addFamilyOverlay?: (file?: File) => Promise<void>;
  /** Remove the overlay at this index (among overlays only) and re-run matching. */
  removeFamilyOverlay?: (index: number) => Promise<void>;
  /** Select a local pack using the desktop file dialog and re-run matching. */
  pickFamilyPack?: () => Promise<void>;
  /** Load a local browser pack in memory and re-run matching. */
  runFamilyPack?: (file: File) => Promise<void>;
  decompileError: string | null;
  /** Set when the decompiler refused the file as too large for the browser's memory: nothing is shown. */
  tooLarge: string | null;
  /** Set when only the capability analysis refused it (its limit is lower); functions still show. */
  capaTooLarge: string | null;
  /** Set while the engine, signatures and rules are downloading; null otherwise. */
  loading: { label: string; fraction: number | null; stage?: "engine" | "data" } | null;
  /** True once every download is done and the engine can run: the analysis proper has started. */
  ready?: boolean;
  /** Each listed function's size in instructions, from the decompiler's inventory. */
  weights?: ReadonlyMap<number, number>;
  /** How many decompiler workers share the functions. */
  shards?: number;
  /** Per decompiler worker: the instructions it was dealt and those it has decompiled. */
  shardWork?: { planned: number; done: number }[];
  /** The engine's own reports: where recovery is before functions are listed, and capabilities' phase. */
  engineProgress?: { recovery?: string; capa?: { phase: string; done: number; total: number } };
  /** True while code-origin matching runs; it only runs when there are packs to match. */
  familyRunning?: boolean;
  settled: boolean;
  done: boolean;
}
