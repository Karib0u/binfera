import type { Analysis } from "../types";
import { packingAffectsCode, packingSentence } from "../packing";

/**
 * The Capabilities section before matching ends. Progress itself is in the toolbar (the header on
 * mobile), so this only says what will appear here.
 */
export function CapabilitiesPending() {
  return (
    <div className="view caps-pending">
      <h2 className="caps-title">Capabilities</h2>
      <p className="fine">They appear here when rule matching finishes.</p>
    </div>
  );
}

/** The engine's refusal of a file with more code than a browser worker's memory can hold. */
export function TooLarge({ message, whole }: { message: string; whole: boolean }) {
  const limit = /after (\d+) instructions/.exec(message)?.[1];
  return (
    <div className="notice error">
      This file has too much code {whole ? "to analyze" : "for capability analysis"} in the browser{limit ? `: code recovery stopped at ${Number(limit).toLocaleString("en-US")} instructions, the limit for its 4 GB of memory` : ""}.
      {whole ? "" : " The decompiled functions are still listed."} Run the binfera command-line tool on it instead; it has no limit by default.
    </div>
  );
}

/**
 * `aboveCode` keeps the banner off function views unless the packing changes what the code means.
 * `inFindings`: the overview's Findings already leads with the packing, so only the file warnings remain here.
 */
export function PackedNotice({ a, aboveCode = false, inFindings = false }: { a: Analysis; aboveCode?: boolean; inFindings?: boolean }) {
  if (!a.packed || inFindings || (aboveCode && !packingAffectsCode(a.packed))) return a.fileWarnings?.length ? (
    <details className="warn"><summary>File analysis warnings</summary>
      <ul>{a.fileWarnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul>
    </details>
  ) : null;
  return (
    <details className={"warn packed" + (packingAffectsCode(a.packed) ? "" : " quiet")}>
      <summary>{packingSentence(a.packed)}</summary>
      <ul>{a.packed.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
      {!!a.fileWarnings?.length && <ul>{a.fileWarnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul>}
    </details>
  );
}
