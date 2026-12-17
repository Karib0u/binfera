import type { Analysis } from "../types";
import { bytes, hex } from "../workspace/labels";
import { packingFinding } from "../packing";

export function FindingsCard({ a, onPick, onDetails, compact = false }: { a: Analysis; onPick: (va: number) => void; onDetails: () => void; compact?: boolean }) {
  if (!a.image) return null;
  // The packing verdict leads: it says what the file is. Header anomalies follow, warnings first, each with where to look.
  // Dense data in .rsrc is one resource: point the verdict at the largest dense one, and drop that resource's
  // own entropy anomaly, which says the same thing.
  const packing = a.packed ? packingFinding(a.packed) : null;
  const payload = a.packed?.kind === "stager_embedded" && a.packed.location === ".rsrc"
    ? (a.image.details?.resources ?? []).filter((r) => (r.entropy ?? 0) >= 7.2).sort((x, y) => y.size - x.size)[0]
    : undefined;
  const lead = packing ? [{
    text: packing.text, severity: (packing.warn ? "warn" : "info") as "warn" | "info", va: payload?.va,
    detail: payload ? [`${payload.type}/${payload.name}`, payload.detected, bytes(payload.size)].filter(Boolean).join(" · ") : a.packed!.evidence[0],
  }] : [];
  const anomalies = [...(a.image.details?.anomalies ?? [])].filter((f) => payload === undefined || f.va !== payload.va)
    .sort((x, y) => Number(y.severity === "warn") - Number(x.severity === "warn"));
  const findings = [...lead, ...anomalies.map((f) => ({ ...f, detail: undefined as string | undefined }))];
  const warnings = findings.filter((f) => f.severity === "warn").length;
  // On a phone: one tappable line, nothing at all when the headers are clean.
  if (compact) return findings.length ? (
    <button className={"ov-alert" + (warnings ? " warn" : "")} onClick={onDetails}>
      <i aria-hidden /><span>{findings.length === 1 ? findings[0].text : warnings ? `${warnings} ${warnings === 1 ? "finding" : "findings"} to review` : `${findings.length} notes`}</span><b aria-hidden>›</b>
    </button>
  ) : null;
  return (
    <section className="ov-card">
      <header><h2>Findings</h2>{findings.length > 0 && <span className={warnings ? "ov-review" : ""}>{warnings ? `${warnings} to review` : `${findings.length} ${findings.length === 1 ? "note" : "notes"}`}</span>}</header>
      {findings.length ? <ul className="ov-findings">
        {findings.slice(0, 3).map((f, n) => <li key={n} className={"finding-" + f.severity}>
          <span className="ov-finding-kind" title={f.severity === "warn" ? "Review" : "Note"}><span className="sr-only">{f.severity === "warn" ? "Review: " : "Note: "}</span></span>
          {f.va !== undefined && a.image!.vaToOff(f.va) !== null
            ? <button onClick={() => onPick(f.va!)}>{f.text}{f.detail && <small>{f.detail}</small>}<code>{hex(f.va)}</code></button>
            : f.detail ? <button onClick={onDetails} title={f.detail}>{f.text}<small>{f.detail}</small></button> : <p>{f.text}</p>}
        </li>)}
      </ul> : <p className="ov-no-findings">{a.image.details ? "No header anomalies reported." : "No header findings available."}</p>}
      <button className="ov-card-link" onClick={onDetails}>{findings.length > 3 ? `View all ${findings.length} findings` : "View file details"}<span aria-hidden>›</span></button>
    </section>
  );
}
