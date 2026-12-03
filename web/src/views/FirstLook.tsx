import { useMemo } from "react";
import { entropyOf, HIGH_ENTROPY } from "../engine/entropy";
import type { Indicator } from "../indicators";
import { ABSTENTION_LABEL, formatSourceName, matchStrength, STRENGTH_LABEL, type FunctionOriginKind } from "../familyOrigin";
import { apiHashName } from "../resolved";
import type { Analysis, StringOriginKind } from "../types";
import { packingLabel } from "../packing";
import { bytes as size } from "../workspace/labels";

type Image = NonNullable<Analysis["image"]>;

/** Toolchains that leave a recognizable string, section or header behind. Matches are hints from marks in the file, not proof. */
const TOOLCHAINS: { name: string; strings?: RegExp; sections?: RegExp }[] = [
  { name: "Go", strings: /^go1\.\d+|Go build ID|runtime\.gopanic/, sections: /^\.go\.buildinfo$|^\.gopclntab$/ },
  { name: "Rust", strings: /rustc version|\.cargo\/registry|rust_panic|core::panicking/, sections: /^\.rustc$/ },
  { name: "GCC", strings: /GCC: \(/ },
  { name: "Clang/LLVM", strings: /clang version|Apple clang/ },
  { name: "MinGW", strings: /Mingw-w64 runtime|MinGW/ },
  { name: "Microsoft Visual C++", strings: /Microsoft Visual C\+\+ Runtime|MSVCR\d+|VCRUNTIME\d+|api-ms-win-crt/ },
  { name: "PyInstaller", strings: /PyInstaller|_MEIPASS|pyi-runtime/ },
  { name: "Nuitka", strings: /Nuitka/ },
  { name: "Delphi", strings: /Borland|Embarcadero|SOFTWARE\\Borland\\Delphi/, sections: /^\.itext$/ },
  { name: "Nim", strings: /@m.*\.nim|nimMain/ },
  { name: "Zig", strings: /\bzig\b.*\bstd\b/ },
  { name: "AutoIt", strings: /AutoIt v3/ },
  { name: "Electron / Node", strings: /node_modules|electron\.asar/ },
];

export function guessToolchains(a: Analysis, image: Image): string[] {
  const found = new Set<string>();
  if (a.arch === "cil" || image.arch === "cil") found.add(".NET");
  const texts = a.strings.slice(0, 20000).map((s) => s.s);
  for (const t of TOOLCHAINS) {
    if (t.sections && image.sections.some((s) => t.sections!.test(s.name))) found.add(t.name);
    else if (t.strings && texts.some((s) => t.strings!.test(s))) found.add(t.name);
  }
  return [...found];
}

/** What each kind of string says about the file, in words a reader needs no registry or networking background for. */
const STRING_GROUPS: { label: string; kinds: string[]; note: string }[] = [
  { label: "Network", kinds: ["URLs", "IP addresses", "Domains", "Email addresses"], note: "Addresses written in the file. It may contact them, or just mention them." },
  { label: "Commands", kinds: ["Commands", "User agents"], note: "Command lines or HTTP identifiers the file contains." },
  { label: "Registry", kinds: ["Registry keys"], note: "Windows settings keys named in the file. Programs read them for system info or write them to keep settings or persist." },
  { label: "Files & objects", kinds: ["File paths", "Named objects"], note: "Paths and system object names the file refers to." },
];
const clip = (v: string, n = 56) => (v.length > n ? v.slice(0, n - 1) + "…" : v);

interface Item { label: string; value: React.ReactNode; tone?: "warn" | "ok"; go?: () => void; note?: string }

/** Where to start with an unknown file: what built it, whether it hides, what it does and what it talks to. */
const n = (v: number) => v.toLocaleString("en-US");
const fns = (v: number, word = "function") => `${n(v)} ${word}${v === 1 ? "" : "s"}`;

/**
 * Code origin when no family matched, or why there is none. A family match is the banner above the
 * page instead, so this row stays quiet: it says where to start and nothing more.
 */
function originRow(a: Analysis, onOrigin?: (kind: FunctionOriginKind) => void, onStrings?: (kind: StringOriginKind | null, query?: string) => void, onPacks?: () => void): Item[] {
  if (a.shellcode) return [];
  const r = a.family;
  if (!r) {
    if (!a.familyError && !(a.done && onPacks)) return [];
    return [{ label: "Code origin", value: a.familyError ? `Not checked: ${a.familyError}` : "Not checked: no fingerprint pack loaded", go: onPacks }];
  }
  // Libraries and look-alike families, as rows: a tooltip would be out of reach on a touch screen.
  const libs = r.trusted_sources.length > 0 ? [{
    label: "Libraries",
    value: <>{r.trusted_sources.slice(0, 4).map((s) => formatSourceName(s.source)).join(", ")}{r.trusted_sources.length > 4 && <small> +{r.trusted_sources.length - 4} more</small>}<small> · {fns(r.trusted_functions)}</small></>,
    go: () => onOrigin?.("trusted"),
  }] : [];
  const matchedFamily = r.verdict?.status === "matched" ? r.verdict.family : undefined;
  // Why the calibrated verdict named no family, said once, in the row that would otherwise hold it.
  // "No candidates" is what "No known family" already says, so only a close call earns a note.
  const abstained = r.verdict?.status === "abstained" && r.verdict.reason !== "no_candidates" ?`no confident match: ${ABSTENTION_LABEL[r.verdict.reason].toLowerCase()}` : undefined;
  if (r.families.length) {
    // Without a calibrated verdict the banner holds the top match; with one, it holds the verdict's family.
    const others = r.verdict
      ? r.families.filter((f) => f.family !== matchedFamily).slice(0, 3)
      : r.families.slice(1, 4);
    return [
      ...(others.length ? [{
        label: abstained ? "Code resembles" : "Also resembles",
        value: <>{others.map((f, i) => <span key={f.family}>{i > 0 && ", "}<code>{f.family}</code></span>)}<small> · {abstained ?? `${STRENGTH_LABEL[matchStrength(others[0])].toLowerCase()} at best`}</small></>,
        go: () => onOrigin?.("malware"),
      }] : []),
      ...libs,
    ];
  }
  const total = a.order.length || r.total_functions;
  const small = Math.max(0, total - r.eligible_functions);
  const parts = [r.trusted_functions > 0 && `${n(r.trusted_functions)} library`, r.shared_malware_functions > 0 && `${n(r.shared_malware_functions)} common malware`, small > 0 && `${n(small)} too small to check`].filter(Boolean);
  // A strings-only verdict is in the banner above, so this row only speaks for the code.
  const noFamily = matchedFamily ? "No code family" : "No known family";
  const out: Item[] = [{
    label: "Code origin",
    value: r.eligible_functions === 0 ? <>{noFamily}<small> · {abstained ?? "no function large enough to check"}</small></>
      : r.unique_functions > 0 ? <>{noFamily} · <b>{fns(r.unique_functions, "unique function")}</b> to reverse first{parts.length > 0 && <small> · {parts.join(", ")}</small>}</>
      : <>{noFamily} · every checked function is already known{parts.length > 0 && <small> · {parts.join(", ")}</small>}</>,
    go: r.eligible_functions > 0 ? () => onOrigin?.(r.unique_functions > 0 ? "unique" : "trusted") : onPacks,
  }];
  out.push(...libs);
  const hint = r.strings?.string_only_hint;
  if (hint && hint.family !== matchedFamily) out.push({
    label: "String hint",
    tone: "warn",
    value: <><code>{hint.family}</code> · {n(hint.exclusive_strings)} exclusive string{hint.exclusive_strings === 1 ? "" : "s"}<small> · code attribution abstained</small></>,
    go: onStrings && (() => onStrings("malware", hint.family)),
  });
  return out;
}

export function FirstLook({ a, image, indicators, caps, onPick, onFile, onImports, onIndicators, onCaps, onOrigin, onStrings, onPacks }: {
  a: Analysis; image: Image; indicators: Indicator[]; caps: number;
  onPick: (va: number) => void; onFile: () => void; onImports: () => void; onIndicators: () => void; onCaps: () => void;
  onOrigin?: (kind: FunctionOriginKind) => void; onStrings?: (kind: StringOriginKind | null, query?: string) => void; onPacks?: () => void;
}) {
  const items = useMemo(() => {
    const out: Item[] = originRow(a, onOrigin, onStrings, onPacks);
    const d = image.details;
    const toolchains = guessToolchains(a, image);
    const compiled = d?.facts.find((f) => f.label === "PDB path")?.value;
    out.push({ label: "Built with", value: toolchains.length ? toolchains.join(", ") : "No toolchain marks found" });
    if (compiled) out.push({ label: "Debug path", value: <code title={compiled}>{compiled}</code> });
    const whole = entropyOf(image.bytes, 0, image.bytes.length, 1 << 18);
    if (a.packed) out.push({
      label: "Packing",
      tone: a.packed.kind && a.packed.kind !== "packed_in_place" ? undefined : "warn",
      value: packingLabel(a.packed),
      go: onFile,
    });
    // No packer, but a file this dense still deserves a pointer to what Findings says about it.
    else out.push({ label: "Packing", tone: whole >= HIGH_ENTROPY ? undefined : "ok", value: whole >= HIGH_ENTROPY
      ? `No signs · file entropy ${whole.toFixed(1)} (high; see Findings)`
      : `No signs · file entropy ${whole.toFixed(1)}` });
    // APIs looked up by hash at run time: an import table the file chose to hide.
    const hashed = a.resolved_api_hashes ?? [];
    if (hashed.length) {
      const names = [...new Set(hashed.map(apiHashName))];
      out.push({ label: "Hidden imports", tone: "warn", value: <><code title={names[0]}>{clip(names[0])}</code>{names.length > 1 && <small> +{names.length - 1} more</small>}<small> · resolved by hash</small></>, go: onImports });
    }
    const wx = image.sections.filter((s) => s.perms.includes("w") && s.perms.includes("x"));
    if (wx.length) out.push({ label: "Memory", tone: "warn", value: `${wx.map((s) => s.name || "unnamed").join(", ")} writable and executable`, go: () => onPick(wx[0].va) });
    if (d?.signatures.length) out.push({ label: "Signature", tone: d.signatures.some((s) => s.digestMatches === false) ? "warn" : undefined, value: d.signatures.some((s) => s.digestMatches === false) ? "Digest does not match the file" : `${d.signatures[0].kind}${d.signatures[0].digestMatches ? ", digest matches" : ""}`, go: onFile });
    else if (d) out.push({ label: "Signature", value: "Not signed" });
    if (d?.overlay && d.overlay.size > 1024) out.push({ label: "Appended data", tone: d.overlay.entropy >= HIGH_ENTROPY ? "warn" : undefined, value: `${size(d.overlay.size)} after the image${d.overlay.kind ? ` (${d.overlay.kind})` : ""}`, go: onFile });
    const embedded = d?.resources.filter((r) => r.detected === "PE" || r.detected === "ELF" || r.detected === "Mach-O") ?? [];
    if (embedded.length) out.push({ label: "Embedded files", tone: "warn", value: `${embedded.length} executable${embedded.length === 1 ? "" : "s"} in resources`, go: onFile });
    if (a.capa) {
      const tactics = new Map<string, number>();
      for (const r of a.capa.rules) if (!r.lib) for (const t of new Set(r.attack.map((x) => x.tactic))) tactics.set(t, (tactics.get(t) ?? 0) + 1);
      const top = [...tactics].sort((x, y) => y[1] - x[1]).slice(0, 4);
      if (top.length) out.push({ label: "Behaviours", value: top.map(([t, n]) => `${t.toLowerCase()} (${n})`).join(", "), go: onCaps });
      else if (caps) out.push({ label: "Behaviours", value: `${caps} capabilities`, go: onCaps });
    }
    for (const g of STRING_GROUPS) {
      const values = indicators.filter((x) => g.kinds.includes(x.kind)).map((x) => x.value);
      if (!values.length) continue;
      out.push({ label: g.label, note: g.note, value: <><code title={values[0]}>{clip(values[0])}</code>{values.length > 1 && <small> +{values.length - 1} more</small>}</>, go: onIndicators });
    }
    return out;
  }, [a, image, indicators, caps]);

  return (
    <section className="ov-card first-look">
      <header><h2>First look</h2><span>from marks in the file, not verdicts</span></header>
      <dl>
        {items.map((it) => (
          <div key={it.label} className={"fl-row" + (it.tone ? " " + it.tone : "")}>
            <dt>{it.label}</dt>
            <dd>{it.go ? <button onClick={it.go}>{it.value}</button> : it.value}{it.note && <small className="fl-note">{it.note}</small>}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
