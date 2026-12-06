import type { Indicator } from "../indicators";
import type { Analysis, StringEntry, StringMatch, StringOriginKind } from "../types";
import { stackOwner, stringKey } from "../engine/strings";
import { buildStringOriginIndex, ORIGIN_NAME, stringOriginBadge, stringOriginKey } from "../familyOrigin";
import { useNotes } from "../names";
import { compactCount, hex } from "../workspace/labels";
import { useState, useEffect, useMemo, useRef } from "react";
import { IndicatorGroups } from "./IndicatorGroups";
import { FunctionReferences } from "./FunctionReferences";
import { revealIn } from "../workspace/panels";
import Sheet from "../Sheet";

const PAGE = 300;
/** A string row's identity: address plus encoding, as the list keys rows. */
type StringEntryKey = string;

/** String origin filter state; the Workspace holds it so Code origin links (the banner, First look) can set it. */
export interface StringOriginFilter {
  kind: StringOriginKind | null; setKind: (k: StringOriginKind | null) => void;
  hideTrusted: boolean; setHideTrusted: (v: boolean) => void;
}

const ORIGIN_KINDS: StringOriginKind[] = ["malware", "unique", "shared", "trusted"];

export function StringsView({ a, indicators, onlyIndicators, setOnlyIndicators, refs, onGoto, query, setQuery, onHex, onBytes, onlyRefPref, setOnlyRef, mobile, onPeek, cursor, autoFocus = true, origin: originProp }: {
  cursor?: number | null; autoFocus?: boolean;
  /** Controlled String Reuse filter; the view keeps its own when absent. */
  origin?: StringOriginFilter;
  /** The strings that look like URLs, addresses, keys and so on; the toggle shows only these, by kind. */
  indicators: Indicator[]; onlyIndicators: boolean; setOnlyIndicators: (v: boolean) => void;
  onlyRefPref: boolean; setOnlyRef: (v: boolean) => void;
  /** Phone: compact rows that open on tap, with "View bytes" taking the place of the side-by-side hex. */
  mobile?: boolean; onPeek?: (va: number, len: number) => void;
  a: Analysis; refs: Map<number, number[]>; onGoto: (ad: number, target?: number) => void; query: string; setQuery: (q: string) => void;
  /** Open the string's bytes in the hex view: address, byte length. */
  onHex: (va: number, len: number) => void;
  /** Where the explicit "hex" actions go, when that differs from where a row click goes (a pane). */
  onBytes?: (va: number, len: number) => void;
}) {
  const [limit, setLimit] = useState(PAGE);
  const [open, setOpen] = useState<string | null>(null);
  const [originSheet, setOriginSheet] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const [ownKind, setOwnKind] = useState<StringOriginKind | null>(null);
  const [ownHide, setOwnHide] = useState(false);
  const [onlyStack, setOnlyStack] = useState(false);
  // Static strings, then those the code builds on the stack.
  const stack = a.stackStrings ?? [];
  const all = useMemo(() => stack.length ? [...a.strings, ...stack] : a.strings, [a.strings, stack]);
  const starts = useMemo(() => [...a.order].sort((x, y) => x - y), [a.order]);
  /** Static strings: the functions that reference them. Stack strings: the function that builds them. */
  const usersOf = (x: StringEntry) => {
    if (!x.stack) return refs.get(x.a);
    const fn = stackOwner(starts, x);
    return fn === undefined ? undefined : [fn];
  };
  const byteLen = (x: StringEntry) => (x.w ? x.s.length * 2 : x.s.length);
  const origin: StringOriginFilter = originProp ?? { kind: ownKind, setKind: setOwnKind, hideTrusted: ownHide, setHideTrusted: setOwnHide };
  // String Reuse classes, when the pack match carries string data (BXFAM003); null hides all of it.
  const originIndex = useMemo(() => buildStringOriginIndex(a.family), [a.family]);
  const originOf = useMemo(() => {
    const m = new Map<StringEntryKey, StringMatch | null>();
    if (!originIndex) return m;
    for (const x of all) m.set(stringKey(x), originIndex.get(stringOriginKey(x.s)) ?? null);
    return m;
  }, [originIndex, all]);
  const kindOf = (key: StringEntryKey): StringOriginKind => originOf.get(key)?.kind ?? "unique";
  const kindFilter = originIndex ? origin.kind : null;
  const hideTrusted = !!originIndex && origin.hideTrusted && kindFilter !== "trusted";
  // A sample whose code never names a string (Conti hides its text behind hashes and stack strings)
  // would show an empty list under the default filter, so it only applies when references exist.
  const onlyRef = onlyRefPref && refs.size > 0;
  useEffect(() => setLimit(PAGE), [query, onlyRef, kindFilter, hideTrusted, onlyStack]);
  const rows = useMemo(() => {
    const n = query.toLowerCase();
    return (onlyStack ? stack : all).filter((x) => {
      if (onlyRef && !x.stack && !refs.has(x.a)) return false;
      const key = stringKey(x);
      if (kindFilter && kindOf(key) !== kindFilter) return false;
      if (hideTrusted && kindOf(key) === "trusted") return false;
      return !n || x.s.toLowerCase().includes(n) || hex(x.a).includes(n) || !!originOf.get(key)?.families?.some((f) => f.toLowerCase().includes(n));
    });
  }, [all, stack, onlyStack, query, onlyRef, refs, kindFilter, hideTrusted, originOf]);
  const originCounts = useMemo(() => {
    const c: Record<StringOriginKind, number> = { malware: 0, shared: 0, unique: 0, trusted: 0 };
    if (originIndex) for (const x of all) c[kindOf(stringKey(x))]++;
    return c;
  }, [originIndex, originOf, all]);
  // Only malware evidence earns a badge; library strings are dimmed instead, and unique is the default.
  const badge = (key: StringEntryKey) => {
    const m = originOf.get(key);
    if (!m || (m.kind !== "malware" && m.kind !== "shared")) return null;
    const b = stringOriginBadge(m);
    return <span className={"tag str-origin str-origin-" + m.kind} title={b.title}>{b.text}</span>;
  };
  // String origin, from the packs' String Reuse data: one control, as in the function list.
  const originChoice = kindFilter ?? (hideTrusted ? "nolib" : "all");
  const originOptions: [string, string][] = originIndex ? [
    ["all", "Any origin"],
    ...(originCounts.trusted > 0 ? [["nolib", `Hide library (${originCounts.trusted})`] as [string, string]] : []),
    ...ORIGIN_KINDS.filter((k) => originCounts[k] > 0 || kindFilter === k).map((k): [string, string] => [k, `${ORIGIN_NAME[k]} (${originCounts[k]})`]),
  ] : [];
  const chooseOrigin = (v: string) => {
    if (v === "all" || v === "nolib") { origin.setKind(null); origin.setHideTrusted(v === "nolib"); return; }
    origin.setHideTrusted(false);
    origin.setKind(v as StringOriginKind);
  };
  const originLabel = originChoice === "all" ? "Origin" : originChoice === "nolib" ? "No library" : ORIGIN_NAME[originChoice as StringOriginKind];
  const originSelect = originIndex && !onlyIndicators && (mobile ? (
    <button type="button" className="chip-trigger" aria-pressed={originChoice !== "all"} aria-haspopup="dialog" onClick={() => setOriginSheet(true)}>
      {originLabel}
      <svg className="chip-caret" viewBox="0 0 12 12" aria-hidden><path d="M3 4.5 6 7.5 9 4.5" /></svg>
    </button>
  ) : (
    <label className={"chip-select" + (originChoice !== "all" ? " on" : "")} title="String origin from the loaded packs">
      <span className="sr-only">String origin</span>
      <select value={originChoice} onChange={(e) => chooseOrigin(e.target.value)}>
        {originOptions.map(([k, name]) => <option key={k} value={k}>{name}</option>)}
      </select>
    </label>
  ));
  const dim = (key: StringEntryKey) => (originOf.get(key)?.kind === "trusted" ? " str-lib" : "");
  useEffect(() => {
    const i = rows.findIndex((x) => cursor != null && cursor >= x.a && cursor < x.a + Math.max(1, byteLen(x)));
    if (i >= 0) setLimit((n) => Math.max(n, i + PAGE));
  }, [cursor, rows]);
  useEffect(() => { revealIn(box.current?.closest<HTMLElement>(".pane-data"), "[data-current]"); }, [cursor, limit]);
  const notes = useNotes();
  const fnName = (ad: number) => notes.label(ad, a.functions.get(ad)?.name);

  return (
    <div ref={box} className={"view" + (mobile ? " mstrings" : "")}>
      {!mobile && <h1>Strings</h1>}
      {!mobile && <p className="fine" style={{ marginTop: 4 }}>
        {onlyIndicators ? "Pattern matches in the strings, to check before relying on them. Values encoded or built at run time don't appear."
          : <>{a.strings.length} ASCII and UTF-16 strings{stack.length ? `, ${stack.length} built on the stack` : ""}{a.done ? "" : " · references appear once decompilation finishes"}</>}
      </p>}
      {a.stringsTotal > a.strings.length && <p className="fine">Showing the first {a.strings.length.toLocaleString("en-US")} of {a.stringsTotal.toLocaleString("en-US")} strings, by address</p>}
      <div className="tools flat">
        <div className="tool-row">
          <input placeholder="Search strings" value={query} onChange={(e) => setQuery(e.target.value)} autoFocus={autoFocus && !mobile && matchMedia("(pointer: fine)").matches} />
        </div>
        <div className="chips" role="group" aria-label="Show strings">
          <button aria-pressed={!onlyIndicators && !onlyRef && !onlyStack} onClick={() => { setOnlyIndicators(false); setOnlyRef(false); setOnlyStack(false); }}>All <em>{mobile ? compactCount(all.length) : all.length}</em></button>
          <button aria-pressed={!onlyIndicators && onlyRef && !onlyStack} disabled={refs.size === 0} title={refs.size === 0 ? "References appear once decompilation finishes" : "Only strings the code uses"} onClick={() => { setOnlyIndicators(false); setOnlyStack(false); setOnlyRef(true); }}>{mobile ? "Used" : "Referenced"} <em>{mobile ? compactCount(refs.size + stack.length) : refs.size + stack.length}</em></button>
          {stack.length > 0 && <button aria-pressed={!onlyIndicators && onlyStack} title="Strings the code builds on the stack, recovered from the instructions that write them" onClick={() => { setOnlyIndicators(false); setOnlyRef(false); setOnlyStack(true); }}>Stack <em>{mobile ? compactCount(stack.length) : stack.length}</em></button>}
          <button aria-pressed={onlyIndicators} title="URLs, IP addresses, domains, commands, registry keys, paths and similar" onClick={() => setOnlyIndicators(true)}>Indicators <em>{mobile ? compactCount(indicators.length) : indicators.length}</em></button>
          {originSelect}
        </div>
      </div>
      {onlyIndicators && <IndicatorGroups items={indicators} query={query} refs={refs} label={fnName} onFn={onGoto} ready={a.done} onHex={(va, len) => (mobile ? onPeek : onBytes ?? onHex)?.(va, len)} />}
      {!onlyIndicators && rows.slice(0, limit).map((x) => {
        const r = usersOf(x);
        const key = stringKey(x);
        const selected = cursor != null && cursor >= x.a && cursor < x.a + Math.max(1, byteLen(x));
        // A stack string's address is code: it opens in its function, and its bytes are the data it was decoded from.
        const data = x.stack?.pieces.find((p) => p.data)?.data;
        const bytes = (go: (va: number, len: number) => void) => (data ? go(data[0], data[1] - data[0]) : go(x.a, byteLen(x)));
        if (mobile) {
          const isOpen = open === key, sec = x.stack ? undefined : a.image?.sectionAt(x.a);
          return (
            <div className={"str m" + (isOpen ? " open" : "") + dim(key)} key={key} onClick={() => setOpen(isOpen ? null : key)}>
              <div className="str-text">{x.s}</div>
              <div className="str-meta">
                <code>{hex(x.a)}</code>{sec && <span>{sec.name}</span>}{x.stack && <span>{stackLabel(x)}</span>}{x.w && <span>utf-16</span>}{badge(key)}
                {r && <span className="str-in">{x.stack ? "built in" : "in"} {fnName(r[0])}{r.length > 1 ? ` +${r.length - 1}` : ""}</span>}
              </div>
              {isOpen && (
                <div className="str-actions" onClick={(e) => e.stopPropagation()}>
                  {r && <FunctionReferences addresses={r} limit={6} label={fnName} onSelect={(ad) => onGoto(ad, x.a)} />}
                  {(!x.stack || data) && <button className="primary" onClick={() => bytes((va, len) => onPeek?.(va, len))}>{x.stack ? "View encoded bytes" : "View bytes"}</button>}
                </div>
              )}
            </div>
          );
        }
        return (
          <div className={"str" + (selected ? " selected" : "") + dim(key)} data-ctx-str={x.stack ? undefined : x.a} data-ctx-len={x.stack ? undefined : byteLen(x)} data-ctx-text={x.s} data-current={selected || undefined} key={key}
            onClick={() => (x.stack ? (r ? onGoto(r[0], x.a) : undefined) : onHex(x.a, byteLen(x)))}>
            <div className="str-head">
              <code>{hex(x.a)}</code>
              {x.stack ? <span className="tag" title={stackTitle(x)}>{stackLabel(x)}</span>
                : a.image?.sectionAt(x.a) && <span className="tag">{a.image.sectionAt(x.a)!.name}</span>}
              {x.w && <span className="tag">utf-16</span>}
              {badge(key)}
              {(!x.stack || data) && <button className="hexlink" onClick={(e) => { e.stopPropagation(); bytes(onBytes ?? onHex); }} title={x.stack ? "Show the encoded bytes in the hex view" : "Show these bytes in the hex view"}>hex</button>}
            </div>
            <div className="str-text">{x.s}</div>
            <div className="addrs used">
              {r ? <><small>{x.stack ? "Built in" : "Used in"}</small><FunctionReferences addresses={r} limit={12} label={fnName} onSelect={(ad) => onGoto(ad, x.a)} /></>
                : <small>{x.stack ? "Built outside a known function" : a.done ? "No function references found" : "Looking for references…"}</small>}
            </div>
          </div>
        );
      })}
      {!onlyIndicators && rows.length > limit && <button className="ghost more" onClick={() => setLimit(limit + PAGE * 3)}>Show more ({rows.length - limit})</button>}
      {!onlyIndicators && !rows.length && <p className="empty">No strings match.</p>}
      {mobile && originSheet && originIndex && (
        <Sheet title="String origin" onClose={() => setOriginSheet(false)}>
          <div className="sheet-form">
            <fieldset className="sheet-radios">
              {originOptions.map(([k, name]) => (
                <label key={k}><input type="radio" name="str-origin" checked={originChoice === k} onChange={() => { chooseOrigin(k); setOriginSheet(false); }} /><span>{name}</span></label>
              ))}
            </fieldset>
          </div>
        </Sheet>
      )}
    </div>
  );
}

/** `stack`, or `stack · xor 0x5a` when SSE XOR decoded it with a one-byte key. */
function stackLabel(x: StringEntry): string {
  if (x.stack?.kind !== "stack_xmm_xor") return "stack";
  const key = x.stack.pieces.find((p) => p.xorKey !== undefined)?.xorKey;
  return key === undefined ? "stack · xor" : `stack · xor 0x${key.toString(16).padStart(2, "0")}`;
}

function stackTitle(x: StringEntry): string {
  const lines = (x.stack?.pieces ?? []).map((p) =>
    `code ${hex(p.code[0])}–${hex(p.code[1])}` + (p.data ? `, data ${hex(p.data[0])}–${hex(p.data[1])}` : "") + (p.xorKey !== undefined ? `, key 0x${p.xorKey.toString(16)}` : ""));
  return ["Built on the stack by the code at", ...lines].join("\n");
}
