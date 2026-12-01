import { useState } from "react";
import type { ResolvedApiHash } from "../types";
import { apiHashCodeSite, apiHashDetail, apiHashName } from "../resolved";
import { hex } from "../workspace/labels";

export function ResolvedApiHashes({ hits, onGoto, onBytes, compact = false }: {
  hits?: ResolvedApiHash[];
  onGoto: (va: number) => void;
  onBytes?: (va: number) => void;
  compact?: boolean;
}) {
  const page = compact ? 12 : 100;
  const [limit, setLimit] = useState(page);
  if (!hits?.length) return null;
  const rows = <>
    {hits.slice(0, limit).map((hit) => (
      <div className="imp" key={hit.address}>
        <button className="imp-name" onClick={() => onGoto(apiHashCodeSite(hit))} title={`Go to code at ${hex(apiHashCodeSite(hit))}`}>
          {apiHashName(hit)}
        </button>
        <span className="fine">{apiHashDetail(hit)}</span>
        {hit.reference_address != null && onBytes
          ? <button className="imp-slot" onClick={() => onBytes(hit.address)} title={`View the hash at ${hex(hit.address)}`}>{hit.value}</button>
          : <code title={`RVA ${hex(hit.site_rva)}`}>{hit.value}</code>}
      </div>
    ))}
    {hits.length > limit && <button className="ghost more" onClick={() => setLimit(limit + page)}>Show more</button>}
  </>;
  return compact
    ? <details className="rail-sec"><summary>Resolved API hashes ({hits.length})</summary>{rows}</details>
    : <section><h2>Resolved API hashes <small>{hits.length}</small></h2>{rows}</section>;
}
