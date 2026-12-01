import { useState } from "react";
import type { ResolvedApiHash } from "../types";
import { apiHashCodeSite, apiHashDetail, apiHashName } from "../resolved";
import { hex } from "../workspace/labels";

const PAGE = 100;

/**
 * APIs the file looks up by hash at run time, listed like one more import table: name, how it was
 * hashed, and the hash itself. The name opens the code that resolves it; the hash opens its bytes.
 */
export function ResolvedApiHashes({ hits, mobile, onGoto, onBytes }: {
  hits: ResolvedApiHash[];
  mobile?: boolean;
  onGoto: (va: number) => void;
  onBytes?: (va: number) => void;
}) {
  const [limit, setLimit] = useState(PAGE);
  if (!hits.length) return null;
  return (
    <section>
      <h2>Resolved by hash <small>{hits.length}</small></h2>
      {hits.slice(0, limit).map((hit) => mobile ? (
        <button className="imp m" key={hit.address} onClick={() => onGoto(apiHashCodeSite(hit))}>
          <span className="imp-name">{apiHashName(hit)}</span>
          <small>{hit.variant} · {hit.value}</small>
        </button>
      ) : (
        <div className="imp" key={hit.address} title={apiHashDetail(hit)}>
          <button className="imp-name" onClick={() => onGoto(apiHashCodeSite(hit))} title={`Go to the code that resolves it, at ${hex(apiHashCodeSite(hit))}`}>{apiHashName(hit)}</button>
          {hit.reference_address != null && onBytes
            ? <button className="imp-slot" onClick={() => onBytes(hit.address)} title={`View the hash at ${hex(hit.address)}`}>{hit.value}</button>
            : <code title={`RVA ${hex(hit.site_rva)}`}>{hit.value}</code>}
          <span className="fine">{apiHashDetail(hit)}</span>
        </div>
      ))}
      {hits.length > limit && <button className="ghost more" onClick={() => setLimit(limit + PAGE)}>Show more</button>}
    </section>
  );
}

/** The same APIs for one function, in the inspector beside its calls. */
export function ResolvedApiRail({ hits, onGoto }: { hits?: ResolvedApiHash[]; onGoto: (va: number) => void }) {
  if (!hits?.length) return null;
  return (
    <section className="rail-sec">
      <h3>Resolved by hash <small>{hits.length}</small></h3>
      {hits.map((hit) => (
        <button key={hit.address} className="rail-item" onClick={() => onGoto(apiHashCodeSite(hit))} title={`${apiHashDetail(hit)} · ${hit.value}\nGo to ${hex(apiHashCodeSite(hit))}`}>
          {apiHashName(hit)}
        </button>
      ))}
    </section>
  );
}
