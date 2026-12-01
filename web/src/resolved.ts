import type { ResolvedApiHash } from "./types";
import type { ImportEntry } from "./engine/image";

/**
 * The globals the decompiler found loaded with `GetProcAddress` and a literal name, shaped like
 * import slots so the assembly, the graph and the Listing treat them as imports. They have no
 * library: the program resolved them itself.
 */
export function resolvedSlots(resolved: ReadonlyMap<number, string> | undefined): ImportEntry[] {
  return [...(resolved ?? [])].map(([va, name]) => ({ dll: "", name, va }));
}

/** Where an operand's tooltip says an import slot comes from. */
export const slotSource = (slot: { dll: string }) => slot.dll || "resolved at run time";


export const apiHashName = (hit: ResolvedApiHash) => hit.module ? `${hit.module}!${hit.name}` : hit.name;

export function apiHashDetail(hit: ResolvedApiHash): string {
  const key = hit.xor_key == null ? "" : ` · XOR 0x${hit.xor_key.toString(16).padStart(8, "0")}`;
  const alternatives = hit.module_alternatives.length ? ` · also ${hit.module_alternatives.join(", ")}` : "";
  return `${hit.variant}${key}${alternatives}`;
}

/** A data table's RVA belongs to the data view. Its reference opens the owning code. */
export const apiHashCodeSite = (hit: ResolvedApiHash) => hit.reference_address ?? hit.address;
