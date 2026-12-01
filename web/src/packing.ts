import type { Packing } from "./types";

/** Older engine output has no kind; it only ever reported in-place packing. */
const kindOf = (packing: Packing) => packing.kind ?? "packed_in_place";

/** A few words for a row or a table cell: First look, the comparison, the report. */
export function packingLabel(packing: Packing): string {
  switch (kindOf(packing)) {
    case "stager_embedded": return packing.location ? `Embedded payload in ${packing.location}` : "Embedded payload";
    case "bundler_installer": return packing.packer ? `Installer built with ${packing.packer}` : "Installer";
    default: return packing.packer ? `Packed with ${packing.packer}` : "Looks packed";
  }
}

/** One sentence for the notice above the code: what the file is, and what that means for the code shown. */
export function packingSentence(packing: Packing): string {
  switch (kindOf(packing)) {
    case "stager_embedded":
      return `This file carries an embedded payload${packing.location ? ` in ${packing.location}` : ""}: the code here is mostly the loader. Read that data alongside it.`;
    case "bundler_installer":
      return `This file looks like an installer${packing.packer ? ` built with ${packing.packer}` : ""}: the code here is the wrapper, and the program is in the files it bundles.`;
    default:
      return `This file looks ${packing.packer ? `packed with ${packing.packer}` : "packed"}: the code here is mostly the unpacker, not the program. Unpack it first to see what it does.`;
  }
}
