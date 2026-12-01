import type { Packing } from "./types";

export function packingLabel(packing: Packing): string {
  const kind = packing.kind ?? "packed_in_place";
  const label = kind === "stager_embedded" ? "Embedded payload / Stager"
    : kind === "bundler_installer" ? "Installer / Bundler" : "Packed";
  const detail = kind === "stager_embedded" ? packing.location : packing.packer;
  return detail ? `${label} (${detail})` : label;
}
