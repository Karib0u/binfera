//! Static packing, embedded payload and installer diagnosis.

use serde::{Deserialize, Serialize};

use crate::extract::image::{ImageFormat, LoadedImage};

mod classifier;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingKind {
    #[default]
    PackedInPlace,
    StagerEmbedded,
    BundlerInstaller,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packing {
    /// Older fingerprints with a packing alert imply in-place packing.
    #[serde(default)]
    pub kind: PackingKind,
    /// The packer or bundler when identified by its own markers.
    pub packer: Option<String>,
    /// The data region that contributed the embedded payload evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub evidence: Vec<String>,
}

impl Packing {
    pub fn is_packed_in_place(&self) -> bool {
        self.kind == PackingKind::PackedInPlace
    }

    /// Compact diagnosis for a human-facing summary.
    pub fn summary(&self) -> String {
        let (label, detail) = match self.kind {
            PackingKind::PackedInPlace => ("Packed", self.packer.as_deref()),
            PackingKind::StagerEmbedded => ("Embedded payload / Stager", self.location.as_deref()),
            PackingKind::BundlerInstaller => ("Installer / Bundler", self.packer.as_deref()),
        };
        detail.map_or_else(|| label.into(), |name| format!("{label} ({name})"))
    }
}

/// Bits of entropy per byte.
pub(crate) fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Classify a file by its on-disk PE, ELF or Mach-O layout.
pub fn detect_bytes(bytes: &[u8]) -> Option<Packing> {
    classifier::detect(bytes)
}

/// Classify a loaded file while keeping the legacy entry point for callers.
pub fn detect(image: &LoadedImage, bytes: &[u8]) -> Option<Packing> {
    if image.format == ImageFormat::Sc {
        return None;
    }
    detect_bytes(bytes)
}

/// Classify an ELF without needing a supported instruction decoder.
pub fn detect_elf(bytes: &[u8]) -> Option<Packing> {
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    detect_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_packing_defaults_to_in_place() -> Result<(), serde_json::Error> {
        let packing: Packing =
            serde_json::from_str(r#"{"packer":"UPX","evidence":["UPX header"]}"#)?;
        assert_eq!(packing.kind, PackingKind::PackedInPlace);
        assert!(packing.is_packed_in_place());
        assert_eq!(packing.summary(), "Packed (UPX)");
        assert_eq!(serde_json::to_value(packing)?["kind"], "packed_in_place");
        Ok(())
    }

    #[test]
    fn entropy_tells_noise_from_repetition() {
        assert_eq!(entropy(&[0u8; 4096]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[cfg(feature = "capa-corpus")]
    #[test]
    fn names_upx_and_passes_a_plain_sample() -> Result<(), crate::extract::image::ImageError> {
        let bytes =
            include_bytes!("../../tests/testfiles/Practical Malware Analysis Lab 01-02.exe_");
        let packing = detect(&LoadedImage::parse(bytes)?, bytes);
        assert_eq!(
            packing.and_then(|p| p.packer).as_deref(),
            Some("UPX"),
            "Lab 01-02 is UPX-packed"
        );
        let plain =
            include_bytes!("../../tests/testfiles/Practical Malware Analysis Lab 01-01.exe_");
        assert_eq!(detect(&LoadedImage::parse(plain)?, plain), None);
        Ok(())
    }
}
