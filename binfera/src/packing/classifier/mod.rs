//! The packer-id-v1 fixed-point classifier. The feature order and model are
//! pinned together so native and browser builds make the same decisions.

mod features;
mod image;
mod model;
mod pe;
mod signatures;

use features::{DenseLocation, Feature, Features};
use signatures::Signature;

use super::{Packing, PackingKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Pe,
    Elf,
    Macho,
}

fn slice(bytes: &[u8], start: usize, len: usize) -> &[u8] {
    bytes
        .get(start..start.saturating_add(len).min(bytes.len()))
        .unwrap_or_default()
}

fn entropy_text(milli: i32) -> String {
    let cents = (milli + 5) / 10;
    format!("{}.{:02}", cents / 100, cents % 100)
}

fn location_name(location: DenseLocation<'_>) -> String {
    match location {
        DenseLocation::Overlay => "overlay".into(),
        DenseLocation::Resource { kind, id } if kind < 0x8000_0000 && id < 0x8000_0000 => {
            format!(".rsrc/type={kind}/id={id}")
        }
        DenseLocation::Resource { .. } => ".rsrc".into(),
        DenseLocation::Section(name) if !name.is_empty() => {
            String::from_utf8_lossy(name).escape_default().to_string()
        }
        DenseLocation::Section(_) => "unnamed data section".into(),
    }
}

pub(super) fn detect(bytes: &[u8]) -> Option<Packing> {
    let features = Features::from_bytes(bytes)?;
    let kind = model::classify(&features)?;
    let packer = features.signature.name().map(str::to_owned);
    let mut location = None;
    let mut evidence = Vec::new();
    if let Some(name) = &packer {
        let signal = if kind == PackingKind::BundlerInstaller {
            "wrapper structure"
        } else {
            "packer markers"
        };
        evidence.push(format!("{name} {signal}"));
    } else {
        match kind {
            PackingKind::PackedInPlace => {
                let empty = features.value(Feature::EmptyExecutable);
                let entropy = features.value(Feature::ExecMaxEntropy);
                if empty > 0 {
                    evidence.push(format!("Executable regions without file bytes: {empty}"));
                }
                if entropy >= 6550 {
                    evidence.push(format!(
                        "Executable region entropy {} bits per byte",
                        entropy_text(entropy)
                    ));
                }
                if features.value(Feature::EpWx) != 0 {
                    evidence.push("Entry point is in a writable executable region".into());
                }
                if evidence.is_empty() {
                    evidence.push("Unusual executable layout and import profile".into());
                }
            }
            PackingKind::StagerEmbedded => {
                location = features.dense_location.map(location_name);
                evidence.push(format!(
                    "High-entropy data in {} ({} bits per byte); code in .text is {}",
                    location.as_deref().unwrap_or("a data region"),
                    entropy_text(features.value(Feature::DenseSpanEntropy)),
                    entropy_text(features.value(Feature::TextEntropy)),
                ));
                if features.value(Feature::LoaderOnly) != 0 {
                    evidence.push("Sparse imports include dynamic loading and memory APIs".into());
                }
            }
            PackingKind::BundlerInstaller => {
                location = Some("overlay".into());
                evidence.push(format!(
                    "Dense overlay with entropy {} bits per byte",
                    entropy_text(features.value(Feature::OverlayEntropy))
                ));
            }
        }
    }
    Some(Packing {
        kind,
        packer,
        location,
        evidence,
    })
}

#[cfg(test)]
mod tests;
