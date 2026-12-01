use super::features::{Feature, Features, FEATURE_COUNT};
use super::Signature;
use crate::packing::PackingKind;

// Frozen linear.bin from binfera-packs/experiments/packer-id-v1.
const LINEAR: &[u8; 2068] = include_bytes!("linear.bin");
const CLASSES: usize = 4;
const KINDS: [Option<PackingKind>; CLASSES] = [
    None,
    Some(PackingKind::PackedInPlace),
    Some(PackingKind::StagerEmbedded),
    Some(PackingKind::BundlerInstaller),
];

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(std::array::from_fn(|i| bytes[at + i]))
}

fn i64_at(bytes: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(std::array::from_fn(|i| bytes[at + i]))
}

pub(super) fn scores(features: &[i32; FEATURE_COUNT]) -> [i32; CLASSES] {
    std::array::from_fn(|class| {
        let start = 20 + class * (FEATURE_COUNT + 1) * 8;
        let mut score = i64_at(LINEAR, start);
        for (i, &value) in features.iter().enumerate() {
            score += i64::from(value) * i64_at(LINEAR, start + (i + 1) * 8);
        }
        clamp_score(score >> 8)
    })
}

fn clamp_score(score: i64) -> i32 {
    score.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

// Candidate gates keep common compiler and resource layouts out of classes that
// require affirmative packing or embedded-payload evidence.
fn gates(features: &Features<'_>) -> [bool; CLASSES] {
    use Feature::*;
    let v = |name| features.value(name);
    let pe = v(Pe) != 0;
    let elf = v(Elf) != 0;
    let dense = v(ExecMaxEntropy);
    let ep_unusual = v(EpNonStandard) != 0;
    let ep_wx = v(EpWx) != 0;
    let empty_exec = v(EmptyExecutable) > 0 && v(EmptyExecutableRatio) >= 30;
    let recognized_toolchain = v(Go) != 0 || v(Rust) != 0 || v(Clr) != 0;
    let pack_geometry = empty_exec
        || dense >= 7200 && (!recognized_toolchain || ep_wx || ep_unusual)
        || dense >= 6900 && (ep_wx || ep_unusual || (pe && v(Imports) <= 30))
        || pe && v(Rwx) > 0 && (ep_unusual || v(EmptyVirtual) > 0 || v(Imports) <= 20)
        || pe && ep_unusual && (v(VirtualRawRatio) >= 1650 || v(Imports) <= 20 && dense > 6400)
        || elf && v(Sections) < 8 && dense >= 6550;
    let standard_clr = v(Clr) != 0 && !empty_exec && !ep_unusual && v(Rwx) == 0;
    let packed = pack_geometry && !standard_clr;
    let corroborated = v(Signed) == 0
        || v(LoaderOnly) != 0
        || v(ImportCrypto) != 0 && v(ImportMemory) != 0 && v(EmbeddedPeRatio) >= 50;
    let text = v(TextEntropy);
    let embedded = pe
        && corroborated
        && (4500..6900).contains(&text)
        && v(DenseSpanLogSize) >= 13 * 4096
        && v(DenseSpanRatio) >= 40
        && v(DenseSpanEntropy) >= 7300;
    let bundle = v(OverlayRatio) >= 150 && v(OverlayEntropy) >= 7200 && dense < 7100;
    [true, packed, embedded, bundle]
}

pub(super) fn classify(features: &Features<'_>) -> Option<PackingKind> {
    match features.signature {
        Signature::None => {}
        signature if signature.bundler() => return Some(PackingKind::BundlerInstaller),
        _ => return Some(PackingKind::PackedInPlace),
    }
    let scores = scores(&features.values);
    let allowed = gates(features);
    let mut best = (0, None);
    for class in 1..CLASSES {
        let threshold = i32_at(LINEAR, 4 + class * 4);
        let margin = i64::from(scores[class]) - i64::from(scores[0]) - i64::from(threshold);
        if allowed[class] && margin > best.0 {
            best = (margin, KINDS[class]);
        }
    }
    best.1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_model_matches_the_feature_schema() {
        assert_eq!(&LINEAR[..4], b"PIL2");
        assert_eq!(LINEAR.len(), 20 + CLASSES * (FEATURE_COUNT + 1) * 8);
    }
}
