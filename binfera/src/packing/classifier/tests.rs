use std::{error::Error, path::Path};

use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct Vector {
    name: String,
    path: String,
    sha256: String,
    kind: Option<PackingKind>,
    packer: Option<String>,
    location: Option<String>,
    scores: [i32; 4],
}

fn check_vectors(root: &Path, vectors: &str) -> Result<(), Box<dyn Error>> {
    for case in serde_json::from_str::<Vec<Vector>>(vectors)? {
        // The pinned capa corpus is opt-in; the in-repo vectors always run.
        if cfg!(not(feature = "capa-corpus")) && case.path.starts_with("tests/testfiles/") {
            continue;
        }
        let bytes = std::fs::read(root.join(&case.path))
            .map_err(|error| format!("{}: {error}", case.path))?;
        assert_eq!(
            crate::extract::sample_hashes(&bytes).sha256,
            case.sha256,
            "{}",
            case.name
        );
        let features =
            Features::from_bytes(&bytes).ok_or_else(|| format!("could not parse {}", case.name))?;
        assert_eq!(
            model::scores(&features.values),
            case.scores,
            "{}",
            case.name
        );
        let result = detect(&bytes);
        assert_eq!(result.as_ref().map(|p| p.kind), case.kind, "{}", case.name);
        assert_eq!(
            result.as_ref().and_then(|p| p.packer.as_deref()),
            case.packer.as_deref(),
            "{}",
            case.name
        );
        assert_eq!(
            result.as_ref().and_then(|p| p.location.as_deref()),
            case.location.as_deref(),
            "{}",
            case.name
        );
        if let Some(result) = result {
            assert!(!result.evidence.is_empty(), "{}", case.name);
        }
    }
    Ok(())
}

#[test]
fn portable_reference_vectors_are_bit_exact() -> Result<(), Box<dyn Error>> {
    check_vectors(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join(".."),
        include_str!("../../../tests/fixtures/packing-v1/portable.json"),
    )
}

#[test]
fn lab_reference_vectors_are_bit_exact() -> Result<(), Box<dyn Error>> {
    let Some(lab) = std::env::var_os("BINFERA_PACKING_FIXTURES") else {
        return Ok(());
    };
    check_vectors(
        Path::new(&lab),
        include_str!("../../../tests/fixtures/packing-v1/lab.json"),
    )
}
