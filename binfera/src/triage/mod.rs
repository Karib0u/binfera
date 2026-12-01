//! Function triage v1.1 uses only facts from native recovery and optional capa matches.
mod model;
mod profile;

pub use model::{score, Model, FEATURES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const WIDTH: usize = 34;
const CAPA: usize = WIDTH - 1;

/// The frozen model vector and the instruction starts used to attribute capa matches.
#[derive(Debug, Serialize, Deserialize)]
pub struct Profile {
    // Thirty-three pre-capa features. The capa count is filled only when matching succeeds.
    // serde's array support stops at 32 elements.
    features: Vec<f32>,
    /// A start address followed by hexadecimal deltas (one digit for each following start).
    sites: Vec<(u64, String)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    library: bool,
}

pub type Profiles = BTreeMap<u64, Profile>;

#[derive(Debug, Serialize)]
pub struct Contribution {
    pub feature: &'static str,
    pub label: String,
    pub value: f32,
    pub contribution: f64,
}

#[derive(Debug, Serialize)]
pub struct Score {
    pub score: f64,
    pub capabilities: u32,
    pub strings: f32,
    pub imports: f32,
    pub callers: f32,
    pub reasons: Vec<Contribution>,
}

impl Profile {
    pub fn rank(&self, address: u64, capa: Option<&CapabilitySites>) -> Option<Score> {
        let mut features = [0.0; WIDTH];
        features[..CAPA].copy_from_slice(self.features.get(..CAPA)?);
        let capabilities = capa.map_or(0, |sites| sites.count(address, &self.sites));
        features[CAPA] = capabilities as f32;
        let model = if capa.is_some() {
            Model::LinearWithCapa
        } else {
            Model::LinearWithoutCapa
        };
        let (score, reasons) = model::explain(model, &features)?;
        Some(Score {
            score,
            capabilities,
            strings: features[16],
            imports: features[19],
            callers: features[27],
            reasons,
        })
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn mark_library(&mut self) {
        self.library = true;
    }

    pub fn is_library(&self) -> bool {
        self.library
    }
}

#[derive(Deserialize)]
struct CapaPolicy {
    excluded_namespace: String,
    excluded_rules: Vec<String>,
}

static POLICY: LazyLock<CapaPolicy> = LazyLock::new(|| {
    serde_json::from_str(include_str!("capa_feature_policy.json"))
        .unwrap_or_else(|error| panic!("invalid embedded capa policy: {error}"))
});

/// Check that a completed result document and a standalone triage input refer to the same file.
pub fn is_report_for_sample(doc: &serde_json::Value, bytes: &[u8]) -> bool {
    doc["rules"].is_object()
        && doc["meta"]["sample"]["sha256"].as_str()
            == Some(&crate::extract::sample_hashes(bytes).sha256)
}

/// Eligible rule identities indexed by their exact match addresses.
#[derive(Default)]
pub struct CapabilitySites(BTreeMap<u64, Vec<usize>>);

impl CapabilitySites {
    pub fn from_document(doc: &serde_json::Value) -> Self {
        Self::from_document_with_base(doc, 0)
    }

    pub fn from_document_with_base(doc: &serde_json::Value, base: u64) -> Self {
        let mut sites = Self::default();
        for (id, (name, rule)) in doc["rules"].as_object().into_iter().flatten().enumerate() {
            let meta = &rule["meta"];
            let namespace = meta["namespace"].as_str().unwrap_or_default();
            let excluded_ns = &POLICY.excluded_namespace;
            if meta["lib"] == true
                || meta["capa/subscope-rule"] == true
                || meta["is_subscope_rule"] == true
                || meta["scopes"]["static"]
                    .as_str()
                    .is_none_or(|scope| scope == "file")
                || namespace == excluded_ns
                || namespace
                    .strip_prefix(excluded_ns)
                    .is_some_and(|suffix| suffix.starts_with('/'))
                || POLICY.excluded_rules.contains(name)
            {
                continue;
            }
            for m in rule["matches"].as_array().into_iter().flatten() {
                if m[0]["type"] == "absolute" {
                    if let Some(address) =
                        m[0]["value"].as_u64().and_then(|at| at.checked_sub(base))
                    {
                        sites.0.entry(address).or_default().push(id);
                    }
                }
            }
        }
        sites
    }

    fn count(&self, address: u64, sites: &[(u64, String)]) -> u32 {
        let mut rules = BTreeSet::new();
        rules.extend(self.0.get(&address).into_iter().flatten().copied());
        for (start, deltas) in sites {
            if self
                .0
                .range(*start..=start.saturating_add(15 * deltas.len() as u64))
                .next()
                .is_none()
            {
                continue;
            }
            let mut at = *start;
            rules.extend(self.0.get(&at).into_iter().flatten().copied());
            for delta in deltas.chars().filter_map(|c| c.to_digit(16)) {
                at = at.saturating_add(u64::from(delta));
                rules.extend(self.0.get(&at).into_iter().flatten().copied());
            }
        }
        rules.len() as u32
    }
}

pub use profile::collect;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn post_capa_filters_rules_and_counts_distinct_exact_sites() {
        let doc = json!({"rules": {
            "network": {"meta": {"scopes": {"static": "instruction"}}, "matches": [
                [{"type": "absolute", "value": 0x1000}],
                [{"type": "absolute", "value": 0x1003}]
            ]},
            "crypto": {"meta": {"scopes": {"static": "basic block"}}, "matches": [[{"type": "absolute", "value": 0x1003}]]},
            "inside operand": {"meta": {"scopes": {"static": "instruction"}}, "matches": [[{"type": "absolute", "value": 0x1001}]]},
            "family": {"meta": {"namespace": "malware-family/example", "scopes": {"static": "function"}}, "matches": [[{"type": "absolute", "value": 0x1000}]]},
            "resolve function by FIN8 fasthash": {"meta": {"scopes": {"static": "function"}}, "matches": [[{"type": "absolute", "value": 0x1000}]]},
            "file": {"meta": {"scopes": {"static": "file"}}, "matches": [[{"type": "absolute", "value": 0x1000}]]},
            "library": {"meta": {"lib": true, "scopes": {"static": "function"}}, "matches": [[{"type": "absolute", "value": 0x1000}]]},
            "subscope": {"meta": {"is_subscope_rule": true, "scopes": {"static": "function"}}, "matches": [[{"type": "absolute", "value": 0x1000}]]}
        }});
        let capa = CapabilitySites::from_document(&doc);
        let mut features = vec![0.0; CAPA];
        features[21] = 2.0;
        features[26] = 1.0;
        let profile = Profile {
            features,
            sites: vec![(0x1000, "35".into())],
            library: false,
        };
        let pre = profile.rank(0x1000, None).unwrap();
        assert_eq!(pre.reasons[0].label, "network APIs");
        assert_eq!(pre.reasons[1].label, "runtime loader");
        let post = profile.rank(0x1000, Some(&capa)).unwrap();
        assert_eq!(post.capabilities, 2);
        assert_eq!(post.reasons[0].label, "2 capabilities");
        let without_hits = profile
            .rank(0x1000, Some(&CapabilitySites::default()))
            .unwrap();
        assert!(post.score > without_hits.score);
    }
}
