//! Frozen logistic model for family attribution from code and strings.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use super::matcher::{match_code, LayerRef};
use super::{FamilyMatch, MatchConfig, MatchKind, MatchReport, SampleSketch};

const TOP_K: usize = 5;
const FEATURE_COUNT: usize = 46;
type Features = [f64; FEATURE_COUNT];

/// Which channels matched the family named by the verdict. Trusted evidence can still affect
/// confidence regardless of the basis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceBasis {
    CodeAndStrings,
    CodeOnly,
    StringsOnly,
}

impl EvidenceBasis {
    pub fn label(self) -> &'static str {
        match self {
            Self::CodeAndStrings => "Code + strings",
            Self::CodeOnly => "Code only",
            Self::StringsOnly => "Strings only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbstentionReason {
    NoCandidates,
    BelowThreshold,
    AmbiguousTie,
}

impl AbstentionReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoCandidates => "No family evidence matched",
            Self::BelowThreshold => "Evidence below confidence threshold",
            Self::AmbiguousTie => "Family candidates tied",
        }
    }
}

/// The sample-level decision. Function and string attribution remain in their own report fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FamilyVerdict {
    Matched {
        family: String,
        /// Calibrated probability that the winning candidate is the correct family.
        confidence: f64,
        evidence_basis: EvidenceBasis,
        /// The largest positive contributions to the winning logit.
        reasons: Vec<String>,
    },
    Abstained {
        reason: AbstentionReason,
    },
}

#[derive(Deserialize)]
struct Model {
    intercept: f64,
    weights: Vec<f64>,
    signed_log1p_columns: Vec<usize>,
    calibration: [f64; 2],
    threshold: f64,
}

impl Model {
    fn frozen() -> Option<&'static Self> {
        static MODEL: OnceLock<Option<Model>> = OnceLock::new();
        MODEL
            .get_or_init(|| {
                serde_json::from_str::<Self>(include_str!("logistic.json"))
                    .ok()
                    .filter(|model| model.weights.len() == FEATURE_COUNT)
            })
            .as_ref()
    }

    fn contributions(&self, x: &Features) -> Features {
        let mut signed_log1p = self.signed_log1p_columns.iter().copied().peekable();
        std::array::from_fn(|i| {
            let value = x[i];
            let transformed = if signed_log1p.peek() == Some(&i) {
                signed_log1p.next();
                value.abs().ln_1p().copysign(value)
            } else {
                value
            };
            transformed * self.weights[i]
        })
    }

    fn logit(&self, contributions: &Features) -> f64 {
        contributions.iter().fold(self.intercept, |a, b| a + b)
    }

    fn probability(&self, logit: f64) -> f64 {
        let [slope, intercept] = self.calibration;
        1.0 / (1.0 + (-(logit * slope + intercept)).exp())
    }
}

struct Candidate<'a> {
    family: &'a str,
    evidence_basis: EvidenceBasis,
    x: Features,
    contributions: Features,
    logit: f64,
}

impl Candidate<'_> {
    fn ties_with(&self, other: &Self) -> bool {
        const LOGIT_TOLERANCE: f64 = 1e-12;
        (self.logit - other.logit).abs() <= LOGIT_TOLERANCE
            || self.x.iter().zip(other.x).enumerate().all(|(i, (a, b))| {
                // The matcher breaks identical code/string ranks by name. A leader flag alone
                // cannot turn that ordering into evidence for one family over the other.
                matches!(i, 25 | 27 | 29) || *a == b
            })
    }

    fn reasons(&self) -> Vec<String> {
        let mut contributors: Vec<_> = self
            .contributions
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, weight)| weight > 0.0)
            .collect();
        contributors.sort_by(|a, b| b.1.total_cmp(&a.1));
        contributors
            .into_iter()
            .filter_map(|(i, _)| self.describe_feature(i))
            .take(3)
            .collect()
    }

    fn describe_feature(&self, i: usize) -> Option<String> {
        let value = self.x[i];
        let count = |singular: &str, plural: &str| {
            let label = if value == 1.0 { singular } else { plural };
            format!("{value:.0} {label}")
        };
        Some(match i {
            3 | 5 => {
                let bands = i + 1;
                format!(
                    "{} with {bands}+ matching bands",
                    count("similar function", "similar functions")
                )
            }
            10 => format!("Largest matched function has {value:.0} instructions"),
            12 => format!("Matches {:.1}% of distinctive code", value * 100.0),
            14 => format!("{value:.1}% shared malware code"),
            15 => format!("{value:.1}% unique code"),
            18 if value > 1.0 => {
                format!("Code score {value:.1}× the next candidate, with smoothing")
            }
            18 => return None,
            19 => format!("Code score leads by {value:.1}"),
            20 => count("exclusive string", "exclusive strings"),
            21 => count("shared string", "shared strings"),
            25 => "Top candidate by string reuse".into(),
            26 => format!(
                "Leads by {}",
                count("exclusive string", "exclusive strings")
            ),
            27 => "Top candidate by code reuse".into(),
            28 => "Meets code attribution thresholds".into(),
            31 => count(
                "function seen in multiple samples",
                "functions seen in multiple samples",
            ),
            33 => format!(
                "{:.1}% of fuzzy matches agree on all eight bands",
                value * 100.0
            ),
            36 => "PE format".into(),
            40 => "x86 architecture".into(),
            42 => "ARM architecture".into(),
            44 => "MIPS architecture".into(),
            _ => return None,
        })
    }
}

fn raw_score(family: &FamilyMatch) -> f64 {
    family.functions.iter().map(|m| m.contribution).sum()
}

/// The model was calibrated on packs with both Trusted and malware evidence. A Trusted-only
/// overlay can mask matches from a full pack, while a standalone overlay or a stack with
/// multiple malware indices falls back to the original attribution.
fn supports_fusion(layers: &[LayerRef<'_>]) -> bool {
    let mut support = layers.iter().map(|l| l.pack.stats()).filter(|s| {
        s.shape_records + s.content_records + s.band_records > 0 || s.malware_strings > 0
    });
    support.next().is_some_and(|s| {
        s.shape_records + s.content_records + s.band_records > 0
            && s.trusted_strings > 0
            && s.malware_strings > 0
    }) && support.next().is_none()
}

pub(super) fn evaluate(
    layers: &[LayerRef<'_>],
    sketch: &SampleSketch,
    config: &MatchConfig,
    report: &MatchReport,
) -> Option<FamilyVerdict> {
    let string = report.strings.as_ref()?;
    if !supports_fusion(layers) {
        return None;
    }
    let model = Model::frozen()?;

    // Keep the calibrated policy on its original matching defaults, even when a caller changes
    // its code attribution filters. String counts and ranks do not depend on those filters.
    let default = MatchConfig::default();
    let default_report;
    let code4 = if *config == default {
        report
    } else {
        default_report = match_code(layers, sketch, &default);
        &default_report
    };
    let raw = match_code(
        layers,
        sketch,
        &MatchConfig {
            min_exclusive_functions: 0,
            min_score: 0.0,
            min_coverage: 0.0,
            max_families: usize::MAX,
            ..default.clone()
        },
    );
    let code8 = match_code(
        layers,
        sketch,
        &MatchConfig {
            min_band_hits: 8,
            ..default.clone()
        },
    );
    let first_code8 = code8.families.first().map(|f| f.family.as_str());
    let chosen: BTreeSet<_> = raw
        .families
        .iter()
        .take(TOP_K)
        .map(|f| f.family.as_str())
        .chain(
            string
                .families
                .iter()
                .take(TOP_K)
                .map(|f| f.family.as_str()),
        )
        .chain(code4.families.first().map(|f| f.family.as_str()))
        .chain(first_code8)
        .collect();
    let eligible = code4.eligible_functions;
    let coverage_denom =
        (eligible - code4.trusted_functions - code4.shared_malware_functions).max(1);
    let s0 = string.families.first();
    let s1 = string.families.get(1);
    let string_best = s0.map_or(0, |f| f.exclusive_strings);
    let string_second = s1.map_or(0, |f| f.exclusive_strings);
    let raw_top = raw.families.first().map(|f| f.family.as_str());

    let candidates: Vec<_> = chosen
        .into_iter()
        .map(|family| {
            let code = raw.families.iter().find(|f| f.family == family);
            let s = string.families.iter().find(|f| f.family == family);
            let mut fuzzy = [0_usize; 5];
            let mut large_exclusive = 0;
            let mut max_instructions = 0;
            let mut exact_instructions = 0_u64;
            let mut multi_support = 0;
            let mut exact_multi_support = 0;
            if let Some(code) = code {
                for func in &code.functions {
                    max_instructions = max_instructions.max(func.instructions);
                    large_exclusive += usize::from(
                        func.exclusivity == 1
                            && func.instructions >= default.large_function_instructions,
                    );
                    multi_support += usize::from(func.sample_count >= 2);
                    match func.kind {
                        MatchKind::FuzzyBand { bands } => {
                            for count in fuzzy.iter_mut().take(usize::from(bands.saturating_sub(3)))
                            {
                                *count += 1;
                            }
                        }
                        MatchKind::ExactShape | MatchKind::ExactContent => {
                            exact_instructions += u64::from(func.instructions);
                            exact_multi_support += usize::from(func.sample_count >= 2);
                        }
                    }
                }
            }
            let score = code.map_or(0.0, raw_score);
            let rival_score = raw
                .families
                .iter()
                .take(2)
                .find(|f| f.family != family)
                .map_or(0.0, raw_score);
            let string_top = s0.is_some_and(|r| r.family == family);
            let exclusive_strings = s.map_or(0, |f| f.exclusive_strings);
            let content = code.map_or(0, |f| f.exact_content_hits);
            let shape = code.map_or(0, |f| f.exact_shape_hits);
            // This order is part of the frozen model contract. See features.json.
            let x = [
                score,
                content as f64,
                shape as f64,
                fuzzy[0] as f64,
                fuzzy[1] as f64,
                fuzzy[2] as f64,
                fuzzy[3] as f64,
                fuzzy[4] as f64,
                code.map_or(0, |f| f.exclusive_functions) as f64,
                large_exclusive as f64,
                f64::from(max_instructions),
                code.map_or(0, |f| f.matched_instructions) as f64,
                code.map_or(0, |f| f.functions.len()) as f64 / coverage_denom as f64,
                code4.breakdown.trusted_pct,
                code4.breakdown.shared_pct,
                code4.breakdown.unique_pct,
                code4.total_functions as f64,
                eligible as f64,
                (score + 1.0) / (rival_score + 1.0),
                score - rival_score,
                exclusive_strings as f64,
                s.map_or(0, |f| f.shared_strings) as f64,
                (string_best - string_second) as f64,
                string.breakdown.trusted_pct,
                string.total_strings as f64,
                f64::from(string_top),
                exclusive_strings as f64
                    - if string_top {
                        string_second
                    } else {
                        string_best
                    } as f64,
                f64::from(raw_top == Some(family)),
                f64::from(code4.families.iter().any(|f| f.family == family)),
                f64::from(first_code8 == Some(family)),
                exact_instructions as f64,
                multi_support as f64,
                exact_multi_support as f64,
                fuzzy[4] as f64 / fuzzy[0].max(1) as f64,
                f64::from(exclusive_strings > 0 && content + shape > 0),
                f64::from(sketch.packed),
                f64::from(sketch.format == "pe"),
                f64::from(sketch.format == "elf"),
                f64::from(sketch.format == "macho"),
                f64::from(!matches!(sketch.format.as_str(), "pe" | "elf" | "macho")),
                f64::from(sketch.arch == "x86"),
                f64::from(sketch.arch == "x64"),
                f64::from(sketch.arch == "arm"),
                f64::from(sketch.arch == "aarch64"),
                f64::from(sketch.arch.starts_with("mips")),
                f64::from(
                    !matches!(sketch.arch.as_str(), "x86" | "x64" | "arm" | "aarch64")
                        && !sketch.arch.starts_with("mips"),
                ),
            ];
            let contributions = model.contributions(&x);
            Candidate {
                family,
                evidence_basis: match (code, s) {
                    (Some(_), Some(_)) => EvidenceBasis::CodeAndStrings,
                    (Some(_), None) => EvidenceBasis::CodeOnly,
                    (None, Some(_)) => EvidenceBasis::StringsOnly,
                    (None, None) => unreachable!("candidates come from code or string matches"),
                },
                x,
                contributions,
                logit: model.logit(&contributions),
            }
        })
        .collect();
    Some(decide(model, &candidates))
}

fn decide(model: &Model, candidates: &[Candidate<'_>]) -> FamilyVerdict {
    let Some(winner) = candidates.iter().max_by(|a, b| a.logit.total_cmp(&b.logit)) else {
        return FamilyVerdict::Abstained {
            reason: AbstentionReason::NoCandidates,
        };
    };
    let reason = if winner.logit < model.threshold {
        Some(AbstentionReason::BelowThreshold)
    } else if candidates
        .iter()
        .any(|rival| rival.family != winner.family && winner.ties_with(rival))
    {
        Some(AbstentionReason::AmbiguousTie)
    } else {
        None
    };
    if let Some(reason) = reason {
        return FamilyVerdict::Abstained { reason };
    }
    FamilyVerdict::Matched {
        family: winner.family.to_owned(),
        confidence: model.probability(winner.logit),
        evidence_basis: winner.evidence_basis,
        reasons: winner.reasons(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_logistic_matches_all_reference_vectors() -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Deserialize)]
        struct Golden {
            x: Vec<Vec<f64>>,
            logistic: Vec<f64>,
        }

        let names: Vec<String> = serde_json::from_str(include_str!("features.json"))?;
        let golden: Golden = serde_json::from_str(include_str!(
            "../../../tests/fixtures/fusion-v1/scoring-vectors.json"
        ))?;
        let model = Model::frozen().ok_or("invalid embedded fusion-v1 logistic model")?;
        assert_eq!(names.len(), FEATURE_COUNT);
        assert_eq!(golden.x.len(), 48);
        assert_eq!(golden.x.len(), golden.logistic.len());
        let mut max_error = 0.0_f64;
        for (x, expected) in golden.x.into_iter().zip(golden.logistic) {
            let x: Features = x.as_slice().try_into()?;
            let logit = model.logit(&model.contributions(&x));
            assert!(logit.is_finite());
            max_error = max_error.max((logit - expected).abs());
        }
        assert!(max_error < 1e-12, "maximum logit error: {max_error:.3e}");
        assert!((model.probability(model.threshold) - 0.5246208351114742).abs() < 1e-12);
        Ok(())
    }

    #[test]
    fn rejects_the_psexec64_code_false_positive() -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Deserialize)]
        struct Row {
            code4: String,
            candidates: Vec<GoldenCandidate>,
        }
        #[derive(Deserialize)]
        struct GoldenCandidate {
            family: String,
            x: Vec<f64>,
        }

        let row: Row = serde_json::from_str(include_str!(
            "../../../tests/fixtures/fusion-v1/psexec64.json"
        ))?;
        let model = Model::frozen().ok_or("invalid embedded fusion-v1 logistic model")?;
        let candidates = row
            .candidates
            .iter()
            .map(|golden| {
                let x: Features = golden.x.as_slice().try_into()?;
                let contributions = model.contributions(&x);
                Ok(Candidate {
                    family: &golden.family,
                    evidence_basis: EvidenceBasis::CodeOnly,
                    x,
                    contributions,
                    logit: model.logit(&contributions),
                })
            })
            .collect::<Result<Vec<_>, std::array::TryFromSliceError>>()?;
        assert_eq!(row.code4, "win.latrodectus");
        let latrodectus = candidates
            .iter()
            .find(|c| c.family == row.code4)
            .ok_or("missing four-band false positive candidate")?;
        assert!((latrodectus.logit - (-1.2677)).abs() < 0.0001);
        assert_eq!(
            decide(model, &candidates),
            FamilyVerdict::Abstained {
                reason: AbstentionReason::BelowThreshold
            },
        );
        Ok(())
    }
}
