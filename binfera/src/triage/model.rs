// Weights exported by triage-v1.1/export_rust.py.
use super::Contribution;

pub const FEATURES: &[&str] = &[
    "instructions",
    "bytes",
    "blocks",
    "edges",
    "complexity",
    "back_edges",
    "avg_block_insns",
    "conditional_ratio",
    "bitwise_crypto_ratio",
    "arithmetic_ratio",
    "indirect_calls",
    "indirect_jumps",
    "memory_ratio",
    "immediates",
    "magic_crypto",
    "peb_access",
    "string_refs",
    "high_entropy_strings",
    "untrusted_strings",
    "import_refs",
    "api_crypto",
    "api_network",
    "api_process",
    "api_persistence",
    "api_filesystem",
    "api_anti_debug",
    "api_loader",
    "callers",
    "callees",
    "call_depth",
    "leaf",
    "entry_reachable",
    "size_percentile",
    "capa_rules",
];

#[derive(Clone, Copy)]
pub enum Model {
    LinearWithoutCapa,
    LinearWithCapa,
}

struct Term {
    index: usize,
    weight: f64,
    log: bool,
    cap: Option<f64>,
}

// Range reduction keeps the atanh series argument within 0.172.
// Keep the arithmetic order in sync with the Python and TypeScript scorers.
fn log1p(value: f64) -> f64 {
    let total = 1.0 + value;
    let bits = total.to_bits();
    let mut exponent = (bits >> 52) as i32 - 1023;
    let mut mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if mantissa > std::f64::consts::SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let z = (mantissa - 1.0) / (mantissa + 1.0);
    let square = z * z;
    let mut series = 0.0;
    for divisor in (3..=23).rev().step_by(2) {
        series = 1.0 / f64::from(divisor) + square * series;
    }
    let correction = (value - (total - 1.0)) / total;
    (f64::from(exponent) * std::f64::consts::LN_2 + (2.0 * z) * (1.0 + square * series))
        + correction
}

/// Pass the frozen FEATURES layout, with capa_rules optional for the no-capa model.
pub fn score(model: Model, x: &[f32]) -> Option<f64> {
    evaluate(model, x, |_, _, _| {})
}

fn evaluate(model: Model, x: &[f32], mut explain: impl FnMut(usize, f32, f64)) -> Option<f64> {
    let (width, bias, terms) = match model {
        Model::LinearWithoutCapa => (FEATURES.len() - 1, WITHOUT_CAPA_BIAS, WITHOUT_CAPA),
        Model::LinearWithCapa => (FEATURES.len(), WITH_CAPA_BIAS, WITH_CAPA),
    };
    let x = x.get(..width)?;
    if x.iter().any(|f| !f.is_finite() || *f < 0.0) {
        return None;
    }
    let mut score = bias;
    for term in terms {
        let mut value = f64::from(x[term.index]);
        if let Some(cap) = term.cap {
            value = value.min(cap);
        }
        if value == 0.0 || term.weight == 0.0 {
            continue;
        }
        let contribution = term.weight * if term.log { log1p(value) } else { value };
        score += contribution;
        if contribution > 0.0 {
            explain(term.index, value as f32, contribution);
        }
    }
    Some(score)
}

pub(super) fn explain(model: Model, x: &[f32]) -> Option<(f64, Vec<Contribution>)> {
    let mut top = [(0, 0.0, 0.0); 3];
    let score = evaluate(model, x, |index, value, contribution| {
        if let Some(position) = top.iter().position(|&(_, _, score)| contribution > score) {
            top[position..].rotate_right(1);
            top[position] = (index, value, contribution);
        }
    })?;
    let reasons = top
        .into_iter()
        .take_while(|&(_, _, weight)| weight > 0.0)
        .map(|(index, value, contribution)| {
            let feature = FEATURES[index];
            let label = match feature {
                "indirect_calls" => "indirect calls",
                "immediates" => "immediate operands",
                "magic_crypto" => "crypto constants or instructions",
                "peb_access" => "PEB access",
                "untrusted_strings" => "untrusted strings",
                "api_crypto" => "crypto APIs",
                "api_network" => "network APIs",
                "api_process" => "process APIs",
                "api_persistence" => "persistence APIs",
                "api_filesystem" => "filesystem APIs",
                "api_loader" => "runtime loader",
                "entry_reachable" => "reachable from entry",
                "capa_rules" => {
                    return Contribution {
                        feature,
                        value,
                        contribution,
                        label: format!(
                            "{value} {}",
                            if value == 1.0 {
                                "capability"
                            } else {
                                "capabilities"
                            }
                        ),
                    }
                }
                "back_edges" => "back edges",
                _ => feature,
            };
            Contribution {
                feature,
                label: label.to_owned(),
                value,
                contribution,
            }
        })
        .collect();
    Some((score, reasons))
}

const WITHOUT_CAPA_BIAS: f64 = -1.7680666022703129;
#[rustfmt::skip]
const WITHOUT_CAPA: &[Term] = &[
    Term { index:  2, weight: 0.21607344973074485, log: true, cap: None },
    Term { index:  5, weight: 0.06718478941248063, log: true, cap: None },
    Term { index:  7, weight: -5.242215340507098, log: false, cap: None },
    Term { index:  8, weight: 0.0, log: false, cap: None },
    Term { index:  9, weight: -1.52708430744052, log: false, cap: None },
    Term { index: 10, weight: 0.32493496648058406, log: true, cap: None },
    Term { index: 11, weight: -1.4767765416603031, log: true, cap: None },
    Term { index: 12, weight: -0.44851564426537444, log: false, cap: None },
    Term { index: 13, weight: 0.7314802744197693, log: true, cap: None },
    Term { index: 14, weight: 2.130058012522905, log: false, cap: None },
    Term { index: 15, weight: 1.3063832779392537, log: false, cap: None },
    Term { index: 16, weight: -0.0969303411259992, log: true, cap: None },
    Term { index: 17, weight: -0.8437930608420684, log: true, cap: None },
    Term { index: 18, weight: 1.969274123687629, log: true, cap: None },
    Term { index: 19, weight: -0.4146438755861891, log: true, cap: None },
    Term { index: 20, weight: 1.387498175118734, log: true, cap: None },
    Term { index: 21, weight: 4.1691673783322365, log: true, cap: None },
    Term { index: 22, weight: 3.4957412555399863, log: true, cap: None },
    Term { index: 23, weight: 1.189785780255231, log: true, cap: None },
    Term { index: 24, weight: 0.47782174820427137, log: true, cap: None },
    Term { index: 25, weight: 0.0, log: true, cap: None },
    Term { index: 26, weight: 3.8177744756224055, log: true, cap: None },
    Term { index: 27, weight: 0.06771445294917312, log: true, cap: None },
    Term { index: 28, weight: -0.04948717898220137, log: true, cap: None },
    Term { index: 29, weight: -0.11974881461567356, log: true, cap: None },
    Term { index: 30, weight: -0.2849399254340674, log: false, cap: None },
    Term { index: 31, weight: 0.08195538234750667, log: false, cap: None },
];

const WITH_CAPA_BIAS: f64 = -3.436238641686747;
#[rustfmt::skip]
const WITH_CAPA: &[Term] = &[
    Term { index:  0, weight: 0.8617394271389095, log: true, cap: Some(256.0) },
    Term { index:  5, weight: -0.23053363963990944, log: true, cap: None },
    Term { index:  7, weight: -2.555541271702364, log: false, cap: None },
    Term { index:  8, weight: 0.0, log: false, cap: None },
    Term { index:  9, weight: -1.3555067713595281, log: false, cap: None },
    Term { index: 10, weight: 0.32272791099805176, log: true, cap: None },
    Term { index: 11, weight: -0.607761823492907, log: true, cap: None },
    Term { index: 12, weight: -0.727200637583288, log: false, cap: None },
    Term { index: 13, weight: 0.10128815738014012, log: true, cap: None },
    Term { index: 14, weight: 0.21526989931118054, log: false, cap: None },
    Term { index: 15, weight: 0.0, log: false, cap: None },
    Term { index: 16, weight: -0.2719165977904809, log: true, cap: None },
    Term { index: 17, weight: -0.8918945072216096, log: true, cap: None },
    Term { index: 18, weight: 1.7910498901671494, log: true, cap: None },
    Term { index: 19, weight: -0.7030260155162217, log: true, cap: None },
    Term { index: 20, weight: 0.15051992157909755, log: true, cap: None },
    Term { index: 21, weight: 2.2531683473510293, log: true, cap: None },
    Term { index: 22, weight: 1.9105622065037275, log: true, cap: None },
    Term { index: 23, weight: 0.0, log: true, cap: None },
    Term { index: 24, weight: -1.0143757939403995, log: true, cap: None },
    Term { index: 25, weight: 0.0, log: true, cap: None },
    Term { index: 26, weight: 1.495805927657798, log: true, cap: None },
    Term { index: 27, weight: 0.007190297781361757, log: true, cap: None },
    Term { index: 28, weight: -0.21390533423936944, log: true, cap: None },
    Term { index: 29, weight: -0.029937783724212755, log: true, cap: None },
    Term { index: 30, weight: -0.37348169385274227, log: false, cap: None },
    Term { index: 31, weight: -0.03864186078068298, log: false, cap: None },
    Term { index: 33, weight: 3.848571326708684, log: true, cap: None },
];
