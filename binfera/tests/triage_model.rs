#![allow(clippy::unwrap_used)]

use binfera::triage::{score, Model, FEATURES};

#[test]
fn python_logits_are_bit_exact() {
    let mut max_error = 0.0_f64;
    for (row, line) in include_str!("fixtures/triage/logits.csv")
        .lines()
        .enumerate()
    {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split(',').collect();
        let (values, logits) = fields.split_at(FEATURES.len());
        let values: Vec<f32> = values.iter().map(|value| value.parse().unwrap()).collect();
        for (model, expected) in [Model::LinearWithoutCapa, Model::LinearWithCapa]
            .into_iter()
            .zip(logits)
        {
            let bits = u64::from_str_radix(expected, 16).unwrap();
            let actual = score(model, &values).unwrap();
            max_error = max_error.max((actual - f64::from_bits(bits)).abs());
            assert_eq!(actual.to_bits(), bits, "fixture row {row}");
        }
    }
    assert!(max_error < 1e-12);
}
