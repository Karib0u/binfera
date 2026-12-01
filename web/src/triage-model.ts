export type TriageModel = {
  schema: "binfera-triage-v1.1";
  kind: "linear";
  input_features: string[];
  features: string[];
  log1p: number[];
  instruction_cap: number | null;
  bias: number;
  weights: number[];
};

const bits = new DataView(new ArrayBuffer(8));

// Range reduction keeps the atanh series argument within 0.172.
// Keep the arithmetic order in sync with the Python and Rust scorers.
function log1p(value: number): number {
  const total = 1 + value;
  bits.setFloat64(0, total);
  const high = bits.getUint32(0);
  let exponent = (high >>> 20) - 1023;
  bits.setUint32(0, (high & 0x000fffff) | 0x3ff00000);
  let mantissa = bits.getFloat64(0);
  if (mantissa > 1.4142135623730951) {
    mantissa *= 0.5;
    exponent += 1;
  }
  const z = (mantissa - 1) / (mantissa + 1);
  const square = z * z;
  let series = 0;
  for (let divisor = 23; divisor >= 3; divisor -= 2) {
    series = 1 / divisor + square * series;
  }
  const correction = (value - (total - 1)) / total;
  return (exponent * 0.6931471805599453 + (2 * z) * (1 + square * series)) + correction;
}

/** Pass the frozen feature layout in input_features order. Scores are logits. */
export function scorer(model: TriageModel) {
  const width = model.input_features.length;
  const logs = new Set(model.log1p);
  const terms = model.features.map((name, i) => ({
    index: model.input_features.indexOf(name),
    log: logs.has(i),
    cap: name === "instructions" ? model.instruction_cap : null,
    weight: model.weights[i],
  }));
  return (features: ArrayLike<number>, explain?: (name: string, value: number, contribution: number) => void): number => {
    if (features.length < width) {
      throw new RangeError(`expected at least ${width} features`);
    }
    for (let index = 0; index < width; index++) {
      const value = Math.fround(features[index]);
      if (!Number.isFinite(value) || value < 0) {
        throw new RangeError("features must be finite nonnegative float32 values");
      }
    }
    let score = model.bias;
    for (const { index, log, cap, weight } of terms) {
      let value = Math.fround(features[index]);
      if (cap !== null) value = Math.min(value, cap);
      if (value === 0 || weight === 0) continue;
      const contribution = weight * (log ? log1p(value) : value);
      score += contribution;
      if (contribution > 0) explain?.(model.input_features[index], value, contribution);
    }
    return score;
  };
}
