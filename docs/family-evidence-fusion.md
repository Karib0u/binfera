# Family evidence fusion v1

## Starter pre-flight

Before integration, the frozen fusion-v1 Rust extractor and scorer evaluated
`bench-starter-web-22mib.bxfam` against `v3/build/malware-holdout.ndjson.gz` and
`v3/holdout.ndjson.gz`. The model used its original raw logit cutoff of
`-0.16824392087614332` (52.46% calibrated probability). Precision and recall
use the malware cohort. Both policies made zero calls on the 155 benign samples.

| Malware cohort | Policy | Precision | Recall | Correct | Wrong | Abstained |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Unpacked or unpacked dump (2,274) | Four-band code | 92.26% | 28.32% | 644 | 54 | 1,576 |
| Unpacked or unpacked dump (2,274) | Frozen fusion | 92.30% | 32.15% | 731 | 61 | 1,482 |
| All malware (2,429) | Four-band code | 92.30% | 26.64% | 647 | 54 | 1,728 |
| All malware (2,429) | Frozen fusion | 91.95% | 30.55% | 742 | 65 | 1,622 |

Starter uses the frozen threshold. It improves both metrics on the unpacked
cohort used for the Starter baseline. Including packed samples trades 0.35
percentage points of precision for 3.91 points of recall. The holdouts were
used to evaluate the existing operating point.

- Starter benchmark pack SHA-256 `eb9106d3aac9ac626d51a247dcc0e53fa5219f230036d90f7ebf2d195e67825c`
- Frozen logistic SHA-256 `fa1b4c54d0bd44b6da17f332f79449e54ab7aae74c77e5ca6d689a370b1b08ce`

## Integrated verdict

The frozen model scores the five strongest code candidates and five strongest
string candidates, plus the four-band and eight-band code winners. The matcher
keeps the existing code breakdown and per-function matches. The verdict names
which channels matched the winning family, and up to three reasons ordered by
their positive contribution to the logit. Shared strings count as string
evidence when the family is among their attributions.

The verdict is available when a single family-bearing pack supplies code, a
malware string index and a Trusted string filter, and the query supplies
extracted strings. Trusted-only overlays can mask evidence from the base pack.
BXFAM002, standalone Trusted overlays and stacks with multiple malware indices
continue to report their existing attribution without a calibrated verdict.

The integrated decision abstains when candidates have equal logits within
`1e-12` or when rank flags alone distinguish identical feature vectors. This
abstained on one additional wrong unpacked call and one additional wrong
packed call on Starter. On the unpacked cohort the integrated result was
**92.41% precision, 32.15% recall, and 0/155 benign false positives**. On all
malware the result was 92.17% precision and 30.55% recall. The Full Pro pack
reached 94.57% precision, 67.37% recall, and 0/155 benign false positives on the
same unpacked and benign cohorts. Four-band code decisions and confidence for
calls shared with the reference scorer agreed on every row on both packs.
