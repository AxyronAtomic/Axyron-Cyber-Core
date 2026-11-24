# SOC case prioritization

`security.soc.prioritization.build_priority_queue` builds a deterministic,
principal-scoped analyst queue from the durable case and finding store.

## Scoring model

The score is a 0–100 workflow heuristic:

| Factor | Weight | Meaning |
|---|---:|---|
| Effective severity | 45% | Highest severity among case and findings, normalized across five levels |
| Confidence | 25% | Highest finding confidence; zero when no findings exist |
| Freshness | 15% | Linear decay from full weight at update time to zero at 72 hours |
| Corroboration | 15% | Finding count normalized to saturation at five findings |

Scores are rounded to the nearest integer. Priority bands are critical (85–100),
high (65–84), medium (40–64), and low (0–39). Ties are stable: most recently
updated first, then case ID.

## Safety boundaries

The queue is filtered by principal using the case store's scoped retrieval API.
Status filters and result limits are bounded. A case with 1,000 findings is
rejected rather than scored from a potentially truncated sample.

This score is not a probability, finding-veracity decision, SLA guarantee, or
response authorization. It does not trigger containment, close cases, or change
stored records. Human analysts remain responsible for validating context and
choosing actions. The caller must supply the authenticated principal ID from the
security boundary; the store does not authenticate it.
