# PERC Real-Data V1 Failure Surface

This is a deterministic, post hoc descriptive analysis of the archived provider
responses from GitHub Actions run `29672396546`. It does not change the sealed
campaign verdict, rescue invalid trials, or issue a feature claim.

## Bound Result

- Release: `perc-real-data-v1-run-29672396546`
- Release archive SHA-256: `1b9895b4069583090f088da248e03defda659d9376c9080588af70f3427a3f11`
- Evidence manifest SHA-256: `990564118e32a268993df63f81a4ccb13018c2ced36ca000d63ee9a2a66415ff`
- Evaluation SHA-256: `eb9f444774c6d1bacf4363fdea9801266c2ab5813605764ec044b9dbf439c3f2`
- WAL SHA-256: `96685cfff0445c0b3737dc1313b807f6170c53fa54cf03d2714faf2759098d35`
- Query ID: `perc.provider.failure_surface.v1`
- Analyzer SHA-256: `9d724789f4e840ddc548c43be9296eb523706b0290c864a6628f55d0e268b6b1`
- Derived failure-surface SHA-256: `44a752e84e718f6bf0ff97db702a9c131856cc7150b4c2e4387487da9e02d4e5`
- Campaign verdict: `independent_replication_metrics_not_passed`

The analyzer verified all 181 files named by the evidence manifest before
classifying any response.

## Findings

The run made 88 model calls for 80 planned trials. Of the 77 invalid trials:

- 76 were invalid because a model call ended with `finish_reason=length`.
- All 76 length-ended calls consumed the complete frozen 256-token output
  budget.
- 60 length-ended calls emitted no answer JSON because the response budget was
  consumed before answer content appeared.
- 16 length-ended calls emitted truncated JSON.
- The remaining invalid trial stopped normally and emitted complete,
  schema-valid, input-domain-valid JSON with the correct conclusion. It was
  rejected only because pretty-print whitespace made the provider bytes differ
  from the frozen compact canonical encoding.

Across all 88 calls, 12 emitted complete JSON. All 12 passed the commitment
schema and input-domain checks; 11 were accepted and one was rejected only for
wire-format noncanonicality. A conclusion field was observable in 24 complete
or partial responses; 23 matched the frozen correct option. This last count is
descriptive only: a field recovered from a truncated response is not a valid
commitment and remains invalid in every campaign denominator.

The failure concentration was strongly stratum-dependent:

| Stratum | Calls | Length | Stop | Frozen-valid calls |
| --- | ---: | ---: | ---: | ---: |
| temporal-reasoning | 21 | 20 | 1 | 1 |
| multi-session | 20 | 20 | 0 | 0 |
| knowledge-update | 20 | 20 | 0 | 0 |
| production-repo-learning-trace | 27 | 16 | 11 | 10 |

## Interpretation Boundary

The released run is evidence that PERC did not meet its frozen gates under this
provider, model, 256-token budget, and raw-byte canonicalization contract. The
failure surface shows that the measurement was dominated by output-budget and
wire-format incompatibility. It therefore does not isolate PERC efficacy and
does not establish that the feature fails on real data.

The same evidence also cannot establish that PERC works. Only three complete
pairs reached evaluation. Any successor must be a fresh preregistration. A
prospective successor should pilot the provider/model contract, allocate enough
budget for reasoning plus the structured answer or bind a non-reasoning mode,
and distinguish semantic JSON validation from deterministic post-parse
canonicalization while retaining duplicate-key rejection.

## Reproduce

Download and verify the public evidence archive, extract it, then run:

```bash
node scripts/diagnose-perc-provider-failure-surface.cjs \
  --bundle-root /path/to/extracted-release \
  --output /tmp/perc-failure-surface.json
```

The output must hash to the derived failure-surface SHA-256 above. The analyzer
does not include or emit provider reasoning text; it records only response
shape, frozen classification, token counts, and bounded prefix-conclusion
correctness.
