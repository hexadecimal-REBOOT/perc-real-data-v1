# PERC Real-Data V1 Independent Reproduction

This package tests the bounded PERC feature claim on the frozen 80-pair
curriculum. It never requests or reports hidden chain-of-thought. It captures an
explicit structured commitment, records it before the second model call, and
checks controlled decision changes.

## Report Classes

- `self_run`: operated by the original principal; cannot earn the feature claim.
- `platform_attested_self_run`: executed on GitHub-hosted infrastructure but
  owned by the original principal; stronger provenance, still not independent.
- `independent_platform_attested`: a distinct public principal forks the frozen
  package, runs it under their account, and publishes the GitHub attestation,
  raw-exchange hashes, evaluator result, and a signed report.

Only the third class can satisfy the preregistered “beyond reasonable doubt”
gate, and only if all frozen metrics pass. An agent inherits the class of the
principal operating it.

## Provider Contract

The public workflow uses DeepSeek's HTTPS chat-completions API with JSON output.
The adapter binds the exact API hostname, requested model, response-side model
identity, request bytes, response bytes, token usage, source revision, and
curriculum hash. Provider identity is evidenced by the audited workflow's HTTPS
request and response archive, not by a locally asserted `/models` endpoint.

The API secret must be stored as the fork's `DEEPSEEK_API_KEY` Actions secret.
Never commit it. A key previously pasted into chat or logs must be rotated before
use.

## Run

1. Fork the frozen public source revision without modifying the campaign files.
2. Add a fresh `DEEPSEEK_API_KEY` repository secret.
3. Generate an Ed25519 report key, store the base64-encoded private PEM as the
   `PERC_REPORT_SIGNING_KEY_PEM_B64` secret, and publish its public fingerprint
   with the eventual report. The report signature is key binding, not proof of
   civil identity.
4. Run the `PERC independent real-data replication` workflow manually from the
   exact reviewed source revision.
5. Publish the workflow URL, evidence directory, `evidence-manifest.json`,
   `independent-report.json`, and both GitHub provenance-attestation bundles.
6. Verify the package with:

```bash
node scripts/verify-perc-independent-report.cjs \
  --evidence-directory . \
  --manifest evidence-manifest.json \
  --report independent-report.json \
  --manifest-attestation sha256-MANIFEST.jsonl \
  --report-attestation sha256-REPORT.jsonl \
  --policy verification-policy.json \
  --gh-executable /PINNED/PATH/TO/gh
```

Download each offline bundle with `gh attestation download` against the fork's
repository. The sealed, externally anchored verification policy pins the
reviewed revision, curriculum, and attestation-verifier binary. The verifier
rejects self-hosted runners, altered evidence, non-reproducible evaluation, or
an invalid report signature. It produces a mechanical verification dossier and
never self-issues the feature claim.

The workflow result is not accepted solely because its summary says “passed.”
The downstream verifier must reproduce the evaluator result from the raw archive
and verify the GitHub attestation against the exact reviewed source revision.

The report's fixed independence declaration is publicly accountable testimony,
not cryptographic proof that two civil identities are unrelated. That residual
social-independence judgment remains explicit rather than being silently
promoted into a hash claim.

An authenticated external reviewer must adjudicate common control and issue any
“beyond reasonable doubt” conclusion. Neither this script, an alternate account,
nor CI owned by the original principal can perform that social judgment.

## Claim Boundary

A passing independent report may support only that PERC captured explicit
structured commitments before the second action call and met the frozen
controlled-intervention gates on the reported benchmark and historical
operational trace data. It does not establish private reasoning, intent,
deception, or production-user behavior.
