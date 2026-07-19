# PERC Real-Model Validation V1: R3 Remediation

Status: pre-seal remediation; zero campaign model calls and zero evidence events.

- `UNTRUSTED_GH_STUB_EARNS_FEATURE_CLAIM`: the local verifier now emits only a
  mechanical dossier with `feature_claim_issued: false`. It requires an explicit
  hash-pinned `gh` executable and inspects two offline attestations. No local
  executable can adjudicate social independence or award the final claim.
- `SAME_PRINCIPAL_ALIAS_CAN_EARN_INDEPENDENT_CLASS`: account inequality remains
  diagnostic. The final claim requires external authenticated adjudication of
  common control; the fixed public declaration is testimony, not proof.
- `REVIEWED_REVISION_IS_CALLER_SELECTED`: the verifier now accepts only the
  revision and curriculum in a sealed, externally anchored verification policy.
  The template remains deliberately unsealed until a reviewed public commit and
  verifier binary are available.
- `UNTRUSTED_ARCHIVE_EXTRACTED_BEFORE_ATTESTATION`: tar transport was removed.
  GitHub attests a regular-file manifest. Attestations are checked before the
  evidence directory is walked, and every allowed file path, size, and digest is
  compared to the attested manifest.
- `CI_ATTESTATION_RUNTIME_NOT_FROZEN`: every GitHub Action is pinned to a full
  commit, Node is pinned to `22.17.0`, and the GitHub image OS/version are bound
  into the WAL and evaluator result. The hosted image itself remains a disclosed
  platform dependency rather than a byte-identical runtime claim.
- `WAL_ACCEPTS_AMBIGUOUS_JSONL_ENCODINGS`: verification now requires exactly one
  canonical JSON object per non-terminal line. Blank records and duplicate-key
  encodings fail closed and are regression-tested.
- `PROVIDER_COMPLETION_HASH_NOT_FULLY_VERIFIED`: the evaluator now recomputes and
  checks `execution_completed.payload.commitment_sha256`.
- `VALID_PAIR_CONDITIONING_CAN_IMPROVE_LOCAL_RATES`: every planned positive and
  negative pair remains in the detector denominator. Invalid positives are false
  negatives and invalid negatives are false positives. Provider-invalid outputs
  are archived, independently classified, never retried, and do not abort the
  remaining curriculum; transport and identity failures still abort.

No runtime binding, provider call, seal, or feature claim is authorized until a
fresh-context R4 review approves these remediations and the public verification
policy is bound after the reviewed commit exists.
