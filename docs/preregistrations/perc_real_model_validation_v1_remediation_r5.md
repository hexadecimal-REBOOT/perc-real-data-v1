# PERC Real-Model Validation V1: R5 Remediation

Status: pre-seal remediation; zero campaign model calls and zero evidence events.

The provider contract now requires the response-side `model` field to equal the
frozen requested model `deepseek-v4-pro` byte-for-byte. Family-prefix matching
was removed from the config, runner, and evaluator. Regression tests reject a
different V4-family model even when every other response field is valid.

Runtime contact remains forbidden pending a fresh R6 approval and the sealed,
externally anchored post-commit verification policy.
