# Duru.ai — Development Status

**Last updated:** 2026-12-12  
**Public repository:** `yirmidokuz29/duru-ai`  
**Public branch:** `main`  
**Development branch:** `phase-3.5-sync`

## Public release baseline

The source code currently published on `main` remains the public release baseline. Its README and changelog report the architecture and regression results verified for that published tree:

- 67 Python modules under `src/duru/`.
- 40 test modules and 422 passing tests in the published baseline.
- 421 passing tests in offline CI mode.
- Zero third-party runtime dependencies.
- `allow_paid = false`; xAI/Grok remains disabled.

These figures describe the public repository baseline only. They must not be silently replaced with results from a different local staging tree until the corresponding source and tests are published and verified in this repository.

## Private staging development

A separate local staging workspace is being used for Phase 3.5 work. According to the development handoff recorded on 2026-12-12:

- Groups 1–10 have been completed and locally committed in the staging repository.
- Group 11 has not yet been completed or accepted.
- The staging work includes architecture, memory/intelligence, provider/execution, runtime security, tests, OSS/CI hygiene, and documentation work.
- The staging commit history has not been pushed to this public repository.
- Therefore, completion of local staging groups does not mean those changes are already part of this public source tree.

## Security and provider status

- `allow_paid = false` remains the default policy.
- NVIDIA NIM and local Ollama remain the configured free/local fallback providers.
- Antigravity G082 remains fail-closed unless the required OS process/filesystem isolation is independently implemented and verified.
- xAI/Grok is a future integration target and remains disabled. No live Grok integration or paid API usage is claimed.
- Public documentation must not contain private AI-Memory content, personal data, local machine paths, credentials, runtime databases, logs, or backups.

## Publication rule

When the staging work is ready for public release:

1. Select only the verified source, tests, configuration templates, and public documentation intended for release.
2. Exclude private AI-Memory data, local configuration, secrets, machine-specific paths, runtime state, and backups.
3. Transfer the selected changes to a dedicated public branch.
4. Run the complete public regression suite and CI checks against that branch.
5. Update README (English and Turkish), CHANGELOG, and ROADMAP together using only results reproduced in the public repository.
6. Open a pull request for review. Do not claim a feature is released before its code and tests are present in the public branch.

This status page intentionally distinguishes private staging progress from the code currently available to public users.
