# Ethics and dual use

- Defensive use only. No exploit code, no bypass of shadow EPT, KASAN, reverse maps or oracle flags.
- Authorization first: local lab or documented permission on the host and any radio lab.
- Read-only observation; guests are never modified by any module.
- Human approval for freeze, revoke nested virtualization and terminate.
- Minimize data: raw logs are truncated to 256 bytes; no guest memory inspection.
- Coordinated disclosure for any vulnerability found while tuning.
- Publish architecture, not tuned production thresholds.
