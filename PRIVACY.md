# Privacy Notice

This open-source benchmark harness collects **zero telemetry**, **zero analytics**, and **zero personal data**.

- All test traffic stays strictly inside your local Docker network (`pqc_lab`).
- Generated `results/results.json` and `results/results.csv` files remain on your machine/Codespace unless you explicitly choose to share or commit them.
- Ephemeral test certificates and private keys are generated locally inside `certs/` and excluded via `.gitignore`.
