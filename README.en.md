# Simulacro

[Español](README.md) · **English**

A fire drill for the cloud: it attacks an Azure lab with real techniques, checks whether the alert fires, and blocks changes that break a detection.

> **Status:** first detection proven with a real attack on 29 December 2026. Phase 1 done, phase 2 under way with 5 of 10 attacks: one button installs the rule, attacks, checks the alert and cleans up.

| Attack | Run | Log delay | Alert delay | Verdict |
|---|---|---|---|---|
| Delete a lock | Manual, 29 Dec 2026 | 4.1 min | 10.0 min | Detected |
| Delete a lock | From GitHub, 29 Dec 2026 | 7.9 min | 10.7 min | Detected |
| Export a disk | Manual, 30 Dec 2026 | 2.5 min | 9.2 min | Detected |
| Backdoor an identity | Manual, 1 Jan 2027 | 8.7 min | 12.3 min | Detected |
| Run commands on a VM | Manual, 1 Jan 2027 | 2.8 min | 12.5 min | Detected |
| Run code through a VM extension | Manual, 1 Jan 2027 | 5.7 min | 12.3 min | Detected |

## The problem

Many companies have alerts but don't know whether they work. Nobody tests them until there is an incident, and a small change can break them unnoticed.

## How it works

```mermaid
flowchart LR
    A[Change on GitHub] --> B{Does the rule detect<br/>the saved attack?}
    B -- No --> X[Blocked]
    B -- Yes --> C[Accepted]
    C -. manual .-> D[Stratus attacks<br/>the lab]
    D --> E[Azure Activity]
    E --> F[Sentinel rule]
    F --> G{Evaluator}
    G --> H[Verdict<br/>and timings]
    D --> I[Cleanup, always]
```

The evaluator returns one of three verdicts:

- **Detected:** the alert fired and carries the same `CorrelationId` as the attack.
- **Not detected:** Azure logged the attack and the rule did not fire.
- **Inconclusive:** the log did not arrive in time, so the rule cannot be judged.

## Known false positives

Azure doesn't log which issuer a federated credential trusts. Connecting GitHub to Azure therefore leaves the same trace as the backdoor, and the rule fires on both. The two cases from this lab are saved, and `validar` counts them instead of hiding them.

## The gate in action

In [this pull request](https://github.com/Ruben-PO/simulacro/pull/4) the disk rule looks for `Completed` instead of `Success`. It looks right, but it would stop detecting a stolen disk. The check fails and GitHub won't let it be merged.

## Try it without Azure

You need [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run simulacro validar   # test every rule against saved logs
uv run pytest
```

To see the gate at work, change `LOCKS/DELETE` in `reglas/azure_activity_bloqueo_eliminado.yml` and run `validar` again.

## Built with

Sigma and pySigma, Microsoft Sentinel (KQL), Stratus Red Team, Terraform, GitHub Actions with OIDC, and Python. The [setup guide](docs/PUESTA-EN-MARCHA.md) and the [plan](docs/PLAN.md) are in Spanish.

## Warning

It launches real attacks. Use it only in an empty subscription you own. It refuses to attack unless it finds the `simulacro=laboratorio` tag set by Terraform.

## License

[MIT](LICENSE)
