# Simulacro

[Español](README.md) · **English**

A fire drill for the cloud: it attacks an Azure lab with real techniques, checks whether the alert fires, and blocks changes that break a detection.

> **Status:** finished, all three phases done. All 10 planned attacks are detected with a real attack; one button installs the rule, attacks, checks the alert and cleans up (the five Entra ID ones by hand). Four of them are also tried with a variant, to see whether the rule holds. The results feed a dashboard and a management report. First detection: 29 December 2026.
>
> The lab was taken down in January 2027 so no resources were left running, and the button is disabled. It can be rebuilt with the [setup guide](docs/PUESTA-EN-MARCHA.md) (in Spanish). The offline tests still run on every change.

| Attack | Run | Log delay | Alert delay | Verdict |
|---|---|---|---|---|
| Delete a lock | Manual, 29 Dec 2026 | 4.1 min | 10.0 min | Detected |
| Delete a lock | From GitHub, 29 Dec 2026 | 7.9 min | 10.7 min | Detected |
| Export a disk | Manual, 30 Dec 2026 | 2.5 min | 9.2 min | Detected |
| Backdoor an identity | Manual, 1 Jan 2027 | 8.7 min | 12.3 min | Detected |
| Run commands on a VM | Manual, 1 Jan 2027 | 2.8 min | 12.5 min | Detected |
| Run code through a VM extension | Manual, 1 Jan 2027 | 5.7 min | 12.3 min | Detected |
| Generate a link to storage | Manual, 1 Jan 2027 | 7.3 min | 11.9 min | Detected |
| Add a password to an application | Manual, 1 Jan 2027 | 3.9 min | 9.0 min | Detected |
| Add a password to a service principal | Manual, 1 Jan 2027 | 3.5 min | 9.0 min | Detected |
| Backdoor an application (FIC) | Manual, 1 Jan 2027 | 2.4 min | 12.4 min | Detected |
| Take over every subscription | Manual, 1 Jan 2027 | 2.8 min | 5.1 min | Detected |

**Variants.** Trying four attacks by another route with a similar effect exposed three blind spots. Two were closed by widening the rule; the lock one is left on purpose:

| Rule | Variant tried | Before | Now |
|---|---|---|---|
| Run commands on a VM | `runCommands/write` instead of `runCommand` | Caught | Caught |
| Export a disk | Export a snapshot of the disk instead | Escaped | **Caught** |
| Generate a link to storage | Ask for an account SAS, no keys | Escaped | **Caught** |
| Delete a lock | Downgrade it to "cannot delete" (`locks/write`) | Escapes | Escapes (on purpose) |

The lock is not covered because creating a legitimate lock is the same operation (`locks/write`): the rule would fire on those too. Downgrading it allows changing the resource, but not deleting it. A rule's "resistance" — how many of those forms it catches — is measured by `simulacro resistencia` with real attacks.

Still untested: a link signed with a user identity, which needs neither the keys nor `ListAccountSas`.

The full history, failed attempts included, is in [`resultados/`](resultados/). It feeds the [management report](docs/INFORME.md) and the dashboard (`docs/panel.html`, open it in a browser), both in Spanish.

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

Some legitimate activity leaves the same trace as an attack. It is saved in `falsos-conocidos.json`, and `validar` counts it instead of hiding it.

- **Federated credential:** connecting GitHub to Azure fires the rule. Azure Activity doesn't say which issuer is trusted; the Entra ID audit log does.
- **Storage account keys:** Terraform requested them 8 times to create and delete a single account.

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
