# Original incident investigation evidence

## Elastic Stack 9.5.7

[Successful hosted run 47643909520](https://github.com/amkh3780/observability-incident-lab/actions/runs/47643909520) · [Executed source](https://github.com/amkh3780/observability-incident-lab/tree/6d456fb00bfdde87c70f504b3d008888885405aa) · [Closed summary](elk/summary.json)

Original, visually reviewed Kibana screenshots use synthetic data. Cumulative requests/errors/phases: **40/0/1 → 80/20/2 → 120/20/3**. Each phase indexed exactly 40 events; phase error rates are **0%, 50%, 0%**. The incident remains in history after recovery. These functional samples do not measure production performance or availability.

### Baseline

![Baseline](elk/baseline-kibana.png)

### Synthetic error burst

![Synthetic error burst](elk/error-burst-kibana.png)

### Recovered requests, with incident history retained

![Recovered requests, with incident history retained](elk/recovery-kibana.png)

All six declared security checks and six cleanup assertions passed before artifact upload. Raw logs, environment files, private keys, credentials and browser state are excluded. PNG structure, dimensions, hashes and the exact artifact allowlist passed; original pixels were visually reviewed.

## Sentry

Hosted installation and UI verification are still in progress. No successful Sentry deployment or screenshot is claimed here yet.
