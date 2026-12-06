# Original incident investigation evidence

All captures show actual running applications with synthetic data. Original PNG hashes, dimensions, phase counts, checks and cleanup results are in each closed summary. Every workflow below completed successfully at the exact recorded source revision.

## Elastic Stack 9.5.7

[Hosted rehearsal](https://github.com/amkh3780/observability-incident-lab/actions/runs/47643909520) · [Executed source](https://github.com/amkh3780/observability-incident-lab/tree/6d456fb00bfdde87c70f504b3d008888885405aa) · [Validated summary](elk/summary.json)

| Phase | Submitted / indexed | Synthetic errors | Phase error rate |
| --- | --- | --- | --- |
| baseline | 40 / 40 | 0 | 0% |
| error-burst | 40 / 40 | 20 | 50% |
| recovery | 40 / 40 | 0 | 0% |

KPI totals accumulate across phases: 40 → 80 → 120 requests and 0 → 20 → 20 errors. Recovery means zero errors in the new recovery phase. Durations and error rates are synthetic functional samples, not measured production capacity or availability.

### Baseline: authenticated readonly Kibana dashboard

![Baseline: authenticated readonly Kibana dashboard](elk/baseline-kibana.png)

### Incident: synthetic error burst

![Incident: synthetic error burst](elk/error-burst-kibana.png)

### Recovery: new requests succeed; incident remains visible in phase history

![Recovery: new requests succeed; incident remains visible in phase history](elk/recovery-kibana.png)

## Sentry 26.11.0: errors-only

[Hosted rehearsal](https://github.com/amkh3780/observability-incident-lab/actions/runs/47655869458) · [Executed source](https://github.com/amkh3780/observability-incident-lab/tree/360b176ec85b7ea04fd92fd8336b81b6e1f8b62f) · [Validated summary](sentry/summary.json)

Synthetic Node SDK exceptions use an explicit shared fingerprint. The real issue list establishes ingestion/grouping; the issue detail shows the resolved state after a verified status mutation. Before transport, the SDK rebuilds each event from a small allowlist. Stored-event inspection verifies that the generated private canary is absent.

The supported errors-only profile excludes traces, profiles and replay. Measured preflight resources: 4 CPUs, 14719 MiB available RAM and 67.963 GiB free disk after swap allocation. These are resource prerequisites, not performance results.

### Actual grouped synthetic issue

![Actual grouped synthetic issue](sentry/sentry-issues.png)

### Actual resolved issue detail

![Actual resolved issue detail](sentry/sentry-issue-detail.png)

## Publication and cleanup

Both reports require every declared security check and cleanup result to pass before artifact upload. Only the exact original screenshots and aggregate summaries are published. Raw logs, server configuration, credentials, signing keys, cookies, browser state and runtime source archives are excluded.

ELK verifies removal of owned containers, network, volumes, newly pulled images, browsers and private runtime. Sentry verifies owned containers, network, volumes, browsers, private runtime and allocated swap; image layers/build cache can remain until its disposable VM is discarded. Heavy profiles were run on separate hosted VMs, not the operator's workstation.

PNG structure, metadata and hashes are validated automatically. Visual review checked the actual dashboard rendering and visible content; no comprehensive detection of secrets drawn into pixels is claimed.
