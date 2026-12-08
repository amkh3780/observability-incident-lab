# Observability Incident Lab

[![Static security validation](https://github.com/amkh3780/observability-incident-lab/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/amkh3780/observability-incident-lab/actions/workflows/validate.yml)

Disposable incident-response exercises for authenticated Elastic Stack log investigations and official self-hosted Sentry error triage, and local browser telemetry with OpenReplay and Sentry. The data is synthetic; dashboard captures come from actual application UIs.

[Evidence gallery](docs/evidence/README.md) · [Design boundaries](docs/design.md) · [ELK profile](profiles/elk/README.md) · [Sentry profile](profiles/sentry/README.md) · [Local OpenReplay profile](profiles/replay/README.md)

## What the lab exercises

| Profile | Incident exercise | Evidence |
| --- | --- | --- |
| Elastic Stack 9.5.7 | 40 baseline requests → 40 burst requests including 20 synthetic 503 errors → 40 recovered requests | Three native Kibana dashboard captures; exact per-phase backend counts and redaction checks |
| Sentry 26.11.0, errors-only | Three synthetic SDK exceptions with an explicit shared fingerprint → grouped issue → resolved issue | Actual issue list and resolved issue detail; SDK and stored-event privacy checks |
| Local OpenReplay and Sentry SDKs | Checkout outage → recovery → retry after a committed response is lost | Verified SDK payloads, original browser images and walkthrough |
| Native local OpenReplay and Sentry | Replay the checkout incident in OpenReplay and triage grouped SDK errors in Sentry | [Native walkthrough, five dashboard captures and test reports](docs/evidence/native-local/README.md) |

These are functional investigations. Synthetic durations and error rates do not measure production capacity, availability, or an optimization speedup. Errors-only excludes tracing, profiling and session replay. ELK images are pinned by digest; Sentry installer source is pinned by commit and archive SHA256, with separately digest-pinned Nginx 1.31.10 and Relay 26.11.0 overrides; the other upstream image release tags remain mutable.

```mermaid
flowchart LR
  Logs[Synthetic request logs] --> L[Logstash over TLS]
  L --> R[Allowlist redaction]
  R --> E[Elasticsearch: strict mapping and retention]
  E --> K[Readonly Kibana investigation]
  Errors[Synthetic SDK exceptions] --> F[Privacy filter]
  F --> S[Self-hosted Sentry over TLS]
  S --> T[Group and resolve issue]
```

## Rehearse

The manual **ELK incident rehearsal** and **SENTRY incident rehearsal** workflows run separately on fresh Ubuntu GitHub-hosted VMs, with read-only repository permission and no repository secrets. Static validation runs on every push and pull request. Issue branches and passing required checks protect `main`.

```sh
gh workflow run elk-rehearsal.yml --repo amkh3780/observability-incident-lab --ref main
gh workflow run sentry-rehearsal.yml --repo amkh3780/observability-incident-lab --ref main
```

For resource requirements and implementation details, read each profile above. Sentry intentionally rejects local and shared runners: its official installer uses fixed external-volume names. The wrapper claims fresh volumes explicitly, verifies ownership and checks cleanup. It does not prune an existing Docker daemon or modify the operator's workstation.

For the separate loopback browser exercise and video recording, follow the [local rehearsal runbook](profiles/replay/README.md).

## Publication boundary

- Fresh runtime passwords, TLS keys, server configuration, cookies, browser profiles and raw logs stay in private ignored directories.
- Full-tree and full-history Gitleaks/path gates reject secrets and private files, including deleted secrets and environment templates.
- Runtime checks verify authentication, backend privacy and exact owned-resource cleanup before artifacts are emitted.
- The artifact gate accepts only exact PNG filenames and a closed aggregate JSON schema, verifies PNG structure, dimensions and hashes, and runs Gitleaks again.
- Screenshots are visually reviewed before Git publication. Pixel checks are not claimed to detect arbitrary secrets drawn into images.

## Related portfolio projects

- [DevOps Platform Lab](https://github.com/amkh3780/devops-platform-lab): real Argo CD reconciliation, self-heal and Git revert scenarios.
- [Ticketing DevOps Lab](https://github.com/amkh3780/Ticketing-DevOps-Lab): authentication, service failure/recovery, backup/restore and metrics.
