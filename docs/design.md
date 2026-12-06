# Design and evidence boundaries

This repository investigates the same synthetic application incident from two independent toolchains. It does not import user traffic, production credentials or logs from previous projects.

## Elastic Stack

A small TLS-authenticated Elasticsearch, Logstash and Kibana deployment receives baseline traffic, an error burst and a recovery phase. The pipeline removes sensitive fields before indexing. Assertions inspect ingested documents before screenshot publication. Retention and service resources are bounded. Screenshots must show the actual Kibana application, with aggregate synthetic data only.

## Sentry

Use a reviewed, immutable official self-hosted release with installer issue reporting and beacons disabled. Generate synthetic exceptions with default PII collection disabled and a strict event scrubber. Screenshots must show actual issue grouping and triage. The full upstream deployment requires four CPUs and 16 GB RAM; the officially supported errors-only profile has a lower installer floor of two CPUs and 7,000 MiB RAM. This lab targets errors-only (issue grouping and triage, excluding traces, profiling and replay), retains a 16 GiB swap requirement and requires 20 GiB free disk after swap allocation. Downloaded images and installation also need headroom. Resource checks must pass before starting services. The two profiles do not run concurrently on one host.

## Runtime ownership

All credentials, TLS keys, generated configuration and browser profiles live in private ignored runtime directories. Never upload runtime files or failure logs as Actions artifacts. Every container/volume/process created by a rehearsal must be uniquely owned and removed on failure as well as success. The default local machine is not a disposable host: do not change its swap, sysctls, global trust store or Docker configuration.

Manual rehearsal workflows use fresh GitHub-hosted virtual machines with read-only repository permission and no repository secrets. Hosted capacity is checked directly; documented runner storage is a lower bound, not a promise that a complete Sentry deployment will fit.

## Publication

Static CI validates source and the full Git history for secrets. Runtime publication uses an exact file allowlist, closed JSON schema, PNG dimensions and hashes, and verified cleanup. Screenshots are original application captures, never reconstructed dashboards. Failure to start a profile is reported as a limitation, not successful portfolio experience.

## Official references

- [Elastic Docker Compose installation](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose)
- [Sentry self-hosted requirements](https://develop.sentry.dev/self-hosted/)
- [GitHub-hosted runner resources](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

- [Official Sentry errors-only mode](https://develop.sentry.dev/self-hosted/optional-features/errors-only/)
