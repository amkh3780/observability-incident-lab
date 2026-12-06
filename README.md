# Observability Incident Lab

An independent portfolio lab for Elastic Stack log investigations and self-hosted Sentry error triage. Uses synthetic incidents, isolated private runtime credentials, bounded resources, and genuine dashboard evidence.

## Delivery status

Implementation is in progress. No deployment or screenshot is claimed until its rehearsal succeeds. ELK and Sentry run independently. Nothing here changes the infrastructure or history of the existing portfolio repositories.

## Security contract

Never commit environment files, private keys, cookies, tokens, database dumps, raw incident logs, browser storage, or generated configuration. Runtime files belong in ignored private directories. Published evidence must pass an explicit allowlist and secret checks. Use synthetic traffic only.

## Scope

- Elasticsearch, Logstash, Kibana: authenticated TLS, log redaction, bounded retention, investigation dashboards.
- Sentry: official self-hosted deployment, privacy-first SDK demo, error grouping and triage.
- Separate resource preflight and cleanup for each profile; screenshots captured from actual running tools.
