# Authenticated ELK synthetic incident lab

This standalone profile uses actual Elasticsearch, Logstash and Kibana9.5.7.
All three official image indexes are digest-pinned in `images.lock.json` after
resolving the public Elastic registry challenge and checking manifest-byteSHA256.
The profile is Linuxamd64 and uses the free Basic license, with no trial, cloud
account, remote production connection or paid alerting feature.

## Run

Use a disposable Linuxamd64 host with Docker's local `/var/run/docker.sock`, a
nonroot operator, >=2CPUs, >=5GB available RAM and >=12GiB free disk. Do not run
this profile concurrently with the Sentry profile on a small host.

```sh
# OpenSSL and certutil (Ubuntu: libnss3-tools) must be installed.
export PLAYWRIGHT_BROWSERS_PATH="$PWD/build/browser-cache"
npm ci --ignore-scripts --no-audit --no-fund --prefix tools/elk
PLAYWRIGHT_BROWSERS_PATH="$PWD/build/browsers" npm exec --prefix tools/elk -- playwright install --with-deps chromium
PLAYWRIGHT_BROWSERS_PATH="$PWD/build/browsers" python3 tools/elk/run.py --output build/elk-evidence
```

The shared publication helper requires the repository's pinned Gitleaks binary;
install it using the security toolchain instructions. The rehearsal requires a
clean committed source tree. Offline checks:

```sh
python3 -m unittest discover -s tests -p 'test_elk*.py'
node --check tools/elk/capture.cjs
```

## Real scenario and assertions

The runner submits40synthetic events for each phase through Logstash's HTTPS
HTTP input: baseline0errors, error-burst20HTTP503events, recovery0errors. These
are deliberately generated incident records; no application failure, load
capacity, request-latency measurement or continuous uptime is claimed. The
`duration_ms` inputs are synthetic values, not measured request latencies.

Each input deliberately includes fresh private canaries in query strings,
raw messages, authorization/cookie headers, nested user data and unexpected
nested fields. A real Logstash Ruby filter builds a **new allowlisted event**;
unknown fields and raw message text are never forwarded to Elasticsearch.
Every actual indexed `_source` must match the exact generated identity, phase,
status and duration contract, contain only the eight permitted fields, and
contain none of the seven canaries. Entire search responses are also scanned.
Count mismatches, duplicates or canary leaks fail before screenshots publish.
Offline tests exercise the backend checker; hosted execution is the proof that
the actual Logstash filter produced those safe documents.

The real Kibana9.5Dashboards API creates ES|QL-backed count/error/phase metrics
and per-phase request/error-rate charts. Playwright opens that actual dashboard
using a separate readonly viewer over verified TLS. It checks all panel titles,
loaded data/counts, a real chart canvas and absence of visible canaries before
capturing original baseline/error-burst/recovery PNGs. No generated UI, static
chart, screenshot overlay or pixel replacement is used. Human visual review is
still required before committing original evidence to a gallery.

## Boundaries

- Fresh one-day CA/server certificates, admin/bootstrap credentials, writer,
  ingestion and viewer passwords are generated inside ignored `.runtime/`.
  Directories are0700; generated secret/configuration files are0600. No `.env`
  file is used. Each container sees only its own private configuration directory.
- Elasticsearch HTTP/transport, Logstash input/output and browser-to-Kibana
  connections use TLS. CA/hostname validation stays enabled. Ports publish only
  to127.0.0.1 with Docker-assigned ephemeral ports; this is not a network-isolation
  claim. Browser requests outside the owned TLS origin are blocked.
- The Logstash writer can only `create_doc` in the pre-created `incident-lab`
  index plus cluster monitoring for driver negotiation. It cannot search that
  index or read security users; actual403responses are required. The HTTP input
  has a distinct credential. The viewer can read the synthetic index and Kibana
  features; attempts to write an index document or create a dashboard must403.
  Unauthenticated Elasticsearch, Logstash and Kibana API calls must return401.
- Elasticsearch has2GiB/1.5CPU, Logstash1GiB/1CPU and Kibana1.5GiB/1.5CPU limits;
  runtime service processes use the unprivileged operator UID, drop capabilities
  and disallow privilege escalation. One temporary128MiB/0.5CPU root init only
  sets ownership of this run's three newly labelled data volumes. Memory-mapped
  storage is disabled instead of changing host `vm.max_map_count`.
- The synthetic index has one shard, zero replicas and an explicit ILM delete
  phase after one day. The policy is read back and verified; the short rehearsal
  **does not claim to observe one-day expiry**. Only120events are submitted.
  Data volumes and bounded Docker logs are removed at teardown regardless.
- Every run has unique labelled containers, volumes and one network. Cleanup
  checks labels before deleting, continues independent steps after errors, and
  removes runtime credentials even after failures. Only newly introduced exact
  pinned image references are removed, without force; existing images remain.
  There is no global prune, global certificate trust edit or external database.
- Chromium's actual detached PID/starttime/unique marker and groups are checked
  independently; cleanup never uses broad `pkill`. Private browser profiles,
  configuration, raw logs, source events and credentials never enter artifacts.

Only after all phases and cleanup pass does the shared closed-schema publisher
produce `summary.json` plus exactly three original Kibana PNGs under ignored
`build/elk-evidence/`. It validates sourceSHA, fields/counts, file allowlists and
PNG structure, then scans the safe JSON. Structural PNG validation does not
constitute OCR or comprehensive pixel-secret detection.

This is a non-HA, single-node functional pipeline demonstration with synthetic
data. Retention configuration, credential boundaries and scenario assertions
are separate evidence from production performance, availability or compliance.

Official references: [Docker configuration](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-configure),
[secure Logstash output](https://www.elastic.co/docs/reference/logstash/secure-connection),
[HTTP input TLS/auth](https://www.elastic.co/docs/reference/logstash/plugins/plugins-inputs-http),
[GA9.5dashboard API](https://www.elastic.co/docs/api/kibana/group/endpoint-dashboards).
