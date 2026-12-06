# Official self-hosted Sentry: errors-only rehearsal

This profile uses official Sentry self-hosted **26.11.0**, commit
`ed4000de385bcd8393f588b28bd320d512b2f165`. The archive checksum is verified
before safe extraction or execution. No script is piped from the network into a
shell. `source.lock.json` records the immutable source archive; upstream image
release tags remain mutable except for the narrow Nginx and Relay overrides below, so this
is not an all-images-digest-pinned stack.


`image-overrides.lock.json` overrides only the upstream `nginx:1.31.8-alpine`
with the official **1.31.10-alpine** image pinned by its registry index digest.
The [hosted registry probe](https://github.com/amkh3780/observability-incident-lab/actions/runs/47645242425)
verified the registry bytes and index/amd64/config digests; both original and
patched image metadata specify `Config.User=root`. The TLS key remains mode
0600 and is mounted read-only. This is a dependency patch, not a diagnosis or
claim that the previous startup failure was caused by key permissions.

The [official Nginx advisory index](https://nginx.org/en/security_advisories.html)
lists HTTP/2 memory corruption [CVE-2026-123007](https://my.f5.com/manage/s/article/K000163926)
and resolver use-after-free [CVE-2026-123634](https://my.f5.com/manage/s/article/K000163925)
as fixed in 1.31.9+, and TLS 1.3 early-data excessive CPU usage
[CVE-2026-132779](https://my.f5.com/manage/s/article/K000163947) as fixed in
1.31.10+. Applicability depends on enabled features. This patch does not imply a
complete vulnerability audit of the remaining upstream stack. The immutable
Sentry source archive/checksum and its errors-only profile remain unchanged.


`relay-volume-contract.json` records a second narrow compatibility override.
The [official Relay 26.11.0 Dockerfile](https://github.com/getsentry/relay/blob/26.11.0/Dockerfile.release)
declares `VOLUME ["/etc/relay", "/work"]`; upstream Compose only binds its private
configuration at the child `/work/.relay`. The lab explicitly mounts two named,
owner-labeled parent volumes at `/etc/relay` and `/work`, preserving that exact
read-only child bind. Docker initializes the parent volumes from the image's
existing directory contents/ownership. These declarations prevent two otherwise
anonymous mounts; they do not authorize any generic anonymous or foreign volume.
The source checksum is recorded separately from the unchanged Sentry archive.
Anonymous GHCR registry inspection independently confirmed those exact image
volume paths and verified index/config bytes. The private `.env` pins only
`RELAY_IMAGE` to that recorded release index digest, and resolved Compose output
must match it before installation. Other upstream images remain unchanged.

The officially supported `errors-only` profile includes Issues, Alerts,
Integrations, Dashboards, Releases and Errors. This lab verifies a small subset:
real SDK exception ingestion, grouping, privacy filtering and issue resolution
visible in Sentry's actual UI. Traces, profiles, replay, production capacity,
notification delivery and service availability are outside its claims.

The capture explicitly selects the synthetic project, environment and a 14-day
window. It verifies the grouped issue through both the project API and the
organization API used by the native feed, then requires the actual visible
exception message and resolved status. Browser failure diagnostics retain only
closed route/status categories, bounded row counts and fixed JavaScript error
types; response bodies, page text, URLs and error messages are not published.
The native project bootstrap must include the expected accessible project.
Organization-feed diagnostics remain separate from background project polling;
ordering is explicitly by date. A single bounded re-navigation retries the
original filters if the first visible-message wait times out.
First-use coachmarks and the issue-detail welcome dialog are dismissed through
their real **Got It** and **Maybe later** buttons. The capture waits for them to
disappear and repeats the visible message/status assertions before saving each
original PNG; it never hides DOM elements or edits screenshot pixels.

```sh
export PLAYWRIGHT_BROWSERS_PATH="$(pwd)/build/browser-cache"
npm ci --prefix tools/sentry --no-audit --no-fund
tools/sentry/node_modules/.bin/playwright install --with-deps chromium
# Only on a fresh disposable GitHub-hosted Linux runner:
python3 tools/sentry/run.py --output build/sentry-evidence
```

The installer and runtime use the same absolute `build/browser-cache` location.
The runner sets it independently of its private HOME and verifies the installed
Chromium executable before any expensive stack installation. The workflow must
set this variable during Playwright installation as shown above.

Requirements: Linux x86-64-v3/AVX2, Docker/Compose at the official minimum,
Python/PyYAML, Node 22+, OpenSSL and `libnss3-tools`. The pinned installer's
errors-only floor is 2 CPUs and 7000 MiB RAM. Our gate requires another 1 GiB
available memory headroom, 16 GiB swap and 20 GiB free disk **after** allocating
any additional swap. GB and GiB are not silently interchanged. The full-stack
documentation's 16 GB RAM recommendation is not reinterpreted as a claim about
this smaller supported profile. Actual resource measurements are printed first.
An undersized runner fails before installation; no preinstalled software is
deleted to manufacture free disk. Local execution is rejected.

## Reviewed upstream installer boundary

The source-pinned `install.sh` sources only its reviewed archive's `install/`
scripts. Its stages check versions, pull release images, stop its Compose
project, create volumes/configuration, generate Relay and server keys, build
local images, bootstrap databases/queues/S3 and migrate schemas. The lab passes
`--skip-user-creation --no-report-self-hosted-issues
--apply-automatic-config-updates`, sets `REPORT_SELF_HOSTED_ISSUES=0`, and adds
`SENTRY_BEACON=False`, `SENTRY_AIR_GAP=True`, disabled explicit external SDK DSN targets and a
dummy mail backend before installation. Optional CDN asset setup, GeoIP account
updates and custom-CA downloads are not enabled. Image/package downloads still
contact their registries; no claim of network disconnection is made.

The official installer hardcodes six external volumes (`sentry-clickhouse`,
`sentry-data`, `sentry-kafka`, `sentry-postgres`, `sentry-redis`,
`sentry-seaweedfs`) and legacy migration names. A unique Compose project alone
does not isolate them. Therefore this runner **requires an initially empty
container/volume daemon on a fresh GitHub-hosted VM**. It precreates the six external volumes with a unique owner label, verifies
that ownership, and gives declared internal volumes the same label. Container
and network operations use the exact unique Compose project; external-volume
deletion additionally requires the owner label. It checks owned-resource absence. It never uses global Docker prune. It must not be used on a
shared/self-hosted runner or an operator's workstation.

All generated `.env`, Relay credentials, server keys, fresh login credentials,
browser state, logs and installer tree remain under a mode-0700 ignored runtime
directory. The superuser password is supplied through CLI stdin, not command
arguments. Default server, RPC and S3 credentials are replaced consistently with fresh
random values in the private installer/configuration. Internal PostgreSQL keeps
upstream trust authentication on the unexposed Compose network. Effective server
monitoring/beacon settings are queried after startup. Nginx retains internal HTTP for health checks but publishes only
loopback HTTPS with a fresh certificate. The SDK and private browser trust that
certificate; browser requests outside the exact owned TLS origin are blocked; TLS verification is never disabled. The UI capture avoids settings,
DSN and credential screens. Screenshots require human visual review before Git
publication even after backend privacy canaries pass.

Successful evidence is emitted only after owned containers, volumes, network,
browser groups, private files and any allocated swap are verified absent. The
closed publication helper permits only two original PNGs and a safe aggregate
summary. Shared image layers/build cache can remain on the disposable VM. Failed
or blocked runs must not be described as successful deployment evidence.

Official references: [self-hosted requirements and monitoring](https://develop.sentry.dev/self-hosted/),
[errors-only scope](https://develop.sentry.dev/self-hosted/optional-features/errors-only/),
[pinned installer](https://github.com/getsentry/self-hosted/blob/ed4000de385bcd8393f588b28bd320d512b2f165/install.sh).

Startup failures produce only fixed service/state/health/error-category enums,
exit codes and OOM booleans. Service names come from the pinned upstream Compose;
foreign project/owner entries are rejected before any log read. Private log-tail
classification is limited to 80 lines over five minutes, 20 seconds and a 64 KiB
CLI output-file cap. Raw logs, paths, container IDs and configuration values are
never echoed or published by this diagnostic path.

The runtime SDK configuration preserves upstream `release` and `environment`
metadata required to render the login UI. It clears explicit `dsn`,
`backend_dsn`, `relay_dsn` and `sentry_mirror_dsn` targets and verifies this at
runtime. Upstream local internal-project instrumentation may remain; this is not
a claim that all self-instrumentation is disabled. Installer issue reporting is
opted out and the external beacon is disabled separately.

Browser failure diagnostics contain fixed login/API stage names, exception and
recognized network-code enums, HTTP status numbers, URL path classes and total/
visible form-field counts only. No field values, page text/HTML, raw errors,
URLs or failure screenshots are saved or published.

The fresh installation is completed through the same authenticated required-
options endpoint used by Sentry's official InstallWizard. The lab records a
synthetic administrator contact, preserves the disk-configured TLS URL, disables
registration and CPU/RAM collection preferences, and chooses anonymous beacon
metadata while the global `SENTRY_BEACON=False` still prevents beacon sending.
It verifies the saved option values and reloads the genuine page to assert only
`window.__initialData.needsUpgrade === false`. It never writes the configured-
version flag directly or suppresses the frontend wizard. The supported PUT's
empty HTTP200 response is handled only for this exact endpoint.

Each screenshot navigation records its own HTTP status and fixed path class.
Failure diagnostics additionally report an origin-match boolean, blocked
navigation/resource counts and allowlisted resource/network failure counts;
unknown resource names, paths, IDs and error text cannot enter these records.
