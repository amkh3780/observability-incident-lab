# Local browser incident rehearsal

A synthetic checkout combines the OpenReplay browser tracker and the Sentry browser SDK. Run the entire exercise on loopback with an isolated Chrome profile. The OpenReplay tracker records genuine DOM, interaction, custom marker and request messages in memory. An ephemeral local receiver validates the actual envelopes sent by Sentry.

## What to look for

| Step | Checkout response | Browser evidence |
| --- | --- | --- |
| Dependency unavailable | 503, 503 | The attempts produce two events with the same Sentry fingerprint. No order is written. |
| Dependency restored | 201 | The original operation succeeds and creates one order. |
| Response lost after committing | 504 | The fixture commits a second order before returning the simulated gateway timeout. Sentry receives a separate fingerprint. |
| User retries with the same operation key | 200 | The fixture returns the existing order and the committed order count stays at two. |

All six markers share a synthetic case ID with the three error events. The OpenReplay buffer is checked for DOM records and the exact HTTP response sequence. The fixed fingerprints show the grouping inputs sent by the SDK. Actual server-side grouping is covered separately in the [self-hosted Sentry profile](../sentry/README.md).

## Run locally

Requires Node.js 22+ and a Playwright-compatible Chromium. From a clean checkout at the repository root:

```sh
npm ci --prefix tools/replay --ignore-scripts --no-audit --no-fund
tools/replay/node_modules/.bin/playwright install chromium
npm run --prefix tools/replay rehearse
```

With Google Chrome already installed, install only the small recording helper with `tools/replay/node_modules/.bin/playwright install ffmpeg` and run the rehearsal with `LAB_CHROME=/usr/bin/google-chrome`. A successful run prints the ignored `build/replay-evidence-*` directory. Two PNGs, a WebM browser recording and an aggregate JSON report are written only after the assertions pass. Git records the exact source SHA. The failed run directory, temporary browser context and listening server are cleaned up.

## Data handling and scope

The fixture and receiver bind to 127.0.0.1. The browser routes only that exact origin and blocks service workers. The session begins after an explicit button press and stays in memory. The tracker excludes input values, only retains the checkout URL and status from requests, and clears the buffer before being discarded. Its documented HTTP test mode is guarded by the numeric loopback address. Sentry disables its default integrations and rebuilds each event from a field allowlist.

The test deliberately types a fresh synthetic marker, includes it in a request header/body and a Sentry exception, and verifies its absence from both SDK payloads. The receiver proves that the marker reached the fixture. The raw messages, envelopes and browser state are not written to the evidence bundle. Review the browser video and PNGs before publishing.

The video shows the actual local browser exercise; it is a browser walkthrough of the SDK capture. Native OpenReplay dashboard playback and native Sentry frontend intake are outside this run. Full backend deployment requires a separate adequately sized environment. Follow the [OpenReplay Kubernetes deployment guide](https://docs.openreplay.com/en/deployment/deploy-kubernetes/) and [self-hosted Sentry requirements](https://develop.sentry.dev/self-hosted/) for such a deployment.

References: [OpenReplay offline recording](https://docs.openreplay.com/en/sdk/methods/start-offline-recording/) · [OpenReplay data masking](https://docs.openreplay.com/en/sdk/sanitize-data/) · [Sentry browser SDK options](https://docs.sentry.io/platforms/javascript/configuration/options/) · [Playwright video](https://playwright.dev/docs/videos).
