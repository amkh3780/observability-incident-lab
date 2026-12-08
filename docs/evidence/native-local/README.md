# Native local observability test report

Both exercises passed on December 8, 2026 using synthetic data. The screenshots are original application captures. The 18-second OpenReplay video starts at the beginning of playback after the player loads.

## OpenReplay 1.28.0

The official OpenReplay Helm charts ran in a dedicated kind cluster. The database migration job completed. A Chromium fixture recorded a checkout session through the native tracker and played it back in the OpenReplay UI over HTTPS. The report records the chart commit, fixture revision, test harness hash and media hashes.

| Exercise | Observed HTTP result | Order state |
| --- | --- | --- |
| Dependency unavailable | 503, 503 | The failed attempts leave the order count at zero. |
| Dependency restored | 201 | The retry commits the first order. |
| Response lost after commit | 504 | The second operation commits before its response times out. |
| Retry with the same operation key | 200 | The original order is returned. The total stays at two. |

The replay showed the final recovery message and the idempotent retry. The private synthetic marker was absent from rendered text and input values. The native Network tab displayed all five requests. The Performance tab displayed browser metrics from the same session.

[18-second walkthrough (WebM)](openreplay/openreplay-native-walkthrough.webm) · [Validated OpenReplay summary](openreplay/summary.json)

### Native session playback

![OpenReplay player shows the completed checkout recovery timeline](openreplay/openreplay-native-player.png)

### Checkout request waterfall

![OpenReplay Network panel lists two 503 responses followed by 201, 504 and 200](openreplay/openreplay-native-network.png)

### Browser performance

![OpenReplay Performance panel shows heap and DOM activity during playback](openreplay/openreplay-native-performance.png)

## Sentry 26.11.0

The official self-hosted installer ran in Errors-only mode inside an isolated Ubuntu QEMU guest. The SDK sent three synthetic dependency errors. Sentry grouped all three into one issue. The test inspected the stored event for the private marker, changed the status, and verified **Resolved** in the issue details. The report records the upstream installer pin and local runner revision.

[Validated Sentry summary](sentry/summary.json)

### Grouped events in the Issues feed

![Sentry Issues feed shows three events grouped into one dependency issue](sentry/sentry-issues.png)

### Resolved issue and stack trace

![Sentry issue detail shows Resolved and the synthetic worker stack trace](sentry/sentry-issue-detail.png)

## Security checks and cleanup

OpenReplay was exposed on loopback over TLS. The browser test pinned the lab certificate, and the API's HTTPS health check used an explicitly trusted certificate. Sentry verified disabled installation reporting, disabled runtime beacon and loopback-only publication. After the test, its runner verified removal of owned containers, volumes, network, browsers, swap and private runtime files. Cached images remained available for another run.

The published evidence is limited to five reviewed screenshots, one trimmed walkthrough and two aggregate JSON reports. CI verifies the exact filenames, report structure, image dimensions, file hashes and secret scan. All measurements describe this synthetic lab run.
