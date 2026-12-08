import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {basename, dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {build} from 'esbuild';
import {chromium} from 'playwright';
import {failures, steps} from './contract.mjs';

const directory = dirname(fileURLToPath(import.meta.url));
const root = join(directory, '..', '..');
const git = (...args) => execFileSync('git', args, {cwd: root, encoding: 'utf8'}).trim();
const canary = 'fixture-' + randomBytes(15).toString('hex');
const caseId = 'case-' + randomBytes(4).toString('hex');
const outputRoot = join(root, 'build');
const maxBody = 48 * 1024;
const orders = new Map();
const responses = [];
const envelopes = new Map();
let ingestRequests = 0;
let rejectedEnvelopes = 0;
let fixtureReachedCheckout = 0;
let stage = 'initialize';
let envelopeStage = 'none';
let pageErrorClass = 'none';

function json(res, status, value) {
  res.writeHead(status, {'Content-Type': 'application/json; charset=utf-8'});
  res.end(JSON.stringify(value));
}

async function body(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBody) throw new Error('Exceeded fixture body limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function acceptEnvelope(raw) {
  envelopeStage = 'shape-and-privacy';
  assert.ok(!raw.includes(canary));
  const [header, item, payload, ...rest] = raw.trimEnd().split('\n');
  assert.equal(rest.length, 0);
  const event = JSON.parse(payload);
  const phase = event.tags?.phase;
  assert.ok(Object.hasOwn(failures, phase) && !envelopes.has(phase));
  envelopeStage = 'envelope-identity';
  const expected = failures[phase];
  assert.equal(JSON.parse(item).type, 'event');
  assert.match(event.event_id, /^[a-f0-9]{32}$/);
  assert.equal(JSON.parse(header).event_id, event.event_id);
  // Sentry adds SDK metadata during serialization. Event-specific values are closed.
  envelopeStage = 'event-field-allowlist';
  assert.ok(Object.keys(event).every(key => [
    'event_id', 'timestamp', 'platform', 'level', 'environment',
    'release', 'tags', 'fingerprint', 'exception', 'sdk',
  ].includes(key)));
  envelopeStage = 'event-values';
  assert.deepEqual(event.tags, {lab_case: caseId, phase});
  assert.equal(event.platform, 'javascript');
  assert.equal(event.level, 'error');
  assert.equal(event.environment, 'synthetic-local');
  assert.equal(event.release, 'checkout-fixture@1');
  assert.deepEqual(event.fingerprint, [expected.fingerprint]);
  assert.deepEqual(event.exception, {values: [{
    type: expected.type, value: 'Synthetic checkout HTTP ' + expected.status,
  }]});
  envelopes.set(phase, expected.fingerprint);
  envelopeStage = 'accepted';
}

async function invoice(req, res) {
  const value = JSON.parse(await body(req));
  if (value.privateFixture === canary && req.headers['x-synthetic-private'] === canary) {
    fixtureReachedCheckout++;
  }
  const {mode, operation} = value;
  assert.ok(['unavailable', 'healthy', 'lost-response'].includes(mode));
  assert.ok(['recovery-order', 'ambiguous-order'].includes(operation));
  const reused = orders.has(operation);
  let status = 200;
  if (mode === 'unavailable') {
    status = 503;
  } else if (!reused) {
    orders.set(operation, orders.size + 1);
    status = mode === 'lost-response' ? 504 : 201;
  }
  responses.push(status);
  json(res, status, {orders: orders.size, reused});
}

const sleep = duration => new Promise(resolve => setTimeout(resolve, duration));

async function run() {
  const sourceRevision = git('rev-parse', 'HEAD');
  assert.equal(git('status', '--porcelain'), '', 'Commit the scenario source before recording evidence');
  const generated = await build({
    entryPoints: [join(directory, 'browser.mjs')], bundle: true, write: false,
    format: 'esm', platform: 'browser', logLevel: 'silent',
  });
  const html = await readFile(join(directory, 'fixture.html'));
  const css = await readFile(join(directory, 'fixture.css'));
  await mkdir(outputRoot, {recursive: true});
  const capture = await mkdtemp(join(outputRoot, 'replay-private-'));
  let origin;
  const server = createServer({requestTimeout: 5000, headersTimeout: 5000}, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; form-action 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    try {
      if (!origin || req.headers.host !== new URL(origin).host ||
          (req.method === 'POST' && req.headers.origin !== origin)) {
        return json(res, 403, {});
      }
      const path = new URL(req.url, origin);
      if (path.pathname.startsWith('/disabled-ingest')) {
        ingestRequests++;
        return json(res, 403, {});
      }
      if (req.method === 'POST' && path.pathname === '/checkout') return await invoice(req, res);
      if (req.method === 'POST' && path.pathname === '/api/1/envelope/') {
        try {
          acceptEnvelope(await body(req));
          return json(res, 200, {});
        } catch {
          rejectedEnvelopes++;
          return json(res, 400, {});
        }
      }
      if (req.method !== 'GET') return json(res, 405, {});
      if (path.pathname === '/settings') {
        const dsn = new URL(origin);
        dsn.username = 'syntheticbrowser';
        dsn.pathname = '/1';
        return json(res, 200, {caseId, dsn: dsn.href});
      }
      if (path.pathname === '/proof') {
        return json(res, 200, {envelopesVerified: envelopes.size === 3 && rejectedEnvelopes === 0});
      }
      const file = {
        '/': ['text/html', html],
        '/app.js': ['text/javascript', generated.outputFiles[0].contents],
        '/fixture.css': ['text/css', css],
      }[path.pathname];
      if (!Array.isArray(file)) return json(res, 404, {});
      res.writeHead(200, {'Content-Type': file[0]});
      res.end(file[1]);
    } catch {
      json(res, 400, {});
    }
  });

  let browser;
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    origin = `http://127.0.0.1:${server.address().port}`;
    const executablePath = process.env.LAB_CHROME || undefined;
    browser = await chromium.launch({executablePath});
    const viewport = {width: 1280, height: 720};
    const context = await browser.newContext({
      viewport,
      serviceWorkers: 'block',
      recordVideo: {dir: join(capture, 'video'), size: viewport},
    });
    const outsideRequests = [];
    await context.route('**/*', route => {
      if (new URL(route.request().url()).origin === origin) return route.continue();
      outsideRequests.push(true);
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const video = page.video();
    const status = text => page.getByText(text, {exact: true}).waitFor();
    page.on('pageerror', error => {
      pageErrorClass = ['SyntaxError', 'TypeError', 'ReferenceError', 'Error'].includes(error.name)
        ? error.name : 'other';
    });
    stage = 'fixture-ready';
    await page.goto(origin);
    await page.waitForFunction(() => window.labReady === true);
    await sleep(2200);
    stage = 'capture-start';
    await page.getByRole('button', {name: 'Start offline capture'}).click();
    await status('OpenReplay recording to memory');
    await page.getByLabel('Private fixture input').fill(canary);
    await sleep(1300);
    stage = 'dependency-outage';
    await page.getByRole('button', {name: 'Fail dependency twice'}).click();
    await status('HTTP 503 twice · no orders committed');
    await page.screenshot({path: join(capture, 'dependency-outage.png')});
    await sleep(3400);
    stage = 'dependency-recovery';
    await page.getByRole('button', {name: 'Restore dependency'}).click();
    await status('HTTP 201 · dependency recovered');
    await sleep(3200);
    stage = 'idempotent-retry';
    await page.getByRole('button', {name: 'Retry a committed write'}).click();
    await status('HTTP 504 → 200 · retry reused the original order');
    await sleep(3400);
    stage = 'sdk-proof';
    await page.getByRole('button', {name: 'Verify capture and stop'}).click();
    try {
      await status('Offline capture stopped · recovery verified');
    } catch (error) {
      const flags = await page.evaluate(() => ({
        failure: window.labFailure,
        checks: window.labCaptureChecks,
      }));
      const {checks = {}} = flags;
      console.error(JSON.stringify({
        captureFailure: ['Error', 'TypeError', 'ReferenceError'].includes(flags.failure) ? flags.failure : 'other',
        checkedDOM: checks.domCaptured === true,
        checkedPrivacy: checks.safe === true,
        networkRecords: Number.isSafeInteger(checks.requests) && checks.requests >= 0 && checks.requests <= 100 ? checks.requests : null,
        markers: Number.isSafeInteger(checks.count) && checks.count >= 0 && checks.count <= 100 ? checks.count : null,
      }));
      throw error;
    }
    stage = 'verify';
    const result = await page.evaluate(() => window.labResult);
    assert.deepEqual(result, {
      markers: steps.map(phase => ({phase, sameCase: true})),
      networkStatuses: [503, 503, 201, 504, 200],
      domCaptured: true, replayCanaryAbsent: true, uploadedReplay: false,
    });
    assert.deepEqual(responses, [503, 503, 201, 504, 200]);
    assert.equal(orders.size, 2);
    assert.equal(fixtureReachedCheckout, 5);
    assert.equal(ingestRequests, 0);
    assert.equal(outsideRequests.length, 0);
    assert.equal(rejectedEnvelopes, 0);
    assert.deepEqual(
      Object.fromEntries(envelopes),
      Object.fromEntries(Object.entries(failures).map(([phase, failure]) => [phase, failure.fingerprint])),
    );
    await page.screenshot({path: join(capture, 'verified-recovery.png')});
    await sleep(4600);
    stage = 'finalize-recording';
    await context.close();
    await video.saveAs(join(capture, 'checkout-walkthrough.webm'));
    await rm(join(capture, 'video'), {recursive: true});
    const files = Object.fromEntries(await Promise.all(
      (await readdir(capture)).sort().map(async name => {
        const content = await readFile(join(capture, name));
        assert.ok(content.length > 1024 && content.length < 8 * 1024 * 1024);
        return [name, {bytes: content.length, sha256: createHash('sha256').update(content).digest('hex')}];
      }),
    ));
    const summary = {
      sourceRevision, recordedAt: new Date().toISOString(),
      scope: 'real browser SDKs on loopback; in-memory OpenReplay capture and Sentry envelope verification',
      steps, checkoutStatuses: responses, committedOrders: orders.size,
      replayMarkers: result.markers.length, replayNetworkStatuses: result.networkStatuses,
      sentryEvents: envelopes.size,
      distinctFingerprints: new Set(envelopes.values()).size,
      checks: {
        equalCorrelation: true, actualReplayDomRecords: true, inputCanaryAbsent: true,
        sentryCanaryAbsent: true, noExternalRequests: true, noReplayUpload: true,
        noDuplicateOrder: true,
      },
      files,
    };
    await writeFile(join(capture, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', {mode: 0o600});
    const destination = join(outputRoot, basename(capture).replace('replay-private-', 'replay-evidence-'));
    await rename(capture, destination);
    console.log('Rehearsal passed: ' + destination);
  } finally {
    try {
      await browser?.close();
    } finally {
      await new Promise(resolve => server.close(resolve));
      await rm(capture, {recursive: true, force: true});
    }
  }
}

run().catch(error => {
  // Stage and assertion class only. Browser exceptions can contain fixture data.
  console.error('Rehearsal failed at ' + stage + ' (' + error.name + '); no evidence published.');
  console.error(JSON.stringify({pageErrorClass, envelopeStage, rejectedEnvelopes, acceptedEnvelopes: envelopes.size}));
  process.exitCode = 1;
});
