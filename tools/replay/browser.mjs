import OpenReplay, {Messages} from '@openreplay/tracker';
import * as Sentry from '@sentry/browser';
import {failures, labels} from './contract.mjs';

const element = id => document.getElementById(id);
const show = text => {element('status').textContent = text;};
if (location.hostname !== '127.0.0.1' || location.protocol !== 'http:') {
  throw new Error('Only the local HTTP fixture is supported');
}
const settings = await fetch('/settings').then(response => response.json());
const transport = new URL(settings.dsn);
if (transport.host !== location.host || transport.protocol !== location.protocol) {
  throw new Error('SDK endpoint must be loopback fixture');
}
element('case').textContent = `Lab case: ${settings.caseId}`;

// Keep the loopback destination explicit even if the tracker is upgraded.
const tracker = new OpenReplay({
  projectKey: 'offline-lab',
  // The documented local-testing exception is only reached on 127.0.0.1.
  __DISABLE_SECURE_MODE: true,
  ingestPoint: location.origin + '/disabled-ingest',
  defaultInputMode: 2,
  obscureTextEmails: true,
  network: {
    useProxy: false,
    ignoreHeaders: true,
    capturePayload: false,
    sanitizer(data) {
      const url = new URL(data.url, location.origin);
      if (url.origin !== location.origin || url.pathname !== '/checkout') return null;
      return {
        method: data.method, status: data.status, url: url.origin + url.pathname,
        request: {headers: {}}, response: {headers: {}},
      };
    },
  },
});

Sentry.init({
  dsn: settings.dsn,
  defaultIntegrations: false,
  sendDefaultPii: false,
  beforeSend(event, hint) {
    const phase = event.tags?.phase;
    if (!Object.hasOwn(failures, phase)) return null;
    const failure = failures[phase];
    if (hint) hint.attachments = [];
    return {
      event_id: event.event_id,
      timestamp: event.timestamp,
      platform: 'javascript',
      level: 'error',
      environment: 'synthetic-local',
      release: 'checkout-fixture@1',
      tags: {lab_case: settings.caseId, phase},
      fingerprint: [failure.fingerprint],
      exception: {values: [{type: failure.type, value: `Synthetic checkout HTTP ${failure.status}`}]},
    };
  },
});

let recording;
let trackerApp;
let privacyFixture = '';

function mark(phase) {
  tracker.event(phase, settings.caseId);
  const item = document.createElement('li');
  item.textContent = labels[phase];
  element('timeline').append(item);
}

async function checkout(mode, operation) {
  const response = await fetch('/checkout', {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-Synthetic-Private': privacyFixture},
    body: JSON.stringify({mode, operation, privateFixture: privacyFixture}),
  });
  return {status: response.status, ...await response.json()};
}

function report(phase) {
  // Seed the same synthetic marker into fields that must never reach the envelope.
  Sentry.captureException(new Error('private fixture ' + privacyFixture), {
    tags: {phase},
    extra: {payload: privacyFixture},
  });
  mark(phase);
}

function bind(id, next, action) {
  const trigger = element(id);
  trigger.addEventListener('click', async () => {
    trigger.disabled = true;
    try {
      await action();
      if (next) element(next).disabled = false;
    } catch (error) {
      window.labFailure = ['Error', 'TypeError', 'ReferenceError'].includes(error.name) ? error.name : 'other';
      show('Rehearsal stopped: a verification failed');
    }
  });
}

bind('start', 'outage', async () => {
  recording = await tracker.startOfflineRecording({}, () => {
    throw new Error('The offline session must never upload');
  });
  trackerApp = tracker.use(app => app);
  if (!trackerApp || typeof recording?.getBuffer !== 'function') throw new Error('Offline capture unavailable');
  mark('capture-start');
  show('OpenReplay recording to memory');
});

bind('outage', 'recover', async () => {
  privacyFixture = element('reference').value;
  if (!privacyFixture) throw new Error('Synthetic privacy marker missing');
  for (const phase of ['dependency-failure-1', 'dependency-failure-2']) {
    const result = await checkout('unavailable', 'recovery-order');
    if (result.status !== 503 || result.orders !== 0) throw new Error('Wrong outage result');
    report(phase);
  }
  show('HTTP 503 twice · no orders committed');
});

bind('recover', 'retry', async () => {
  const result = await checkout('healthy', 'recovery-order');
  if (result.status !== 201 || result.orders !== 1) throw new Error('Recovery failed');
  mark('dependency-recovered');
  show('HTTP 201 · dependency recovered');
});

bind('retry', 'finish', async () => {
  const lost = await checkout('lost-response', 'ambiguous-order');
  if (lost.status !== 504 || lost.orders !== 2) throw new Error('Ambiguous write missing');
  report('response-lost');
  const retry = await checkout('healthy', 'ambiguous-order');
  if (retry.status !== 200 || retry.orders !== 2 || !retry.reused) throw new Error('Duplicate order');
  mark('idempotent-retry');
  show('HTTP 504 → 200 · retry reused the original order');
});

bind('finish', null, async () => {
  const result = await Sentry.flush(4000);
  // Tracker 19.2 returns unbound methods. The extension callback supplies their receiver.
  const messages = recording.getBuffer.call(trackerApp);
  const eventType = Messages.CustomEvent('', '')[0];
  const elementType = Messages.CreateElementNode(0, 0, 0, 'div', false)[0];
  const markers = messages
    .filter(message => message[0] === eventType && Object.hasOwn(labels, message[1]))
    .map(message => ({phase: message[1], sameCase: message[2] === settings.caseId}));
  const requestType = Messages.NetworkRequest('fetch', '', '', '', '', 0, 0, 0, 0)[0];
  const networkStatuses = messages
    .filter(message => message[0] === requestType && message[3] === location.origin + '/checkout')
    .map(message => message[6]);
  const domCaptured = messages.some(message => message[0] === elementType);
  const safe = !JSON.stringify(messages).includes(privacyFixture);
  recording.setBuffer.call(trackerApp, []);
  tracker.discard();
  window.labCaptureChecks = {domCaptured, safe, count: markers.length, requests: networkStatuses.length};
  const response = await fetch('/proof');
  const proof = await response.json();
  if (!result || !safe || !domCaptured || !proof.envelopesVerified || markers.length !== 6 || networkStatuses.length !== 5) {
    throw new Error('SDK proof failed');
  }
  element('proof').textContent = 'Verified: 6 OpenReplay markers · 5 HTTP captures · 3 Sentry events · privacy passed';
  show('Offline capture stopped · recovery verified');
  window.labResult = {markers, networkStatuses, domCaptured, replayCanaryAbsent: safe, uploadedReplay: false};
});

window.labReady = true;
