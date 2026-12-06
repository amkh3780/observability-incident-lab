'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const Sentry = require('@sentry/node');
const {chromium} = require('playwright');
const privateEvent = require('./privacy.cjs');
const stages = new Set(['configuration', 'launch', 'identity', 'context', 'tls-login', 'fixture-setup', 'sdk-ingestion', 'grouping', 'backend-privacy', 'issues-screenshot', 'status-mutation', 'detail-screenshot', 'proof', 'cleanup']);
let stage = 'configuration';
let failedStage;
function enter(value) { assert.ok(stages.has(value)); stage = value; }
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function processStart(pid) {
  const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  return stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/)[19];
}

async function until(operation, seconds = 240) {
  const end = Date.now() + seconds * 1000;
  while (Date.now() < end) {
    const result = await operation();
    if (result) return result;
    await sleep(2000);
  }
  throw Error('Sentry fixture assertion timed out');
}

async function emitSyntheticErrors(dsn, canary, base) {
  const parsed = new URL(dsn);
  assert.equal(parsed.origin, new URL(base).origin);
  assert.equal(parsed.protocol, 'https:');
  Sentry.init({dsn, defaultIntegrations: false, sendDefaultPii: false, tracesSampleRate: 0,
    beforeSend(event) {
      const clean = privateEvent(event);
      assert.equal(JSON.stringify(clean).includes(canary), false);
      return clean;
    }});
  function syntheticFailure() { throw Error('private request content ' + canary); }
  for (let i = 0; i < 3; i++) {
    try { syntheticFailure(); }
    catch (error) {
      Sentry.captureException(error, {user: {email: canary + '@example.invalid'}, extra: {authorization: canary}});
    }
  }
  assert.equal(await Sentry.flush(20000), true);
}

(async () => {
  const [input, output] = process.argv.slice(2);
  const config = JSON.parse(fs.readFileSync(input, 'utf8'));
  const origin = new URL(config.base);
  assert.ok(origin.protocol === 'https:' && ['localhost', '127.0.0.1'].includes(origin.hostname));
  assert.match(config.owner, /^sentry-[a-f0-9]{32}$/);
  const canary = crypto.randomBytes(24).toString('hex');
  enter('launch');
  const server = await chromium.launchServer({headless: true, host: '127.0.0.1', args: ['--class=portfolio-' + config.owner]});
  let browser;
  try {
    enter('identity');
    const browserProcess = server.process();
    fs.writeFileSync(path.join(config.runtime, 'browser-process.json'), JSON.stringify({pid: browserProcess.pid, starttime: processStart(browserProcess.pid), owner: config.owner}), {flag: 'wx', mode: 0o600});
    enter('context');
    browser = await chromium.connect(server.wsEndpoint()); // Endpoint never persisted or logged.
    const context = await browser.newContext({viewport: {width: 1600, height: 1100}, deviceScaleFactor: 1});
    // Block telemetry, third-party assets and navigation outside this owned origin.
    await context.route('**/*', route => {
      try { return new URL(route.request().url()).origin === origin.origin ? route.continue() : route.abort(); }
      catch (_) { return route.abort(); }
    });
    const page = await context.newPage();
    enter('tls-login');
    await page.goto(config.base + '/auth/login/', {waitUntil: 'domcontentloaded', timeout: 60000});
    await page.locator('input[name="email"], input[name="username"]').fill(config.email);
    await page.locator('input[name="password"]').fill(config.password);
    await page.locator('button[type="submit"], input[type="submit"]').first().click();
    await page.waitForURL(url => !url.pathname.includes('/auth/login'), {timeout: 60000});
    async function api(route, method = 'GET', body) {
      const cookies = await context.cookies(config.base);
      const csrf = cookies.find(cookie => cookie.name === 'sc') || cookies.find(cookie => cookie.name === 'csrftoken');
      const response = await context.request.fetch(config.base + '/api/0/' + route, {method,
        headers: {'Referer': config.base + '/', ...(csrf ? {'X-CSRFToken': decodeURIComponent(csrf.value)} : {})},
        ...(body ? {data: body} : {}), timeout: 30000});
      if (!response.ok()) throw Error('Private fixture API request failed');
      return response.json();
    }
    enter('fixture-setup');
    let organizations = await api('organizations/');
    if (!organizations.length) organizations = [await api('organizations/', 'POST', {name: 'Synthetic incident lab', slug: 'incident-lab', agreeTerms: true})];
    const org = organizations[0].slug;
    const teams = await api(`organizations/${org}/teams/`);
    const team = teams.find(value => value.slug === 'synthetic-lab') || await api(`organizations/${org}/teams/`, 'POST', {name: 'Synthetic lab', slug: 'synthetic-lab'});
    const project = await api(`teams/${org}/${team.slug}/projects/`, 'POST', {name: 'synthetic-worker', slug: 'synthetic-worker', platform: 'node'});
    const keys = await api(`projects/${org}/${project.slug}/keys/`);
    const key = keys.find(value => value.isActive);
    assert.ok(key?.dsn?.public);
    enter('sdk-ingestion');
    await emitSyntheticErrors(key.dsn.public, canary, config.base);
    enter('grouping');
    const issue = await until(async () => {
      const issues = await api(`projects/${org}/${project.slug}/issues/?query=environment%3Asynthetic-lab`);
      return issues.find(value => value.title.includes('Synthetic dependency unavailable') && Number(value.count) >= 3);
    });
    enter('backend-privacy');
    const event = await api(`issues/${issue.id}/events/latest/`);
    assert.equal(JSON.stringify(event).includes(canary), false);
    assert.ok(JSON.stringify(event).includes('synthetic-worker.cjs'));
    enter('issues-screenshot');
    await page.goto(config.base + `/organizations/${org}/issues/?project=${project.id}`, {waitUntil: 'domcontentloaded'});
    await page.getByText(/Synthetic dependency unavailable/).first().waitFor({timeout: 60000});
    await page.screenshot({path: path.join(output, 'sentry-issues.png'), fullPage: false});
    enter('status-mutation');
    await api(`issues/${issue.id}/`, 'PUT', {status: 'resolved'});
    assert.equal((await api(`issues/${issue.id}/`)).status, 'resolved');
    enter('detail-screenshot');
    await page.goto(config.base + `/organizations/${org}/issues/${issue.id}/?project=${project.id}`, {waitUntil: 'domcontentloaded'});
    await page.getByText(/Synthetic dependency unavailable/).first().waitFor({timeout: 60000});
    await page.getByText('Resolved', {exact: true}).first().waitFor({timeout: 60000});
    await page.screenshot({path: path.join(output, 'sentry-issue-detail.png'), fullPage: false});
    enter('proof');
    fs.writeFileSync(path.join(config.runtime, 'proof.json'), JSON.stringify({syntheticEventIngested: true,
      privacyCanaryAbsent: true, issueSeenInUI: true, statusMutationVerified: true}), {flag: 'wx', mode: 0o600});
    await context.close();
  } catch (error) { failedStage = stage; throw error; }
  finally {
    enter('cleanup');
    // Independent cleanup paths: an SDK close failure must not skip Chromium.
    async function bounded(operation, milliseconds) {
      let timer;
      try { return await Promise.race([operation(), new Promise((_, reject) => {timer = setTimeout(() => reject(Error('close timeout')), milliseconds);})]); }
      finally { clearTimeout(timer); }
    }
    try { await bounded(() => Sentry.close(3000), 4000); }
    finally {
      try { if (browser) await bounded(() => browser.close(), 4000); }
      finally {
        try { await bounded(() => server.close(), 4000); }
        catch (_) { await bounded(() => server.kill(), 4000); }
      }
    }
    // Keep private PID identity for independent group-absence verification.
  }
})().catch(() => { console.error('SENTRY_BROWSER_FAILED ' + (failedStage || stage)); process.exitCode = 1; });
