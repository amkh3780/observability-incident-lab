'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const Sentry = require('@sentry/node');
const {chromium} = require('playwright');
const {setupPayload, verifySetup} = require('./setup.cjs');
const {dismissFirstUse} = require('./overlays.cjs');
const privateEvent = require('./privacy.cjs');
const {stages, networkCode, resourceKinds, pathClass, ownedApiKind, feedRecord, projectsBootstrap, jsKinds, failureDiagnostic} = require('./diagnostics.cjs');
let stage = 'configuration';
let failedStage;
let diagnostic;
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
  let browser, page, expectedIssueId, expectedSelection;
  let navigationStatus = -1;
  const diagnosticState = {apiRouteKind: 'none', apiStatus: -1, blockedNavigationCount: 0, blockedResourceCount: 0, resourceFailures: {}, networkFailures: {}};
  try {
    enter('identity');
    const browserProcess = server.process();
    fs.writeFileSync(path.join(config.runtime, 'browser-process.json'), JSON.stringify({pid: browserProcess.pid, starttime: processStart(browserProcess.pid), owner: config.owner}), {flag: 'wx', mode: 0o600});
    enter('context');
    browser = await chromium.connect(server.wsEndpoint()); // Endpoint never persisted or logged.
    const context = await browser.newContext({viewport: {width: 1600, height: 1100}, deviceScaleFactor: 1});
    // Block telemetry, third-party assets and navigation outside this owned origin.
    await context.route('**/*', route => {
      try {
        if (new URL(route.request().url()).origin === origin.origin) return route.continue();
        diagnosticState.blockedResourceCount++;
        if (route.request().isNavigationRequest()) diagnosticState.blockedNavigationCount++;
        return route.abort();
      }
      catch (_) { return route.abort(); }
    });
    page = await context.newPage();
    page.on('pageerror', error => {
      diagnosticState.pageerrorCount = (diagnosticState.pageerrorCount || 0) + 1;
      const kind = jsKinds.includes(error.name) ? error.name : 'Other';
      diagnosticState.jsErrorKinds ||= {};
      diagnosticState.jsErrorKinds[kind] = (diagnosticState.jsErrorKinds[kind] || 0) + 1;
    });
    page.on('console', message => {
      if (message.type() === 'error') diagnosticState.consoleErrorCount = (diagnosticState.consoleErrorCount || 0) + 1;
      // Do not access message.text(), arguments, location, or stack.
    });
    page.on('response', async response => {
      const route = ownedApiKind(response.url(), origin.origin);
      if (!route) return;
      const status = response.status();
      if (route === 'projects') diagnosticState.projectBootstrapStatus = status;
      diagnosticState.browserResponses ||= [];
      const previous = diagnosticState.browserResponses.find(item => item.route === route);
      const count = previous ? previous.count + 1 : 1;
      diagnosticState.browserResponses = diagnosticState.browserResponses.filter(item => item.route !== route);
      diagnosticState.browserResponses.push({route, status, count});
      diagnosticState.browserResponses = diagnosticState.browserResponses.slice(-3);
      if (expectedSelection && (route === 'organization-issues' || route === 'project-issues' || route === 'projects')) {
        let timer;
        try {
          const raw = await Promise.race([response.body(), new Promise((_, reject) => {timer = setTimeout(() => reject(Error('feed deadline')), 1000);})]);
          if (route === 'organization-issues') diagnosticState.organizationFeed = feedRecord(raw, status, response.url(), expectedSelection);
          if (route === 'project-issues') diagnosticState.projectFeed = feedRecord(raw, status, response.url(), expectedSelection);
          if (route === 'projects' && new URL(response.url()).pathname === '/api/0/organizations/' + encodeURIComponent(expectedSelection.organization) + '/projects/') diagnosticState.projectsBootstrap = projectsBootstrap(raw, status, expectedSelection);
        } catch (_) {
          if (route === 'organization-issues') diagnosticState.organizationFeed = feedRecord(null, status, response.url(), expectedSelection);
          if (route === 'project-issues') diagnosticState.projectFeed = feedRecord(null, status, response.url(), expectedSelection);
        }
        finally {clearTimeout(timer);}
      }
    });

    page.on('requestfailed', request => {
      try {
        if (new URL(request.url()).origin === origin.origin) {
          const recognized = networkCode({message: request.failure()?.errorText});
          const kind = resourceKinds.includes(request.resourceType()) ? request.resourceType() : 'other';
          diagnosticState.resourceFailures[kind] = (diagnosticState.resourceFailures[kind] || 0) + 1;
          diagnosticState.networkFailures[recognized] = (diagnosticState.networkFailures[recognized] || 0) + 1;
          if (recognized !== 'none-recognized') diagnosticState.requestNetworkCode = recognized;
        }
      } catch (_) { /* No request URL or error text leaves memory. */ }
    });
    enter('login-goto');
    const response = await page.goto(config.base + '/auth/login/', {waitUntil: 'domcontentloaded', timeout: 60000});
    navigationStatus = response?.status() ?? -1;
    assert.ok(navigationStatus >= 200 && navigationStatus < 400);
    // AuthV2 also renders an SSO form. Authenticate through the password
    // form rather than the page's first (potentially disabled SSO) submit.
    const loginForm = page.locator('form').filter({has: page.locator('input[name="password"]')});
    enter('login-email');
    await loginForm.locator('input[name="email"], input[name="username"]').fill(config.email);
    enter('login-password');
    await loginForm.locator('input[name="password"]').fill(config.password);
    enter('login-submit');
    await loginForm.locator('button[type="submit"], input[type="submit"]').click();
    enter('login-redirect');
    await page.waitForURL(url => !url.pathname.includes('/auth/login'), {timeout: 60000});
    async function api(route, method = 'GET', body) {
      diagnosticState.apiRouteKind = route.startsWith('internal/options/') ? 'setup-options' : (/^organizations\/[^/]+\/projects\//.test(route) ? 'project-bootstrap' : (route === 'organizations/' ? 'organizations' : (/^organizations\/.+\/teams\/$/.test(route) ? 'teams' : (/^teams\/.+\/projects\/$/.test(route) ? 'projects' : (route.includes('/keys/') ? 'keys' : (route.includes('/issues/') ? 'issues' : (route.includes('/events/latest/') ? 'latest-event' : (route.startsWith('issues/') ? 'resolve' : 'none'))))))));
      diagnosticState.apiStatus = -1;
      const cookies = await context.cookies(config.base);
      const csrf = cookies.find(cookie => cookie.name === 'sc') || cookies.find(cookie => cookie.name === 'csrftoken');
      const response = await context.request.fetch(config.base + '/api/0/' + route, {method,
        headers: {'Referer': config.base + '/', ...(csrf ? {'X-CSRFToken': decodeURIComponent(csrf.value)} : {})},
        ...(body ? {data: body} : {}), timeout: 30000});
      diagnosticState.apiStatus = response.status();
      if (!response.ok()) throw Error('Private fixture API request failed');
      if (route.startsWith('internal/options/') && method === 'PUT') {
        assert.equal(response.status(), 200);
        return null; // Official SystemOptionsEndpoint deliberately returns empty200.
      }
      return response.json();
    }
    enter('initial-setup');
    const requiredRoute = 'internal/options/?query=is:required';
    const requiredOptions = await api(requiredRoute);
    const configuration = setupPayload(requiredOptions, config.base, config.email);
    await api(requiredRoute, 'PUT', configuration);
    verifySetup(await api(requiredRoute), configuration, config.base);
    enter('setup-navigation');
    navigationStatus = -1;
    const setupResponse = await page.reload({waitUntil: 'domcontentloaded', timeout: 60000});
    navigationStatus = setupResponse?.status() ?? -1;
    assert.ok(navigationStatus >= 200 && navigationStatus < 300);
    enter('setup-verification');
    // Read one public bootstrap boolean only; never export the complete object.
    assert.equal(await page.evaluate(() => window.__initialData?.needsUpgrade === false), true);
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
    expectedIssueId = String(issue.id);
    assert.match(expectedIssueId, /^\d+$/);
    expectedSelection = {projectId: String(project.id), projectSlug: project.slug, organization: org, issueId: expectedIssueId};
    const bootstrapSelection = new URLSearchParams({all_projects: '1'});
    bootstrapSelection.append('collapse', 'latestDeploys');
    bootstrapSelection.append('collapse', 'unusedFeatures');
    enter('project-bootstrap');
    await until(async () => {
      const projects = await api(`organizations/${org}/projects/?${bootstrapSelection.toString()}`);
      assert.ok(Array.isArray(projects));
      const selected = projects.find(item => String(item.id) === expectedSelection.projectId);
      if (selected) assert.equal(typeof selected.hasAccess, 'boolean');
      return selected?.hasAccess === true;
    });
    const issueSelection = new URLSearchParams({project: String(project.id), query: 'environment:synthetic-lab', statsPeriod: '14d', sort: 'date'});
    enter('organization-feed');
    await until(async () => {
      const feed = await api(`organizations/${org}/issues/?${issueSelection.toString()}`);
      return feed.find(value => String(value.id) === expectedIssueId && Number(value.count) >= 3);
    });
    const issuesLocation = new URL('/organizations/' + encodeURIComponent(org) + '/issues/', config.base);
    issuesLocation.search = issueSelection.toString();
    async function navigateIssues(attempt) {
      Object.assign(diagnosticState, {issueAttempt: attempt, browserResponses: [], organizationFeed: {}, projectFeed: {}, projectsBootstrap: {}, projectBootstrapStatus: -1, pageerrorCount: 0, consoleErrorCount: 0, jsErrorKinds: {}, resourceFailures: {}, networkFailures: {}, blockedNavigationCount: 0, blockedResourceCount: 0});
      enter('issues-navigation');
      navigationStatus = -1;
      const response = await page.goto(issuesLocation.toString(), {waitUntil: 'domcontentloaded', timeout: 60000});
      navigationStatus = response?.status() ?? -1;
      assert.ok(navigationStatus >= 200 && navigationStatus < 300);
      enter('issues-title');
    }
    await navigateIssues(1);
    try {
      await page.getByText(/Synthetic dependency unavailable/).first().waitFor({timeout: 30000});
    } catch (error) {
      if (error.name !== 'TimeoutError') throw error;
      // A single real re-navigation handles fresh-project frontend initialization.
      // Retry the ORIGINAL filters, never a URL the UI may have rewritten.
      await navigateIssues(2);
      await page.getByText(/Synthetic dependency unavailable/).first().waitFor({timeout: 60000});
    }
    enter('issues-screenshot');
    await dismissFirstUse(page, 'issues');
    await page.getByText(/Synthetic dependency unavailable/).first().waitFor({state: 'visible', timeout: 10000});
    await page.screenshot({path: path.join(output, 'sentry-issues.png'), fullPage: false});
    enter('status-mutation');
    await api(`issues/${issue.id}/`, 'PUT', {status: 'resolved'});
    assert.equal((await api(`issues/${issue.id}/`)).status, 'resolved');
    enter('detail-navigation');
    navigationStatus = -1;
    const detailResponse = await page.goto(config.base + `/organizations/${org}/issues/${issue.id}/?project=${project.id}`, {waitUntil: 'domcontentloaded', timeout: 60000});
    navigationStatus = detailResponse?.status() ?? -1;
    assert.ok(navigationStatus >= 200 && navigationStatus < 300);
    enter('detail-title');
    await page.getByText(/Synthetic dependency unavailable/).first().waitFor({timeout: 60000});
    enter('detail-status');
    await page.getByText('Resolved', {exact: true}).first().waitFor({timeout: 60000});
    enter('detail-screenshot');
    await dismissFirstUse(page, 'detail');
    await page.getByText(/Synthetic dependency unavailable/).first().waitFor({state: 'visible', timeout: 10000});
    await page.getByText('Resolved', {exact: true}).first().waitFor({state: 'visible', timeout: 10000});
    await page.screenshot({path: path.join(output, 'sentry-issue-detail.png'), fullPage: false});
    enter('proof');
    fs.writeFileSync(path.join(config.runtime, 'proof.json'), JSON.stringify({syntheticEventIngested: true,
      privacyCanaryAbsent: true, issueSeenInUI: true, statusMutationVerified: true}), {flag: 'wx', mode: 0o600});
    await context.close();
  } catch (error) {
    failedStage = stage;
    let counts = {};
    if (page) {
      let timer;
      try {
        const selectors = {email: 'input[name="email"]', username: 'input[name="username"]', password: 'input[name="password"]', submit: 'button[type="submit"], input[type="submit"]', forms: 'form', alerts: '[role="alert"]', name: 'input[name="name"]', adminEmail: 'input[name="system.admin-email"]', urlPrefix: 'input[name="system.url-prefix"]', terms: 'input[name="agreeTerms"], input[name="terms"]'};
        const counted = await Promise.race([
          Promise.all(Object.entries(selectors).map(async ([name, selector]) => [name, await page.locator(selector).count(), await page.locator(':is(' + selector + '):visible').count()])),
          new Promise((_, reject) => {timer = setTimeout(() => reject(Error('count deadline')), 1000);}),
        ]);
        counts = Object.fromEntries(counted.map(([name, count]) => [name, count]));
        diagnosticState.visibleCounts = Object.fromEntries(counted.map(([name, , visible]) => [name, visible]));
        diagnosticState.pathClass = pathClass(page.url());
        diagnosticState.originMatches = new URL(page.url()).origin === origin.origin;
        const topology = {lists: page.locator('[data-test-id="issue-list"]:visible'), rows: page.locator('[data-test-id="group"]:visible'), selectableRows: page.getByLabel('Select Issue', {exact: true}), loading: page.getByRole('progressbar'), loadErrors: page.locator('[data-test-id="loading-error"]:visible'), emptyStates: page.locator('[data-test-id="empty-state"]:visible'), headers: page.locator('[data-test-id="event-issue-header"]:visible'), expectedDetailLinks: expectedIssueId ? page.locator('[data-issue-title-link][href*="/issues/' + expectedIssueId + '/"]:visible') : page.locator('[data-nonexistent-private-probe]'), syntheticType: page.getByText('SyntheticDependencyError', {exact: false}).filter({visible: true}), syntheticValue: page.getByText('Synthetic dependency unavailable', {exact: false}).filter({visible: true}), remainCalm: page.getByText(/Remain Calm/i).filter({visible: true}), somethingWrong: page.getByText(/Something went wrong/i).filter({visible: true})};
        let topologyTimer;
        try {
          diagnosticState.issueTopology = await Promise.race([Promise.all(Object.entries(topology).map(async ([name, locator]) => [name, await locator.count()])).then(Object.fromEntries), new Promise((_, reject) => {topologyTimer = setTimeout(() => reject(Error('topology deadline')), 1000);})]);
        } finally {clearTimeout(topologyTimer);}

      } catch (_) { /* Missing/closed page is represented by -1, never HTML. */ }
      finally { clearTimeout(timer); }
    }
    diagnostic = failureDiagnostic(failedStage, error, counts, navigationStatus, diagnosticState);
    throw error;
  }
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
})().catch(error => {
  console.error('SENTRY_BROWSER_FAILED ' + (failedStage || stage));
  console.error('SENTRY_BROWSER_DIAGNOSTIC ' + JSON.stringify(diagnostic || failureDiagnostic(failedStage || stage, error)));
  process.exitCode = 1;
});
