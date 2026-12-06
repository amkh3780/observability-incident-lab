'use strict';
const { chromium } = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const { failureMarker } = require('./diagnostics.cjs');
let captureStage = 'configuration';

function starttime(pid) {
  const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  const fields = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/);
  if (!/^\d+$/.test(fields[19])) throw Error('Invalid browser process identity');
  return fields[19];
}

async function bounded(operation, milliseconds) {
  let timer;
  try {
    return await Promise.race([
      operation(),
      new Promise((_, reject) => { timer = setTimeout(() => reject(Error('Browser cleanup deadline')), milliseconds); }),
    ]);
  } finally { clearTimeout(timer); }
}

(async () => {
  const [configPath, identityPath] = process.argv.slice(2);
  const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  const {phase, destination, url, owner, username, password, dashboard, canaries, total} = config;
  if (!['baseline', 'error-burst', 'recovery'].includes(phase)) throw Error('Invalid capture phase');
  if (!identityPath || !path.isAbsolute(identityPath) || !/^[a-z0-9][a-z0-9-]{0,79}$/.test(owner || '')) throw Error('Invalid private browser identity arguments');
  const target = new URL(url);
  if (target.hostname !== '127.0.0.1' || target.protocol !== 'https:' || target.username || target.password) throw Error('Only TLS loopback Kibana permitted');
  let server, browser, identity, cleanupPromise, launchPromise;
  function originalBrowserAlive() {
    if (!identity) return false;
    try { return starttime(identity.pid) === identity.starttime; }
    catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  }
  function closeBrowser() {
    if (cleanupPromise) return cleanupPromise;
    cleanupPromise = (async () => {
      if (launchPromise && !server) {
        try { await launchPromise; } catch (_) { /* launchServer cleans a failed launch */ }
      }
      if (browser) {
        try { await bounded(() => browser.close(), 1000); } catch (_) { /* close the actual server below */ }
      }
      if (server) {
        try { await bounded(() => server.close(), 3000); }
        catch (_) { try { await bounded(() => server.kill(), 3000); } catch (_) { /* independent owner cleanup must verify */ } }
      }
      const deadline = Date.now() + 1500;
      while (originalBrowserAlive() && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50));
      if (originalBrowserAlive() && server) {
        try { await bounded(() => server.kill(), 1000); } catch (_) { /* keep private identity for the harness */ }
      }
      // Never unlink identityPath, even on success: the harness separately proves
      // the browser process GROUP is absent before removing its private folder.
      return !originalBrowserAlive();
    })();
    return cleanupPromise;
  }
  const terminate = () => { closeBrowser().then(() => process.exit(143), () => process.exit(1)); };
  const interrupt = () => { closeBrowser().then(() => process.exit(130), () => process.exit(1)); };
  process.once('SIGTERM', terminate);
  process.once('SIGINT', interrupt);
  try {
    // Playwright creates a detached browser group. Record its REAL leader, never
    // assume that the capture Node process and Chromium share a process group.
    captureStage = 'browser-launch';
    launchPromise = chromium.launchServer({headless: true, host: '127.0.0.1',
      handleSIGTERM: false, handleSIGINT: false, handleSIGHUP: false,
      args: [`--class=portfolio-${owner}`], timeout: 30000}).then(value => { server = value; return value; });
    await launchPromise;
    const child = server.process();
    if (!Number.isSafeInteger(child.pid) || child.pid <= 1) throw Error('Missing browser process identity');
    identity = {pid: child.pid, starttime: starttime(child.pid), owner};
    fs.writeFileSync(identityPath, JSON.stringify(identity) + '\n', {flag: 'wx', mode: 0o600});
    // The private websocket endpoint remains in memory; never log or persist it.
    captureStage = 'browser-connect';
    browser = await chromium.connect(server.wsEndpoint());
    const context = await browser.newContext({viewport: {width: 1600, height: 1100}, deviceScaleFactor: 1});
    // Authentication is a real readonly Kibana login, scoped to this TLS origin.
    // External help, telemetry, font or CDN requests are blocked, never proxied.
    await context.route('**/*', route => {
      const requestURL = new URL(route.request().url());
      return requestURL.origin === target.origin ? route.continue() : route.abort();
    });
    const page = await context.newPage();
    captureStage = 'login-navigation';
    await page.goto(url + '/login', {waitUntil:'domcontentloaded', timeout:90000});
    captureStage = 'login-username';
    await page.getByLabel('Username', {exact:true}).fill(username, {timeout:90000});
    captureStage = 'login-password';
    await page.getByLabel('Password', {exact:true}).fill(password);
    captureStage = 'login-submit';
    await page.getByRole('button', {name:'Log in', exact:true}).click();
    captureStage = 'login-redirect';
    await page.waitForURL(current => current.pathname !== '/login', {timeout:90000});
    captureStage = 'dashboard-navigation';
    await page.goto(url + '/app/dashboards#/view/'+encodeURIComponent(dashboard), {waitUntil:'domcontentloaded', timeout:90000});
    captureStage = 'dashboard-title';
    await page.getByText('Synthetic incident investigation', {exact:true}).first().waitFor({timeout:90000});
    captureStage = 'panel-titles';
    for (const title of ['Indexed synthetic requests','Synthetic 503 errors','Completed scenario phases',
      'Observed request count by phase','Observed synthetic error rate by phase (%)']) {
      await page.getByText(title, {exact:true}).first().waitFor({timeout:90000});
    }
    captureStage = 'data-count';
    await page.getByText(String(total), {exact:true}).first().waitFor({timeout:90000});
    captureStage = 'chart-render';
    await page.locator('canvas').first().waitFor({timeout:90000});
    captureStage = 'privacy-check';
    const text = await page.locator('body').innerText();
    if (canaries.some(canary => text.includes(canary))) throw Error('Privacy canary visible in actual UI');
    if (await page.locator('[data-test-subj="embeddableError"]').count()) throw Error('Dashboard panel error');
    captureStage = 'screenshot';
    await page.screenshot({path: path.join(destination, phase+'-kibana.png'), fullPage:true});
    captureStage = 'browser-cleanup';
    await context.close();
  } finally {
    try { if (!await closeBrowser()) throw Error('Owned browser exit was not verified'); }
    catch (error) { captureStage = 'browser-cleanup'; throw error; }
    finally { process.removeListener('SIGTERM', terminate); process.removeListener('SIGINT', interrupt); }
  }
})().catch((error) => {
  console.error(failureMarker(captureStage, error)); process.exitCode = 1;
});
