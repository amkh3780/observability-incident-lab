'use strict';

// Native Sentry 26.11 controls: assistant/guideAnchor.tsx and tours/startTour.tsx.
// Optional first-use UI is dismissed by clicks; screenshot pixels are untouched.
async function dismissFirstUse(page, view) {
  if (!['issues', 'detail'].includes(view)) throw new TypeError('Unknown first-use view');
  const button = page.getByRole('button', {name: view === 'issues' ? 'Got It' : 'Maybe later', exact: true});
  try {
    await button.waitFor({state: 'visible', timeout: 3000});
  } catch (error) {
    if (error.name !== 'TimeoutError') throw error;
  }
  if (await button.isVisible()) await button.click();
  await button.waitFor({state: 'hidden', timeout: 10000});
  if (view === 'issues') {
    await page.getByText(/Sentry automatically groups similar events together into an issue/).waitFor({state: 'hidden', timeout: 10000});
  } else {
    await page.getByText('Welcome to issue details', {exact: true}).waitFor({state: 'hidden', timeout: 10000});
    await page.getByRole('dialog').waitFor({state: 'hidden', timeout: 10000});
  }
}

module.exports = {dismissFirstUse};
