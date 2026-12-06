'use strict';

// Closed vocabulary only: never emit error.message, selector text, paths,
// exception-controlled names, HTTP bodies or any credential/configuration value.
const STAGES = new Set([
  'configuration', 'browser-launch', 'browser-connect', 'login-navigation',
  'login-username', 'login-password', 'login-submit', 'login-redirect',
  'dashboard-navigation', 'dashboard-title', 'panel-titles', 'data-count',
  'chart-render', 'privacy-check', 'screenshot', 'browser-cleanup',
]);
function failureMarker(stage, error) {
  const message = typeof error?.message === 'string' ? error.message : '';
  let kind = 'error';
  if (message.includes("Executable doesn't exist")) kind = 'missing-browser';
  else if (/ERR_CERT/.test(message)) kind = 'certificate-trust';
  else if (error?.name === 'TimeoutError') kind = 'timeout';
  else if (message === 'Privacy canary visible in actual UI') kind = 'privacy-canary';
  else if (message === 'Dashboard panel error') kind = 'panel-error';
  else if (message === 'Owned browser exit was not verified' || message === 'Browser cleanup deadline') kind = 'cleanup';
  return `ELK_CAPTURE_FAILURE stage=${STAGES.has(stage) ? stage : 'configuration'} kind=${kind}`;
}
module.exports = {failureMarker};
