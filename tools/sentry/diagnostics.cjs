'use strict';
const stages = new Set(['configuration', 'launch', 'identity', 'context', 'tls-login',
  'login-goto', 'login-email', 'login-password', 'login-submit', 'login-redirect',
  'initial-setup', 'setup-navigation', 'setup-verification', 'fixture-setup', 'sdk-ingestion', 'grouping', 'backend-privacy', 'issues-screenshot',
  'issues-navigation', 'issues-title', 'status-mutation', 'detail-navigation', 'detail-title', 'detail-status', 'detail-screenshot', 'proof', 'cleanup']);
const fields = ['email', 'username', 'password', 'submit', 'forms', 'alerts', 'name', 'adminEmail', 'urlPrefix', 'terms'];
const networkCodes = ['ERR_CERT_AUTHORITY_INVALID', 'ERR_CERT_COMMON_NAME_INVALID',
  'ERR_CERT_DATE_INVALID', 'ERR_SSL_PROTOCOL_ERROR', 'ERR_CONNECTION_REFUSED',
  'ERR_CONNECTION_RESET', 'ERR_NAME_NOT_RESOLVED', 'ERR_ABORTED', 'ERR_FAILED',
  'ETIMEDOUT', 'ECONNREFUSED', 'ENOTFOUND', 'EPROTO', 'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT'];
function networkCode(error) {
  const message = typeof error?.message === 'string' ? error.message.slice(0, 8192) : '';
  return networkCodes.find(code => new RegExp('(?:^|[^A-Z_])' + code + '(?:$|[^A-Z_])').test(message)) || 'none-recognized';
}
const resourceKinds = ['document', 'script', 'stylesheet', 'image', 'font', 'xhr', 'fetch', 'other'];
const pathClasses = ['auth', 'setup', 'onboarding', 'organization-issues', 'issue-detail', 'error', 'other'];
function pathClass(value) {
  try {
    const pathname = new URL(value).pathname;
    if (pathname.startsWith('/auth/')) return 'auth';
    if (/^\/(setup|manage\/settings)/.test(pathname)) return 'setup';
    if (/\/(onboarding|welcome|new-project|getting-started)(?:\/|$)/.test(pathname)) return 'onboarding';
    if (/^\/organizations\/[^/]+\/issues\/\d+(?:\/|$)/.test(pathname)) return 'issue-detail';
    if (/^\/organizations\/[^/]+\/issues\/?$/.test(pathname)) return 'organization-issues';
    if (/^\/(error|500|404|403)(?:\/|$)/.test(pathname)) return 'error';
    return 'other';
  } catch (_) {return 'unknown';}
}
function count(value) {return Number.isSafeInteger(value) && value >= 0 && value <= 1000000 ? value : 0;}
function failureDiagnostic(stage, error, counts = {}, navigationStatus = -1, state = {}) {
  return {
    stage: stages.has(stage) ? stage : 'configuration',
    errorKind: ['Error', 'TimeoutError', 'AssertionError', 'TypeError'].includes(error?.name) ? error.name : 'Other',
    networkCode: networkCode(error),
    requestNetworkCode: networkCodes.includes(state.requestNetworkCode) ? state.requestNetworkCode : 'none-recognized',
    originMatches: state.originMatches === true,
    blockedNavigationCount: count(state.blockedNavigationCount),
    blockedResourceCount: count(state.blockedResourceCount),
    resourceFailures: Object.fromEntries(resourceKinds.map(kind => [kind, count(state.resourceFailures?.[kind])])),
    networkFailures: Object.fromEntries([...networkCodes, 'none-recognized'].map(code => [code, count(state.networkFailures?.[code])])),
    pathClass: pathClasses.includes(state.pathClass) ? state.pathClass : 'unknown',
    apiRouteKind: ['setup-options', 'organizations', 'teams', 'projects', 'keys', 'issues', 'latest-event', 'resolve'].includes(state.apiRouteKind) ? state.apiRouteKind : 'none',
    apiStatus: Number.isInteger(state.apiStatus) && state.apiStatus >= 100 && state.apiStatus <= 599 ? state.apiStatus : -1,
    navigationStatus: Number.isInteger(navigationStatus) && navigationStatus >= 100 && navigationStatus <= 599 ? navigationStatus : -1,
    fieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(counts[field]) && counts[field] >= 0 && counts[field] <= 1000 ? counts[field] : -1])),
    visibleFieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(state.visibleCounts?.[field]) && state.visibleCounts[field] >= 0 && state.visibleCounts[field] <= 1000 ? state.visibleCounts[field] : -1])),
  };
}
module.exports = {stages, fields, networkCodes, networkCode, resourceKinds, pathClass, failureDiagnostic};
