'use strict';
const stages = new Set(['configuration', 'launch', 'identity', 'context', 'tls-login',
  'login-goto', 'login-email', 'login-password', 'login-submit', 'login-redirect',
  'initial-setup', 'setup-navigation', 'setup-verification', 'fixture-setup', 'sdk-ingestion', 'grouping', 'organization-feed', 'backend-privacy', 'issues-screenshot',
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
const responseKinds = ['organization-issues', 'project-issues', 'issue-detail', 'events', 'projects', 'members', 'setup-options', 'other-owned-api'];
const topologyKeys = ['lists', 'rows', 'selectableRows', 'loading', 'loadErrors', 'emptyStates', 'headers', 'expectedDetailLinks', 'syntheticType', 'syntheticValue', 'remainCalm', 'somethingWrong'];
const jsKinds = ['TypeError', 'ReferenceError', 'SyntaxError', 'RangeError', 'Error', 'Other'];
function ownedApiKind(value, origin) {
  try {
    const url = new URL(value);
    if (url.username || url.password || url.origin !== origin || !url.pathname.startsWith('/api/0/')) return null;
    const path = url.pathname.slice(7);
    if (/^organizations\/[^/]+\/issues\/?$/.test(path)) return 'organization-issues';
    if (/^projects\/[^/]+\/[^/]+\/issues\/?$/.test(path)) return 'project-issues';
    if (/^(organizations\/[^/]+\/)?issues\/\d+\/?$/.test(path)) return 'issue-detail';
    if (/^(organizations\/[^/]+\/)?issues\/\d+\/events(?:\/|$)/.test(path)) return 'events';
    if (/^(organizations\/[^/]+\/projects|projects\/[^/]+\/[^/]+)\/?$/.test(path)) return 'projects';
    if (/^organizations\/[^/]+\/members\/?$/.test(path)) return 'members';
    if (path === 'internal/options/') return 'setup-options';
    return 'other-owned-api';
  } catch (_) {return null;}
}
function feedSummary(raw, status) {
  const empty = {seen: true, status, rowCount: -1, containsSynthetic: false, bodyWithinLimit: false};
  if (!Buffer.isBuffer(raw) || raw.length > 65536) return empty;
  try {
    const value = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(value) || value.length > 100) return empty;
    return {seen: true, status, rowCount: value.length, bodyWithinLimit: true,
      containsSynthetic: value.some(item => typeof item?.title === 'string' && item.title.includes('Synthetic dependency unavailable'))};
  } catch (_) {return empty;}
}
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
    projectBootstrapStatus: Number.isInteger(state.projectBootstrapStatus) && state.projectBootstrapStatus >= 100 && state.projectBootstrapStatus <= 599 ? state.projectBootstrapStatus : -1,
    pageerrorCount: count(state.pageerrorCount),
    consoleErrorCount: count(state.consoleErrorCount),
    jsErrorKinds: Object.fromEntries(jsKinds.map(kind => [kind, count(state.jsErrorKinds?.[kind])])),
    issueTopology: Object.fromEntries(topologyKeys.map(key => [key, Number.isInteger(state.issueTopology?.[key]) && state.issueTopology[key] >= 0 && state.issueTopology[key] <= 1000 ? state.issueTopology[key] : -1])),
    browserResponses: (Array.isArray(state.browserResponses) ? state.browserResponses : []).filter(item => responseKinds.includes(item?.route) && Number.isInteger(item.status) && item.status >= 100 && item.status <= 599).slice(-3).map(item => ({route: item.route, status: item.status, count: count(item.count)})),
    issueFeed: {seen: state.issueFeed?.seen === true, status: Number.isInteger(state.issueFeed?.status) && state.issueFeed.status >= 100 && state.issueFeed.status <= 599 ? state.issueFeed.status : -1, rowCount: Number.isInteger(state.issueFeed?.rowCount) && state.issueFeed.rowCount >= 0 && state.issueFeed.rowCount <= 100 ? state.issueFeed.rowCount : -1, containsSynthetic: state.issueFeed?.containsSynthetic === true, bodyWithinLimit: state.issueFeed?.bodyWithinLimit === true},
    fieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(counts[field]) && counts[field] >= 0 && counts[field] <= 1000 ? counts[field] : -1])),
    visibleFieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(state.visibleCounts?.[field]) && state.visibleCounts[field] >= 0 && state.visibleCounts[field] <= 1000 ? state.visibleCounts[field] : -1])),
  };
}
module.exports = {stages, fields, networkCodes, networkCode, resourceKinds, pathClass, ownedApiKind, feedSummary, responseKinds, topologyKeys, jsKinds, failureDiagnostic};
