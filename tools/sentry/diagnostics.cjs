'use strict';
const stages = new Set(['configuration', 'launch', 'identity', 'context', 'tls-login',
  'login-goto', 'login-email', 'login-password', 'login-submit', 'login-redirect',
  'fixture-setup', 'sdk-ingestion', 'grouping', 'backend-privacy', 'issues-screenshot',
  'status-mutation', 'detail-screenshot', 'proof', 'cleanup']);
const fields = ['email', 'username', 'password', 'submit', 'forms', 'alerts'];
const networkCodes = ['ERR_CERT_AUTHORITY_INVALID', 'ERR_CERT_COMMON_NAME_INVALID',
  'ERR_CERT_DATE_INVALID', 'ERR_SSL_PROTOCOL_ERROR', 'ERR_CONNECTION_REFUSED',
  'ERR_CONNECTION_RESET', 'ERR_NAME_NOT_RESOLVED', 'ERR_ABORTED', 'ERR_FAILED',
  'ETIMEDOUT', 'ECONNREFUSED', 'ENOTFOUND', 'EPROTO', 'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT'];
function networkCode(error) {
  const message = typeof error?.message === 'string' ? error.message.slice(0, 8192) : '';
  return networkCodes.find(code => new RegExp('(?:^|[^A-Z_])' + code + '(?:$|[^A-Z_])').test(message)) || 'none-recognized';
}
function pathClass(value) {
  try {const pathname = new URL(value).pathname; return pathname.startsWith('/auth/') ? 'auth' : (/^\/(setup|manage\/settings)|\/welcome\//.test(pathname) ? 'setup' : 'other');}
  catch (_) {return 'unknown';}
}
function failureDiagnostic(stage, error, counts = {}, navigationStatus = -1, state = {}) {
  return {
    stage: stages.has(stage) ? stage : 'configuration',
    errorKind: ['Error', 'TimeoutError', 'AssertionError', 'TypeError'].includes(error?.name) ? error.name : 'Other',
    networkCode: networkCode(error),
    requestNetworkCode: networkCodes.includes(state.requestNetworkCode) ? state.requestNetworkCode : 'none-recognized',
    pathClass: ['auth', 'setup', 'other'].includes(state.pathClass) ? state.pathClass : 'unknown',
    apiRouteKind: ['organizations', 'teams', 'projects', 'keys', 'issues', 'latest-event', 'resolve'].includes(state.apiRouteKind) ? state.apiRouteKind : 'none',
    apiStatus: Number.isInteger(state.apiStatus) && state.apiStatus >= 100 && state.apiStatus <= 599 ? state.apiStatus : -1,
    navigationStatus: Number.isInteger(navigationStatus) && navigationStatus >= 100 && navigationStatus <= 599 ? navigationStatus : -1,
    fieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(counts[field]) && counts[field] >= 0 && counts[field] <= 1000 ? counts[field] : -1])),
    visibleFieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(state.visibleCounts?.[field]) && state.visibleCounts[field] >= 0 && state.visibleCounts[field] <= 1000 ? state.visibleCounts[field] : -1])),
  };
}
module.exports = {stages, fields, networkCodes, networkCode, pathClass, failureDiagnostic};
