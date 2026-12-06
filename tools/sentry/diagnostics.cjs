'use strict';
const stages = new Set(['configuration', 'launch', 'identity', 'context', 'tls-login',
  'login-goto', 'login-email', 'login-password', 'login-submit', 'login-redirect',
  'initial-setup', 'setup-navigation', 'setup-verification', 'fixture-setup', 'sdk-ingestion', 'grouping', 'organization-feed', 'project-bootstrap', 'backend-privacy', 'issues-screenshot',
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
const projectionKeys = ['project', 'query', 'environment', 'statsPeriod', 'start', 'end', 'cursor', 'sort', 'limit', 'collapse', 'all_projects', 'expand'];
function decodeSegment(value) {try {return decodeURIComponent(value);} catch (_) {return null;}}
function queryProjection(value, expected = {}) {
  let url;
  try {url = new URL(value);} catch (_) {url = new URL('https://localhost/');}
  const projects = url.searchParams.getAll('project'), environments = url.searchParams.getAll('environment');
  const query = url.searchParams.get('query');
  const match = url.pathname.match(/^\/api\/0\/projects\/([^/]+)\/([^/]+)\/issues\/?$/);
  return {
    project: !projects.length ? 'none' : (projects.length === 1 && projects[0] === String(expected.projectId) ? 'expected' : (projects.length === 1 && projects[0] === '-1' ? 'all' : 'other')),
    pathnameProjectMatches: Boolean(match && decodeSegment(match[1]) === expected.organization && decodeSegment(match[2]) === expected.projectSlug),
    query: query === 'environment:synthetic-lab' ? 'exact-env' : (query === 'is:unresolved' ? 'default-unresolved' : (query?.includes('issue.priority:') ? 'priority' : (!query ? 'none' : 'other'))),
    environment: !environments.length ? 'none' : (environments.every(item => item === 'synthetic-lab') ? 'synthetic' : 'other'),
    sort: url.searchParams.get('sort') === 'date' ? 'date' : (url.searchParams.get('sort') === 'recommended' ? 'recommended' : (!url.searchParams.has('sort') ? 'none' : 'other')),
    statsPeriod: url.searchParams.get('statsPeriod') === '14d' ? '14d' : (!url.searchParams.has('statsPeriod') ? 'none' : 'other'),
    searchKeys: Object.fromEntries(projectionKeys.map(key => [key, url.searchParams.has(key)])),
    unknownSearchKeyCount: [...new Set(url.searchParams.keys())].filter(key => !projectionKeys.includes(key)).length,
  };
}
function feedRecord(raw, status, value, expected) {
  const record = {...feedSummary(raw, status), containsKnownIssue: false, projection: queryProjection(value, expected)};
  if (record.bodyWithinLimit) {
    const items = JSON.parse(raw.toString('utf8'));
    record.containsKnownIssue = expected?.issueId !== undefined && items.some(item => String(item?.id) === String(expected.issueId));
  }
  return record;
}
function projectsBootstrap(raw, status, expected = {}) {
  const record = {seen: true, status, rowCount: -1, containsExpected: false, hasAccess: 'unknown', bodyWithinLimit: false};
  if (!Buffer.isBuffer(raw) || raw.length > 65536) return record;
  try {
    const items = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(items) || items.length > 1000) return record;
    record.rowCount = items.length; record.bodyWithinLimit = true;
    const selected = expected.projectId === undefined ? undefined : items.find(item => String(item?.id) === String(expected.projectId));
    record.containsExpected = Boolean(selected);
    if (selected?.hasAccess === true) record.hasAccess = 'granted';
    else if (selected?.hasAccess === false) record.hasAccess = 'denied';
  } catch (_) { /* No body content leaves memory. */ }
  return record;
}
function safeProjection(value = {}) {
  return {
    project: ['expected', 'all', 'none', 'other'].includes(value.project) ? value.project : 'none',
    pathnameProjectMatches: value.pathnameProjectMatches === true,
    query: ['exact-env', 'default-unresolved', 'priority', 'other', 'none'].includes(value.query) ? value.query : 'none',
    environment: ['synthetic', 'none', 'other'].includes(value.environment) ? value.environment : 'none',
    sort: ['date', 'recommended', 'none', 'other'].includes(value.sort) ? value.sort : 'none',
    statsPeriod: ['14d', 'none', 'other'].includes(value.statsPeriod) ? value.statsPeriod : 'none',
    searchKeys: Object.fromEntries(projectionKeys.map(key => [key, value.searchKeys?.[key] === true])),
    unknownSearchKeyCount: count(value.unknownSearchKeyCount),
  };
}
function safeFeed(value = {}) {
  return {seen: value.seen === true, status: Number.isInteger(value.status) && value.status >= 100 && value.status <= 599 ? value.status : -1,
    rowCount: Number.isInteger(value.rowCount) && value.rowCount >= 0 && value.rowCount <= 100 ? value.rowCount : -1,
    containsSynthetic: value.containsSynthetic === true, containsKnownIssue: value.containsKnownIssue === true,
    bodyWithinLimit: value.bodyWithinLimit === true, projection: safeProjection(value.projection)};
}
function safeBootstrap(value = {}) {
  return {seen: value.seen === true, status: Number.isInteger(value.status) && value.status >= 100 && value.status <= 599 ? value.status : -1,
    rowCount: Number.isInteger(value.rowCount) && value.rowCount >= 0 && value.rowCount <= 1000 ? value.rowCount : -1,
    containsExpected: value.containsExpected === true, bodyWithinLimit: value.bodyWithinLimit === true,
    hasAccess: ['granted', 'denied', 'unknown'].includes(value.hasAccess) ? value.hasAccess : 'unknown'};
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
    apiRouteKind: ['setup-options', 'project-bootstrap', 'organizations', 'teams', 'projects', 'keys', 'issues', 'latest-event', 'resolve'].includes(state.apiRouteKind) ? state.apiRouteKind : 'none',
    apiStatus: Number.isInteger(state.apiStatus) && state.apiStatus >= 100 && state.apiStatus <= 599 ? state.apiStatus : -1,
    navigationStatus: Number.isInteger(navigationStatus) && navigationStatus >= 100 && navigationStatus <= 599 ? navigationStatus : -1,
    issueAttempt: state.issueAttempt === 2 ? 2 : (state.issueAttempt === 1 ? 1 : 0),
    projectBootstrapStatus: Number.isInteger(state.projectBootstrapStatus) && state.projectBootstrapStatus >= 100 && state.projectBootstrapStatus <= 599 ? state.projectBootstrapStatus : -1,
    pageerrorCount: count(state.pageerrorCount),
    consoleErrorCount: count(state.consoleErrorCount),
    jsErrorKinds: Object.fromEntries(jsKinds.map(kind => [kind, count(state.jsErrorKinds?.[kind])])),
    issueTopology: Object.fromEntries(topologyKeys.map(key => [key, Number.isInteger(state.issueTopology?.[key]) && state.issueTopology[key] >= 0 && state.issueTopology[key] <= 1000 ? state.issueTopology[key] : -1])),
    browserResponses: (Array.isArray(state.browserResponses) ? state.browserResponses : []).filter(item => responseKinds.includes(item?.route) && Number.isInteger(item.status) && item.status >= 100 && item.status <= 599).slice(-3).map(item => ({route: item.route, status: item.status, count: count(item.count)})),
    organizationFeed: safeFeed(state.organizationFeed),
    projectFeed: safeFeed(state.projectFeed),
    projectsBootstrap: safeBootstrap(state.projectsBootstrap),
    fieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(counts[field]) && counts[field] >= 0 && counts[field] <= 1000 ? counts[field] : -1])),
    visibleFieldCounts: Object.fromEntries(fields.map(field => [field, Number.isInteger(state.visibleCounts?.[field]) && state.visibleCounts[field] >= 0 && state.visibleCounts[field] <= 1000 ? state.visibleCounts[field] : -1])),
  };
}
module.exports = {stages, fields, networkCodes, networkCode, resourceKinds, pathClass, ownedApiKind, feedSummary, responseKinds, topologyKeys, jsKinds, projectionKeys, queryProjection, feedRecord, projectsBootstrap, failureDiagnostic};
