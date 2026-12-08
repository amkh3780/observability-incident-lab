export const steps = [
  'capture-start',
  'dependency-failure-1',
  'dependency-failure-2',
  'dependency-recovered',
  'response-lost',
  'idempotent-retry',
];
export const failures = {
  'dependency-failure-1': {fingerprint: 'checkout-dependency', type: 'DependencyUnavailable', status: 503},
  'dependency-failure-2': {fingerprint: 'checkout-dependency', type: 'DependencyUnavailable', status: 503},
  'response-lost': {fingerprint: 'checkout-response', type: 'CommittedResponseLost', status: 504},
};
export const labels = {
  'capture-start': 'Operator started offline recording',
  'dependency-failure-1': 'First attempt rejected · HTTP 503',
  'dependency-failure-2': 'Second attempt rejected · HTTP 503',
  'dependency-recovered': 'Dependency restored · HTTP 201',
  'response-lost': 'Order committed but response lost · HTTP 504',
  'idempotent-retry': 'Same request returned the existing order · HTTP 200',
};
