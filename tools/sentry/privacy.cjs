'use strict';
// Rebuild the event from a small allowlist before any SDK transport can send it.
module.exports = function privateEvent(event) {
  const frames = (event.exception?.values?.[0]?.stacktrace?.frames || []).slice(-8).map(frame => ({
    filename: 'synthetic-worker.cjs',
    function: ['syntheticFailure', 'emitSyntheticErrors'].includes(frame.function) ? frame.function : 'synthetic-worker',
    lineno: Number.isSafeInteger(frame.lineno) && frame.lineno > 0 ? frame.lineno : 1,
    in_app: true,
  }));
  return {
    event_id: event.event_id,
    timestamp: event.timestamp,
    platform: 'node',
    level: 'error',
    release: 'incident-lab@v1',
    environment: 'synthetic-lab',
    fingerprint: ['synthetic-dependency-unavailable'],
    exception: {values: [{type: 'SyntheticDependencyError', value: 'Synthetic dependency unavailable', stacktrace: {frames}}]},
  };
};
