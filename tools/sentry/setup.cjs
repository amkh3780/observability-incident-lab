'use strict';
const assert = require('node:assert/strict');
// Mirrors the official InstallWizard's authenticated required-options save.
// Never writes the private version-configured flag or suppresses the UI gate.
function setupPayload(options, base, email) {
  assert.ok(options && typeof options === 'object' && !Array.isArray(options));
  assert.equal(options['system.url-prefix']?.value, base);
  const desired = {'system.url-prefix': base, 'system.admin-email': email,
    'beacon.anonymous': true, 'beacon.record_cpu_ram_usage': false,
    'auth.allow-registration': false};
  const payload = {};
  for (const [key, value] of Object.entries(desired)) {
    assert.ok(options[key]?.field && typeof options[key].field.disabled === 'boolean');
    if (!options[key].field.disabled) payload[key] = value;
  }
  assert.ok(Object.keys(payload).length > 0);
  return payload;
}
function verifySetup(options, payload, base) {
  assert.equal(options['system.url-prefix']?.value, base);
  for (const [key, value] of Object.entries(payload)) assert.equal(options[key]?.value, value);
}
module.exports = {setupPayload, verifySetup};
