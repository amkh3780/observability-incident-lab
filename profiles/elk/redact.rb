# Logstash Ruby filter: construct a new allowlisted event, never retain the
# untrusted source message, Authorization headers, cookies or nested user data.
# Enum checks also prevent a secret smuggled inside an otherwise allowed field.
def register(params)
end

def filter(event)
  phase = event.get('phase')
  return [] unless ['baseline', 'error-burst', 'recovery'].include?(phase)
  identifier = event.get('event_id')
  return [] unless identifier.is_a?(String) && identifier.match?(/\A(?:baseline|error-burst|recovery)-[0-9]{3}\z/)
  status = event.get('status')
  return [] unless status.is_a?(Integer) && [200, 503].include?(status)
  duration = event.get('duration_ms')
  return [] unless duration.is_a?(Numeric) && duration.finite? && duration >= 0 && duration <= 10000
  route = event.get('route').to_s.split('?', 2).first
  route = '/unknown' unless ['/api/checkout', '/healthz'].include?(route)
  sanitized = LogStash::Event.new({
    '@timestamp' => event.get('@timestamp'),
    'phase' => phase,
    'event_id' => identifier,
    'status' => status,
    'duration_ms' => duration,
    'route' => route,
    'synthetic' => true,
    'message' => status >= 500 ? 'synthetic dependency unavailable' : 'synthetic request completed'
  })
  sanitized.remove('@version')
  [sanitized]
end
