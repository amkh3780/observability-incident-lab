#!/usr/bin/env python3
"""Run the official errors-only stack on an EMPTY disposable GitHub-hosted VM."""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
import yaml

ROOT = Path(__file__).resolve().parents[2]
GIB = 1024 ** 3
BROWSER_STAGES = {'configuration', 'launch', 'identity', 'context', 'tls-login', 'login-goto', 'login-email', 'login-password', 'login-submit', 'login-redirect', 'initial-setup', 'setup-navigation', 'setup-verification', 'fixture-setup', 'sdk-ingestion', 'grouping', 'organization-feed', 'project-bootstrap', 'backend-privacy', 'issues-screenshot', 'issues-navigation', 'issues-title', 'status-mutation', 'detail-navigation', 'detail-title', 'detail-status', 'detail-screenshot', 'proof', 'cleanup'}
SENTRY_REPORTING_OVERRIDE = 'SENTRY_SDK_CONFIG = {**SENTRY_SDK_CONFIG, "dsn": None, "backend_dsn": None, "relay_dsn": None, "sentry_mirror_dsn": None}'
OWNER_LABEL = 'io.incident-lab.owner'
# Exact service names from the checksum-verified official 26.11.0 Compose.
KNOWN_SERVICES = frozenset('''
attachments-consumer clickhouse events-consumer ingest-feedback-events ingest-monitors
ingest-occurrences kafka launchpad-taskworker memcached metrics-consumer
monitors-clock-tasks monitors-clock-tick nginx pgbouncer post-process-forwarder-errors
post-process-forwarder-issue-platform post-process-forwarder-transactions postgres
process-spans redis relay seaweedfs sentry-cleanup smtp snuba-api snuba-eap-items-consumer
snuba-errors-consumer snuba-group-attributes-consumer snuba-issue-occurrence-consumer
snuba-metrics-consumer snuba-outcomes-accepted-consumer snuba-outcomes-billing-consumer
snuba-outcomes-consumer snuba-profiling-functions-consumer
snuba-profiling-profile-chunks-consumer snuba-profiling-profiles-consumer snuba-replacer
snuba-replays-consumer snuba-subscription-consumer-eap-items
snuba-subscription-consumer-events snuba-subscription-consumer-metrics
snuba-subscription-consumer-transactions snuba-transactions-consumer symbolicator
symbolicator-cleanup taskbroker taskscheduler taskworker transactions-consumer
uptime-checker uptime-results vroom web
'''.split())
EXTERNAL_VOLUMES = {'sentry-clickhouse', 'sentry-data', 'sentry-kafka', 'sentry-postgres', 'sentry-redis', 'sentry-seaweedfs'}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def resources():
    memory = {key: int(value) for key, value in re.findall(r'^(MemAvailable|MemTotal|SwapTotal):\s+(\d+)', Path('/proc/meminfo').read_text(), re.M)}
    return {'cpuCount': os.cpu_count() or 0, 'memAvailableMiB': memory['MemAvailable'] // 1024,
            'freeDiskGiB': round(shutil.disk_usage(ROOT).free / GIB, 3)}, memory


def resource_gate(measured, memory, flags, free_bytes):
    require(measured['cpuCount'] >= 2, 'errors-only requires at least two CPUs')
    require(memory['MemTotal'] >= 7000 * 1024 and measured['memAvailableMiB'] >= 8024, 'errors-only RAM floor plus 1 GiB available headroom not met')
    required = {'avx', 'avx2', 'bmi1', 'bmi2', 'f16c', 'fma', 'movbe', 'xsave', 'sse4_1', 'sse4_2', 'popcnt', 'cx16', 'lahf_lm'}
    require(required <= flags and ('abm' in flags or 'lzcnt' in flags), 'x86-64-v3 CPU support is required')
    needed_swap = 16 * GIB if memory['SwapTotal'] * 1024 < 16 * GIB else 0
    require(free_bytes >= 20 * GIB + needed_swap, 'Need 20 GiB free disk after any 16 GiB swap allocation')
    return needed_swap


def safe_archive(raw, destination, expected_sha):
    require(hashlib.sha256(raw).hexdigest() == expected_sha, 'Official archive checksum mismatch')
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        require(sum(member.size for member in archive.getmembers()) < 50 * 1024 * 1024, 'Unexpected archive size')
        archive.extractall(destination, filter='data')


def compose_key_values(value, field):
    """Normalize Compose's mapping/list/null syntax before private changes."""
    if value is None: return {}
    if isinstance(value, dict): return value.copy()
    require(isinstance(value, list), 'Unexpected Compose ' + field + ' shape')
    result = {}
    for item in value:
        require(isinstance(item, str) and item.partition('=')[0], 'Unexpected Compose ' + field + ' entry')
        key, separator, content = item.partition('=')
        require(key not in result, 'Duplicate Compose ' + field + ' key')
        result[key] = content if separator else None
    return result


def configure_compose(compose, owner, access, secret):
    require(isinstance(compose, dict) and isinstance(compose.get('services'), dict), 'Unexpected Compose services shape')
    for service in compose['services'].values():
        require(isinstance(service, dict), 'Unexpected Compose service shape')
        service['labels'] = compose_key_values(service.get('labels'), 'service labels')
        service['labels'][OWNER_LABEL] = owner
        if 'environment' not in service: continue
        environment = compose_key_values(service['environment'], 'environment')
        for name in ('AWS_ACCESS_KEY_ID', 'AWS_ACCESS_KEY'):
            if name in environment: environment[name] = access
        for name in ('AWS_SECRET_ACCESS_KEY', 'AWS_SECRET_KEY'):
            if name in environment: environment[name] = secret
        service['environment'] = environment
    volumes = compose.get('volumes', {})
    require(isinstance(volumes, dict), 'Unexpected Compose volumes shape')
    for name, declaration in volumes.items():
        if declaration is None: declaration = {}; volumes[name] = declaration
        require(isinstance(declaration, dict), 'Unexpected Compose volume declaration')
        require(type(declaration.get('external', False)) is bool, 'Unexpected Compose external volume flag')
        if not declaration.get('external', False):
            declaration['labels'] = compose_key_values(declaration.get('labels'), 'volume labels')
            declaration['labels'][OWNER_LABEL] = owner
    return compose


def apply_nginx_override(compose, override):
    """One reviewed official-image patch; all other upstream images stay intact."""
    require(override.get('schemaVersion') == 1 and override.get('service') == 'nginx', 'Unexpected image override scope')
    require(override.get('upstreamImage') == 'nginx:1.31.8-alpine' and compose['services']['nginx']['image'] == override['upstreamImage'], 'Unexpected upstream Nginx image')
    image, digest = override.get('image'), override.get('indexDigest')
    require(isinstance(image, str) and re.fullmatch(r'nginx:1\.31\.10-alpine@sha256:[0-9a-f]{64}', image), 'Override must use the reviewed official Nginx image')
    require(isinstance(digest, str) and image.endswith('@' + digest) and override.get('configUser') == 'root', 'Override verification metadata mismatch')
    compose['services']['nginx']['image'] = image


def apply_relay_volume_overrides(compose, owner, override):
    """Cover Relay's two proven image VOLUMEs, never arbitrary anonymous mounts."""
    expected = {'sentry-relay-config': '/etc/relay', 'sentry-relay-work': '/work'}
    require(override.get('schemaVersion') == 1 and override.get('service') == 'relay' and override.get('release') == '26.11.0' and override.get('mappings') == expected, 'Unexpected Relay volume override scope')
    image, digest = override.get('image'), override.get('indexDigest')
    require(isinstance(image, str) and re.fullmatch(r'ghcr\.io/getsentry/relay:26\.11\.0@sha256:[0-9a-f]{64}', image) and isinstance(digest, str) and image.endswith('@' + digest), 'Unexpected Relay image pin')
    require(override.get('imageVolumes') == ['/etc/relay', '/work'], 'Unexpected Relay image volume metadata')
    relay = compose['services']['relay']
    require(relay.get('image') == '$RELAY_IMAGE' and isinstance(relay.get('volumes'), list), 'Unexpected upstream Relay image or mount shape')
    mounts = relay['volumes']
    require(any(isinstance(mount, dict) and mount.get('type') == 'bind' and mount.get('source') == './relay' and mount.get('target') == '/work/.relay' and mount.get('read_only') is True for mount in mounts), 'Relay private read-only child bind missing')
    targets = {mount.get('target') if isinstance(mount, dict) else mount.split(':')[1] for mount in mounts}
    require(not (set(expected.values()) & targets) and not (set(expected) & set(compose['volumes'])), 'Relay parent volume already overridden')
    # Official Dockerfile.release declares /etc/relay and /work. Child bind
    # /work/.relay remains read-only and unchanged over the named parent volume.
    for name, target in expected.items():
        compose['volumes'][name] = {'labels': {OWNER_LABEL: owner}}
        mounts.append({'type': 'volume', 'source': name, 'target': target})


def safe_container_status(entry, project, owner):
    """Reject foreign ownership before diagnostics or any container-log read."""
    labels = entry.get('Config', {}).get('Labels') or {}
    require(labels.get('com.docker.compose.project') == project and labels.get(OWNER_LABEL) == owner, 'Foreign container diagnostic forbidden')
    service = labels.get('com.docker.compose.service')
    require(service in KNOWN_SERVICES, 'Unexpected diagnostic service')
    state = entry.get('State') or {}
    status = state.get('Status', 'unknown')
    health = (state.get('Health') or {}).get('Status', 'none')
    require(status in {'created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead', 'unknown'}, 'Unexpected container state')
    require(health in {'none', 'healthy', 'unhealthy', 'starting'}, 'Unexpected container health')
    code, oom = state.get('ExitCode', 0), state.get('OOMKilled', False)
    require(type(code) is int and 0 <= code <= 255 and type(oom) is bool, 'Unexpected container exit metadata')
    result = {'service': service, 'state': status, 'health': health, 'exitCode': code, 'oomKilled': oom}
    if service == 'nginx':
        user = entry.get('Config', {}).get('User', '')
        result['imageUser'] = 'root-default' if user == '' else ('root-explicit' if user in ('0', 'root', '0:0', 'root:root') else 'nonroot-or-unknown')
    return result


def classify_private_logs(raw):
    """Map at most 64 KiB of private log tail to fixed, nonverbatim categories."""
    value = raw[:65536].decode('utf-8', errors='replace').lower()
    rules = {
        'tls-key-permission': r'(?:cannot load certificate|private.key|bio_new_file)[^\n]{0,300}permission denied',
        'permission-denied': r'permission denied|operation not permitted',
        'tls-configuration': r'ssl_ctx_use|pem_read_bio|no start line|cannot load certificate',
        'authentication-rejected': r'password authentication failed|access denied for user|invalidaccesskeyid|signaturedoesnotmatch|invalidaccesskey',
        'connection-refused': r'connection refused|could not connect to server',
        'dns-failure': r'name or service not known|temporary failure in name resolution|host not found|could not resolve',
        'configuration-rejected': r'improperlyconfigured|invalid configuration|configuration file[^\n]{0,200}failed|unknown directive|duplicate directive',
        'dependency-unhealthy': r'dependency failed|unhealthy',
        'memory-exhausted': r'out of memory|oomkill|cannot allocate memory',
        'image-unavailable': r'manifest unknown|pull access denied|toomanyrequests|failed to resolve reference',
        'storage-exhausted': r'no space left on device|disk quota exceeded',
    }
    return sorted(name for name, pattern in rules.items() if re.search(pattern, value)) or ['no-recognized-error']


def inventory_summary(containers, volumes, declared, project, owner):
    """Only counts, booleans and pinned service enums may leave inventory checks."""
    require(isinstance(containers, list) and len(containers) <= 80 and isinstance(volumes, list) and len(volumes) <= 256, 'Unexpected inventory bound')
    container_groups, volume_groups, references = {}, {}, {}
    unexpected_containers = unexpected_volumes = 0
    for entry in containers:
        require(isinstance(entry, dict), 'Unexpected container inventory shape')
        labels = entry.get('Config', {}).get('Labels') or {}
        same_project, same_owner = labels.get('com.docker.compose.project') == project, labels.get(OWNER_LABEL) == owner
        service = labels.get('com.docker.compose.service')
        known = service in KNOWN_SERVICES
        owned = same_project and same_owner and known
        unexpected_containers += not owned
        service_enum = service if known else 'unknown-service'
        key = (service_enum, same_project, same_owner, labels.get('com.docker.compose.oneoff') in ('True', 'true'))
        container_groups[key] = container_groups.get(key, 0) + 1
        if owned:
            for mount in entry.get('Mounts', []):
                if mount.get('Type') == 'volume' and isinstance(mount.get('Name'), str):
                    references.setdefault(mount['Name'], set()).add(service)
    for entry in volumes:
        require(isinstance(entry, dict) and isinstance(entry.get('Name'), str), 'Unexpected volume inventory shape')
        name, labels = entry['Name'], entry.get('Labels') or {}
        is_declared, same_owner = name in declared, labels.get(OWNER_LABEL) == owner
        unexpected_volumes += not (is_declared and same_owner)
        key = (is_declared, same_owner, labels.get('com.docker.compose.project') == project,
               bool(re.fullmatch(r'[0-9a-f]{64}', name)), tuple(sorted(references.get(name, set()))))
        volume_groups[key] = volume_groups.get(key, 0) + 1
    return {'containerCount': len(containers), 'volumeCount': len(volumes),
            'unexpectedContainerCount': unexpected_containers, 'unexpectedVolumeCount': unexpected_volumes,
            'containerGroups': [{'service': key[0], 'projectMatches': key[1], 'ownerMatches': key[2], 'oneOff': key[3], 'count': count} for key, count in sorted(container_groups.items())],
            'volumeGroups': [{'declared': key[0], 'ownerMatches': key[1], 'projectMatches': key[2], 'anonymousNameShape': key[3], 'referencingServices': list(key[4]), 'count': count} for key, count in sorted(volume_groups.items())]}


def valid_feed_projection(value):
    if not isinstance(value, dict) or set(value) != {'project', 'pathnameProjectMatches', 'query', 'environment', 'statsPeriod', 'sort', 'searchKeys', 'unknownSearchKeyCount'}: return False
    if value['project'] not in {'expected', 'all', 'none', 'other'} or type(value['pathnameProjectMatches']) is not bool: return False
    if value['query'] not in {'exact-env', 'default-unresolved', 'priority', 'other', 'none'} or value['environment'] not in {'synthetic', 'none', 'other'} or value['statsPeriod'] not in {'14d', 'none', 'other'}: return False
    if value['sort'] not in {'date', 'recommended', 'none', 'other'}: return False
    keys = value['searchKeys']
    if not isinstance(keys, dict) or set(keys) != {'project', 'query', 'environment', 'statsPeriod', 'start', 'end', 'cursor', 'sort', 'limit', 'collapse', 'all_projects', 'expand'} or not all(type(flag) is bool for flag in keys.values()): return False
    return type(value['unknownSearchKeyCount']) is int and 0 <= value['unknownSearchKeyCount'] <= 1000000


def valid_feed_record(value):
    if not isinstance(value, dict) or set(value) != {'seen', 'status', 'rowCount', 'containsSynthetic', 'containsKnownIssue', 'bodyWithinLimit', 'projection'}: return False
    if not all(type(value[key]) is bool for key in ('seen', 'containsSynthetic', 'containsKnownIssue', 'bodyWithinLimit')): return False
    if type(value['status']) is not int or not (value['status'] == -1 or 100 <= value['status'] <= 599): return False
    return type(value['rowCount']) is int and -1 <= value['rowCount'] <= 100 and valid_feed_projection(value['projection'])


def valid_bootstrap_record(value):
    if not isinstance(value, dict) or set(value) != {'seen', 'status', 'rowCount', 'containsExpected', 'hasAccess', 'bodyWithinLimit'}: return False
    if not all(type(value[key]) is bool for key in ('seen', 'containsExpected', 'bodyWithinLimit')): return False
    if value['hasAccess'] not in {'granted', 'denied', 'unknown'}: return False
    if type(value['status']) is not int or not (value['status'] == -1 or 100 <= value['status'] <= 599): return False
    return type(value['rowCount']) is int and -1 <= value['rowCount'] <= 1000


def browser_diagnostic(stderr):
    fields = {'email', 'username', 'password', 'submit', 'forms', 'alerts', 'name', 'adminEmail', 'urlPrefix', 'terms'}
    codes = {'ERR_CERT_AUTHORITY_INVALID', 'ERR_CERT_COMMON_NAME_INVALID', 'ERR_CERT_DATE_INVALID', 'ERR_SSL_PROTOCOL_ERROR', 'ERR_CONNECTION_REFUSED', 'ERR_CONNECTION_RESET', 'ERR_NAME_NOT_RESOLVED', 'ERR_ABORTED', 'ERR_FAILED', 'ETIMEDOUT', 'ECONNREFUSED', 'ENOTFOUND', 'EPROTO', 'SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'none-recognized'}
    for line in stderr[-65536:].splitlines():
        if not line.startswith(b'SENTRY_BROWSER_DIAGNOSTIC '): continue
        try:
            value = json.loads(line[len(b'SENTRY_BROWSER_DIAGNOSTIC '):])
            if set(value) != {'stage', 'errorKind', 'networkCode', 'requestNetworkCode', 'navigationStatus', 'fieldCounts', 'visibleFieldCounts', 'pathClass', 'apiRouteKind', 'apiStatus', 'originMatches', 'blockedNavigationCount', 'blockedResourceCount', 'resourceFailures', 'networkFailures', 'pageerrorCount', 'consoleErrorCount', 'jsErrorKinds', 'issueTopology', 'browserResponses', 'organizationFeed', 'projectFeed', 'projectsBootstrap', 'projectBootstrapStatus', 'issueAttempt'}: continue
            if value['stage'] not in BROWSER_STAGES or value['errorKind'] not in {'Error', 'TimeoutError', 'AssertionError', 'TypeError', 'Other'} or value['networkCode'] not in codes or value['requestNetworkCode'] not in codes: continue
            if value['pathClass'] not in {'auth', 'setup', 'onboarding', 'organization-issues', 'issue-detail', 'error', 'other', 'unknown'} or value['apiRouteKind'] not in {'setup-options', 'project-bootstrap', 'organizations', 'teams', 'projects', 'keys', 'issues', 'latest-event', 'resolve', 'none'}: continue
            api_status = value['apiStatus']
            if type(api_status) is not int or not (api_status == -1 or 100 <= api_status <= 599): continue
            status = value['navigationStatus']
            if type(status) is not int or not (status == -1 or 100 <= status <= 599): continue
            counts = value['fieldCounts']
            if not isinstance(counts, dict) or set(counts) != fields or not all(type(count) is int and -1 <= count <= 1000 for count in counts.values()): continue
            visible = value['visibleFieldCounts']
            if not isinstance(visible, dict) or set(visible) != fields or not all(type(count) is int and -1 <= count <= 1000 for count in visible.values()): continue
            if type(value['originMatches']) is not bool: continue
            if not all(type(value[key]) is int and 0 <= value[key] <= 1000000 for key in ('blockedNavigationCount', 'blockedResourceCount')): continue
            resources = value['resourceFailures']; failures = value['networkFailures']
            if not isinstance(resources, dict) or set(resources) != {'document', 'script', 'stylesheet', 'image', 'font', 'xhr', 'fetch', 'other'}: continue
            if not isinstance(failures, dict) or set(failures) != codes: continue
            if not all(type(count) is int and 0 <= count <= 1000000 for count in [*resources.values(), *failures.values()]): continue
            if type(value['issueAttempt']) is not int or value['issueAttempt'] not in {0, 1, 2}: continue
            if type(value['projectBootstrapStatus']) is not int or not (value['projectBootstrapStatus'] == -1 or 100 <= value['projectBootstrapStatus'] <= 599): continue
            if not all(type(value[key]) is int and 0 <= value[key] <= 1000000 for key in ('pageerrorCount', 'consoleErrorCount')): continue
            js = value['jsErrorKinds']; topology = value['issueTopology']; responses = value['browserResponses']
            if not isinstance(js, dict) or set(js) != {'TypeError', 'ReferenceError', 'SyntaxError', 'RangeError', 'Error', 'Other'} or not all(type(count) is int and 0 <= count <= 1000000 for count in js.values()): continue
            if not isinstance(topology, dict) or set(topology) != {'lists', 'rows', 'selectableRows', 'loading', 'loadErrors', 'emptyStates', 'headers', 'expectedDetailLinks', 'syntheticType', 'syntheticValue', 'remainCalm', 'somethingWrong'} or not all(type(count) is int and -1 <= count <= 1000 for count in topology.values()): continue
            if not isinstance(responses, list) or len(responses) > 3: continue
            if not all(isinstance(item, dict) and set(item) == {'route', 'status', 'count'} and item['route'] in {'organization-issues', 'project-issues', 'issue-detail', 'events', 'projects', 'members', 'setup-options', 'other-owned-api'} and type(item['status']) is int and 100 <= item['status'] <= 599 and type(item['count']) is int and 0 <= item['count'] <= 1000000 for item in responses): continue
            if not valid_feed_record(value['organizationFeed']) or not valid_feed_record(value['projectFeed']) or not valid_bootstrap_record(value['projectsBootstrap']): continue
            return value
        except (ValueError, TypeError): continue
    return None


def browser_identity(pid):
    raw = Path(f'/proc/{pid}/stat').read_text()
    fields = raw[raw.rfind(')') + 2:].split()
    return {'pid': pid, 'state': fields[0], 'pgid': int(fields[2]), 'starttime': fields[19]}


class Rehearsal:
    def __init__(self):
        (ROOT / 'build').mkdir(exist_ok=True)
        self.private = Path(tempfile.mkdtemp(prefix='private-sentry-', dir=ROOT / 'build'))
        self.private.chmod(0o700)
        self.stage = 'preflight'
        self.owner = 'sentry-' + uuid.uuid4().hex
        self.project = 'incident-' + uuid.uuid4().hex[:12]
        self.log = (self.private / 'runtime.log').open('wb')
        self.stack = None
        self.swap = None
        self.owns_daemon = False
        self.volumes = set()
        self.lock = json.loads((ROOT / 'profiles/sentry/source.lock.json').read_text())
        self.env = {'PATH': os.environ['PATH'], 'LANG': 'C.UTF-8', 'CI': 'true', 'GITHUB_ACTIONS': 'true',
                    'HOME': str(self.private / 'home'), 'TMPDIR': str(self.private / 'tmp'),
                    'REPORT_SELF_HOSTED_ISSUES': '0', 'COMPOSE_PROJECT_NAME': self.project,
                    'COMPOSE_PROFILES': 'errors-only', 'DOCKER_BUILDKIT': '1',
                    'PLAYWRIGHT_BROWSERS_PATH': str(ROOT / 'build/browser-cache')}
        for key in ('HOME', 'TMPDIR'):
            Path(self.env[key]).mkdir(mode=0o700)

    def command(self, arguments, *, data=None, timeout=180, check=True, cwd=None):
        process = subprocess.Popen([str(x) for x in arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, cwd=cwd or ROOT, env=self.env, start_new_session=True)
        try:
            out, err = process.communicate(data, timeout=timeout)
        except BaseException:
            try: os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                process.communicate(timeout=5)
            raise
        self.log.write(out + err)
        self.log.flush()
        if process.returncode != 0 and arguments[:2] == ['node', 'tools/sentry/capture.cjs']:
            self.report_browser_failure(err)
        require(not check or process.returncode == 0, 'Command failed in ' + self.stage + '; diagnostics remain private')
        return subprocess.CompletedProcess(arguments, process.returncode, out, err)

    def report_browser_failure(self, stderr):
        # Never echo arbitrary browser stderr: extract only an exact fixed enum.
        for line in stderr.splitlines():
            match = re.fullmatch(rb'SENTRY_BROWSER_FAILED ([a-z-]+)', line)
            if match and match[1].decode() in BROWSER_STAGES:
                self.stage = 'browser-' + match[1].decode()
                break
        diagnostic = browser_diagnostic(stderr)
        if diagnostic:
            print('SENTRY_BROWSER_DIAGNOSTIC ' + json.dumps(diagnostic, sort_keys=True), flush=True)

    def dc(self, *args, **kwargs):
        return self.command(['docker', 'compose', '--env-file', '.env', '-p', self.project, *args], cwd=self.stack, **kwargs)

    def preflight(self):
        measured, memory = resources()
        print('SENTRY_PREFLIGHT ' + json.dumps(measured), flush=True)
        require(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'Only a fresh GitHub-hosted disposable runner is supported')
        require(sys.platform == 'linux' and os.uname().machine == 'x86_64', 'Only Linux x86-64 is supported')
        flags = set(re.search(r'^flags\s*:\s*(.+)$', Path('/proc/cpuinfo').read_text(), re.M)[1].split())
        swap_bytes = resource_gate(measured, memory, flags, shutil.disk_usage(ROOT).free)
        for tool in ('docker', 'openssl', 'certutil', 'node', 'sudo'):
            require(shutil.which(tool), 'Missing required executable ' + tool)
        self.stage = 'preflight-browser-cache'
        cache = ROOT / 'build/browser-cache'
        require(cache.is_dir() and cache.resolve() == cache and not any(part.is_symlink() for part in [cache, *cache.parents]), 'Expected project-local browser cache missing or redirected')
        self.command(['node', '-e', "const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');const binary=require('./tools/sentry/node_modules/playwright').chromium.executablePath();assert.ok(binary.startsWith(process.env.PLAYWRIGHT_BROWSERS_PATH+path.sep));fs.accessSync(binary,fs.constants.X_OK);"])
        self.stage = 'preflight-docker-ownership'
        context = json.loads(self.command(['docker', 'context', 'inspect']).stdout)[0]
        require(context['Endpoints']['docker']['Host'].startswith('unix://'), 'Remote Docker is forbidden')
        require(not self.command(['docker', 'ps', '-aq']).stdout.strip(), 'Initial Docker containers must be empty')
        require(not self.command(['docker', 'volume', 'ls', '-q']).stdout.strip(), 'Initial Docker volumes must be empty')
        self.owns_daemon = True
        if swap_bytes:
            self.swap = self.private / 'owned.swap'
            self.command(['fallocate', '-l', str(swap_bytes), self.swap])
            self.swap.chmod(0o600)
            self.command(['sudo', 'mkswap', self.swap])
            self.command(['sudo', 'swapon', self.swap])
        require(shutil.disk_usage(ROOT).free >= 20 * GIB, 'Insufficient post-swap disk')
        measured['freeDiskGiB'] = round(shutil.disk_usage(ROOT).free / GIB, 3)
        self.measured = measured

    def preparation_stage(self, phase):
        require(phase in {'source-download', 'source-extraction', 'private-tls', 'private-config', 'compose-normalization', 'compose-resolution', 'volume-preclaim'}, 'Unknown preparation stage')
        self.stage = 'prepare-' + phase
        print('SENTRY_STAGE ' + self.stage, flush=True)

    def prepare(self):
        self.preparation_stage('source-download')
        with urllib.request.urlopen(self.lock['url'], timeout=90) as response:
            archive = response.read(10_000_001)
        require(len(archive) <= 10_000_000, 'Archive download too large')
        self.preparation_stage('source-extraction')
        safe_archive(archive, self.private, self.lock['sha256'])
        self.stack = self.private / ('self-hosted-' + self.lock['commit'])
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0)); self.port = sock.getsockname()[1]
        self.base = f'https://localhost:{self.port}'
        self.preparation_stage('private-tls')
        self.cert, self.key = self.private / 'server.pem', self.private / 'server.key'
        self.command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
                      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
                      '-keyout', self.key, '-out', self.cert])
        self.key.chmod(0o600)
        nss = Path(self.env['HOME']) / '.pki/nssdb'; nss.mkdir(parents=True, mode=0o700)
        self.command(['certutil', '-N', '-d', 'sql:' + str(nss), '--empty-password'])
        self.command(['certutil', '-A', '-d', 'sql:' + str(nss), '-n', 'owned-sentry-lab', '-t', 'C,,', '-i', self.cert])
        self.env['NODE_EXTRA_CA_CERTS'] = str(self.cert)
        self.preparation_stage('private-config')
        text = (self.stack / '.env').read_text()
        relay_contract = json.loads((ROOT / 'profiles/sentry/relay-volume-contract.json').read_text())
        changes = {'RELAY_IMAGE': relay_contract['image'], 'COMPOSE_PROJECT_NAME': self.project, 'COMPOSE_PROFILES': 'errors-only',
                   'SENTRY_EVENT_RETENTION_DAYS': '1', 'SENTRY_BIND': f'127.0.0.1:{self.port}',
                   'LAUNCHPAD_RPC_SHARED_SECRET': secrets.token_hex(32), 'SENTRY_SYSTEM_SECRET_KEY': secrets.token_hex(48),
                   'SENTRY_TASKWORKER_CONCURRENCY': '2', 'REPORT_SELF_HOSTED_ISSUES': '0'}
        for name, value in changes.items():
            text = re.sub(r'^' + name + r'=.*$', name + '=' + value, text, flags=re.M) if re.search(r'^' + name + '=', text, re.M) else text + '\n' + name + '=' + value + '\n'
        (self.stack / '.env').write_text(text); (self.stack / '.env').chmod(0o600)
        access, secret = secrets.token_hex(16), secrets.token_hex(32)
        for relative in ('sentry/config.example.yml', 'sentry/sentry.conf.example.py', 'install/bootstrap-s3-nodestore.sh', 'install/bootstrap-s3-profiles.sh'):
            private_source = self.stack / relative
            value = private_source.read_text()
            value = value.replace('access_key: "sentry"', 'access_key: "' + access + '"').replace('secret_key: "sentry"', 'secret_key: "' + secret + '"')
            value = value.replace('"aws_access_key_id": "sentry"', '"aws_access_key_id": "' + access + '"').replace('"aws_secret_access_key": "sentry"', '"aws_secret_access_key": "' + secret + '"')
            value = value.replace('--access_key=sentry', '--access_key=' + access).replace('--secret_key=sentry', '--secret_key=' + secret)
            private_source.write_text(value)
        config = self.stack / 'sentry/config.yml'
        source = (self.stack / 'sentry/config.example.yml').read_text()
        source = re.sub(r'^system.secret-key:.*$', 'system.secret-key: ' + json.dumps(changes['SENTRY_SYSTEM_SECRET_KEY']), source, flags=re.M)
        config.write_text(source + '\nmail.backend: dummy\nsystem.url-prefix: ' + self.base + '\n')
        server = self.stack / 'sentry/sentry.conf.py'
        server_defaults = (self.stack / 'sentry/sentry.conf.example.py').read_text()
        require('from sentry.conf.server import *' in server_defaults, 'Expected upstream server defaults import missing')
        server.write_text(server_defaults + '\nSENTRY_BEACON = False\nSENTRY_AIR_GAP = True\n' + SENTRY_REPORTING_OVERRIDE + '\nSECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")\nSESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\nCSRF_TRUSTED_ORIGINS = [' + repr(self.base) + ']\n')
        nginx = self.stack / 'nginx.conf'
        text = nginx.read_text(); require(text.count('listen 80;') == 1, 'Unexpected upstream Nginx configuration')
        text = text.replace('listen 80;', 'listen 80;\n        listen 443 ssl;\n        ssl_certificate /etc/sentry-lab/server.pem;\n        ssl_certificate_key /etc/sentry-lab/server.key;\n        ssl_protocols TLSv1.2 TLSv1.3;')
        nginx.write_text(text.replace('access_log /var/log/nginx/access.log main;', 'access_log off;'))
        self.preparation_stage('compose-normalization')
        compose_path = self.stack / 'docker-compose.yml'; compose = yaml.safe_load(compose_path.read_text())
        configure_compose(compose, self.owner, access, secret)
        apply_nginx_override(compose, json.loads((ROOT / 'profiles/sentry/image-overrides.lock.json').read_text()))
        apply_relay_volume_overrides(compose, self.owner, relay_contract)
        compose['services']['nginx']['ports'] = [f'127.0.0.1:{self.port}:443']
        compose['services']['nginx']['volumes'] += [str(self.cert) + ':/etc/sentry-lab/server.pem:ro', str(self.key) + ':/etc/sentry-lab/server.key:ro']
        compose_path.write_text(yaml.safe_dump(compose, sort_keys=False))
        self.preparation_stage('compose-resolution')
        resolved = json.loads(self.dc('config', '--format', 'json').stdout)
        require(resolved['services']['relay']['image'] == relay_contract['image'], 'Resolved Relay image differs from the verified pin')
        for service in resolved['services'].values():
            for binding in service.get('ports', []): require(binding['host_ip'] == '127.0.0.1', 'Only loopback publication allowed')
        self.volumes = {value['name'] for value in resolved.get('volumes', {}).values()}
        require(EXTERNAL_VOLUMES <= self.volumes, 'Unexpected external volume contract')
        # Upstream installer hardcodes these names. Claim them explicitly on the
        # fresh runner before executing upstream code; deletion requires this label.
        self.preparation_stage('volume-preclaim')
        for volume in sorted(EXTERNAL_VOLUMES):
            require(not self.command(['docker', 'volume', 'ls', '-q', '--filter', 'name=^' + volume + '$']).stdout.strip(), 'External volume already exists')
            self.command(['docker', 'volume', 'create', '--label', OWNER_LABEL + '=' + self.owner, volume])
            created = json.loads(self.command(['docker', 'volume', 'inspect', volume]).stdout)[0]
            require(created.get('Name') == volume and (created.get('Labels') or {}).get(OWNER_LABEL) == self.owner, 'Created volume ownership not verified')

    def verify_inventory(self):
        """Detect undeclared upstream leftovers without ever deleting foreigners."""
        self.stage = 'verify-resource-inventory'
        print('SENTRY_STAGE ' + self.stage, flush=True)
        try:
            ids = self.command(['docker', 'ps', '-aq'], timeout=20).stdout.decode().split()
            require(len(ids) <= 80 and all(re.fullmatch(r'[0-9a-f]{12,64}', item) for item in ids), 'Unexpected container inventory')
            containers = json.loads(self.command(['docker', 'inspect', *ids], timeout=30).stdout) if ids else []
            names = self.command(['docker', 'volume', 'ls', '-q'], timeout=20).stdout.decode().split()
            require(len(names) <= 256, 'Unexpected volume inventory')
            volumes = json.loads(self.command(['docker', 'volume', 'inspect', *names], timeout=30).stdout) if names else []
            summary = inventory_summary(containers, volumes, self.volumes, self.project, self.owner)
            print('SENTRY_INVENTORY_DIAGNOSTIC ' + json.dumps(summary, sort_keys=True), flush=True)
            require(summary['containerCount'] > 0 and summary['volumeCount'] > 0, 'Expected running stack inventory absent')
            require(summary['unexpectedContainerCount'] == 0, 'Unexpected unowned container created')
            require(summary['unexpectedVolumeCount'] == 0, 'Unexpected unowned volume created')
        except Exception:
            print('SENTRY_INVENTORY_DIAGNOSTIC inspection-rejected', flush=True)
            raise

    def private_container_log_tail(self, identifier):
        # Limit the *CLI child's* output file to 64 KiB, not only the number of
        # lines; one malicious/verbose log line cannot consume unbounded memory.
        def limit_output(): resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
        with tempfile.TemporaryFile(dir=self.private) as output:
            process = subprocess.Popen(['docker', 'logs', '--tail', '80', '--since', '5m', identifier],
                env=self.env, stdout=output, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=limit_output)
            try: process.wait(timeout=20)
            except BaseException:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                process.wait(timeout=5)
                raise
            output.seek(0)
            return output.read(65536)

    def startup_diagnostics(self):
        """Failure-only, project-and-owner scoped inspection; no raw output."""
        try:
            selector = ['--filter', 'label=com.docker.compose.project=' + self.project, '--filter', 'label=' + OWNER_LABEL + '=' + self.owner]
            ids = self.command(['docker', 'ps', '-aq', *selector], timeout=20).stdout.decode().split()
            require(len(ids) <= 80 and all(re.fullmatch(r'[0-9a-f]{12,64}', item) for item in ids), 'Unexpected diagnostic inventory')
            if not ids:
                print('SENTRY_STARTUP_DIAGNOSTIC no-owned-containers', flush=True); return
            entries = json.loads(self.command(['docker', 'inspect', *ids], timeout=30).stdout)
            require(isinstance(entries, list) and len(entries) == len(ids), 'Unexpected diagnostic inspection')
            # Validate the whole response first, so a foreign entry never causes logs to be queried.
            statuses = [safe_container_status(entry, self.project, self.owner) for entry in entries]
            for entry, result in zip(entries, statuses):
                identifier = entry.get('Id')
                require(isinstance(identifier, str) and re.fullmatch(r'[0-9a-f]{64}', identifier) and any(identifier.startswith(item) for item in ids), 'Unexpected diagnostic identity')
                result['categories'] = ['not-read']
                if result['state'] != 'running' or result['health'] not in {'none', 'healthy'}:
                    result['categories'] = classify_private_logs(self.private_container_log_tail(identifier))
                print('SENTRY_STARTUP_DIAGNOSTIC ' + json.dumps(result, sort_keys=True), flush=True)
        except Exception:
            print('SENTRY_STARTUP_DIAGNOSTIC inspection-rejected', flush=True)

    def execute(self, capture):
        self.stage = 'official-errors-only-installation'
        print('SENTRY_STAGE ' + self.stage, flush=True)
        self.command(['bash', 'install.sh', '--skip-user-creation', '--no-report-self-hosted-issues', '--apply-automatic-config-updates'], cwd=self.stack, timeout=3600)
        self.stage = 'start-errors-only-services'
        print('SENTRY_STAGE ' + self.stage, flush=True)
        try: self.dc('up', '-d', '--wait', '--wait-timeout', '900', timeout=1000)
        except Exception:
            self.startup_diagnostics()
            raise
        self.verify_inventory()
        self.stage = 'verify-effective-runtime-privacy'
        print('SENTRY_STAGE ' + self.stage, flush=True)
        script = 'assert settings.SENTRY_BEACON is False; assert settings.SENTRY_AIR_GAP is True; assert all(settings.SENTRY_SDK_CONFIG.get(key) is None for key in ("dsn", "backend_dsn", "relay_dsn", "sentry_mirror_dsn")); assert all(key in settings.SENTRY_SDK_CONFIG for key in ("release", "environment")); print("RUNTIME_PRIVACY_VERIFIED")'
        effective = self.dc('exec', '-T', 'web', 'sentry', 'exec', '-c', script)
        require(b'RUNTIME_PRIVACY_VERIFIED' in effective.stdout, 'Effective runtime monitoring/beacon configuration not verified')
        # Verify the installer environment actually consumed the opt-out.
        require(self.env['REPORT_SELF_HOSTED_ISSUES'] == '0', 'Installer reporting opt-out missing')
        bindings = json.loads(self.dc('config', '--format', 'json').stdout)
        require(all(binding.get('host_ip') == '127.0.0.1' for service in bindings['services'].values() for binding in service.get('ports', [])), 'Effective publication not loopback-only')
        self.stage = 'private-user-and-real-sdk-browser-triage'
        print('SENTRY_STAGE ' + self.stage, flush=True)
        email = 'lab-' + secrets.token_hex(6) + '@example.invalid'; password = secrets.token_urlsafe(32)
        # Official Click command prompts are fed through stdin. No password in argv.
        self.dc('run', '--rm', '-T', 'web', 'createuser', '--superuser', data=(email + '\n' + password + '\n' + password + '\n').encode(), timeout=180)
        credential_file = self.private / 'browser-input.json'
        credential_file.write_text(json.dumps({'base': self.base, 'email': email, 'password': password, 'runtime': str(self.private), 'owner': self.owner}))
        credential_file.chmod(0o600)
        self.command(['node', 'tools/sentry/capture.cjs', credential_file, capture], timeout=600)
        proof = json.loads((self.private / 'proof.json').read_text())
        require(set(proof) == {'syntheticEventIngested', 'privacyCanaryAbsent', 'issueSeenInUI', 'statusMutationVerified'} and all(x is True for x in proof.values()), 'Actual ingestion/privacy/UI assertions incomplete')
        return {'installMonitoringDisabled': True, 'beaconDisabled': True, 'loopbackOnly': True, **proof}

    def cleanup_browsers(self, proc=None):
        """Verify live group members, including an orphaned browser's children."""
        proc = Path('/proc') if proc is None else proc
        marker = ('--class=portfolio-' + self.owner).encode()
        groups = set()
        def state(pid):
            try:
                fields = (proc / str(pid) / 'stat').read_text().rpartition(')')[2].split()
                return fields[0], int(fields[2]), fields[19]
            except (FileNotFoundError, ProcessLookupError, PermissionError): return None
        def owned(pid, profile=False):
            try:
                directory = proc / str(pid)
                if directory.stat().st_uid != os.getuid(): return False
                args = (directory / 'cmdline').read_bytes().split(b'\0')
                prefix = ('--user-data-dir=' + str(self.private / 'tmp') + '/').encode()
                return any(arg.startswith(prefix) for arg in args) if profile else marker in args
            except (FileNotFoundError, ProcessLookupError, PermissionError): return False
        def pids():
            return [int(path.name) for path in proc.iterdir() if path.name.isdecimal()]
        def members(group):
            return [pid for pid in pids() if (item := state(pid)) and item[0] != 'Z' and item[1] == group]
        identity_path = self.private / 'browser-process.json'
        if identity_path.exists():
            identity = json.loads(identity_path.read_text())
            require(set(identity) == {'pid', 'starttime', 'owner'} and identity['owner'] == self.owner, 'Unowned browser identity')
            pid = identity['pid']; require(type(pid) is int and pid > 1, 'Invalid browser PID')
            current = state(pid)
            if current and current[0] != 'Z':
                require(current[2] == identity['starttime'] and current[1] == pid and owned(pid), 'Browser identity mismatch')
            groups.add(pid)
        # Covers launch interruption before the private identity was written.
        for pid in pids():
            current = state(pid)
            if current and current[0] != 'Z' and current[1] == pid and owned(pid): groups.add(pid)
        for group in groups:
            present = members(group)
            if not present: continue
            require(any(owned(pid) or owned(pid, profile=True) for pid in present), 'Unverified browser group')
            try: os.killpg(group, signal.SIGTERM)
            except ProcessLookupError: pass
            deadline = time.monotonic() + 10
            while members(group) and time.monotonic() < deadline: time.sleep(.1)
            if members(group):
                require(any(owned(pid) or owned(pid, profile=True) for pid in members(group)), 'Unverified browser group')
                try: os.killpg(group, signal.SIGKILL)
                except ProcessLookupError: pass
                deadline = time.monotonic() + 5
                while members(group) and time.monotonic() < deadline: time.sleep(.1)
            if members(group): return False
        return True

    def cleanup(self):
        try: return self._cleanup()
        except BaseException:
            # Keep trying private cleanup even if unexpected Docker metadata or
            # process inspection fails. Never unlink an active swap file.
            try:
                if self.swap and self.swap.exists() and str(self.swap) in Path('/proc/swaps').read_text():
                    subprocess.run(['sudo', 'swapoff', str(self.swap)], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
            finally:
                try: self.log.close()
                finally:
                    active = self.swap and str(self.swap) in Path('/proc/swaps').read_text()
                    if not active: shutil.rmtree(self.private, ignore_errors=True)
                    else:
                        for child in self.private.iterdir():
                            if child == self.swap: continue
                            if child.is_dir() and not child.is_symlink(): shutil.rmtree(child, ignore_errors=True)
                            else: child.unlink(missing_ok=True)
            raise

    def _cleanup(self):
        self.stage = 'exact-owned-cleanup'; failures = []
        def attempt(label, operation):
            try: return operation()
            except Exception: failures.append(label); return None
        browsers_absent = attempt('owned-browser-cleanup', self.cleanup_browsers) is True
        selector = 'label=com.docker.compose.project=' + self.project
        if self.owns_daemon:
            if self.stack: attempt('compose-down', lambda: self.dc('down', '--volumes', '--remove-orphans', timeout=240))
            # Scope every container deletion to the exact unique Compose project.
            result = attempt('container-inventory', lambda: self.command(['docker', 'ps', '-aq', '--filter', selector]))
            if result and result.stdout.strip(): attempt('owned-container-remove', lambda: self.command(['docker', 'rm', '-f', *result.stdout.decode().split()], timeout=120))
            for volume in sorted(self.volumes):
                present = attempt('volume-probe', lambda volume=volume: self.command(['docker', 'volume', 'inspect', volume], check=False))
                if present and present.returncode == 0:
                    metadata = attempt('volume-metadata', lambda: json.loads(present.stdout)[0])
                    labels = (metadata.get('Labels') or {}) if isinstance(metadata, dict) else {}
                    if labels.get(OWNER_LABEL) == self.owner:
                        attempt('owned-volume-remove', lambda volume=volume: self.command(['docker', 'volume', 'rm', volume]))
                    else: failures.append('volume-owner-mismatch')
            # Compose down may leave its exact network after a failed startup.
            net = attempt('network-inventory', lambda: self.command(['docker', 'network', 'ls', '-q', '--filter', selector]))
            if net and net.stdout.strip(): attempt('owned-network-remove', lambda: self.command(['docker', 'network', 'rm', *net.stdout.decode().split()]))
        containers = attempt('container-absence', lambda: self.command(['docker', 'ps', '-aq'])) if self.owns_daemon else None
        owned_volumes = attempt('volume-absence', lambda: self.command(['docker', 'volume', 'ls', '-q'])) if self.owns_daemon else None
        networks = attempt('network-absence', lambda: self.command(['docker', 'network', 'ls', '-q', '--filter', selector])) if self.owns_daemon else None
        swap_absent = True
        if self.swap and self.swap.exists():
            active = str(self.swap) in Path('/proc/swaps').read_text()
            if active: attempt('swapoff', lambda: self.command(['sudo', 'swapoff', self.swap], timeout=120))
            swap_absent = str(self.swap) not in Path('/proc/swaps').read_text()
        attempt('private-log-close', self.log.close)
        if swap_absent: attempt('private-files', lambda: shutil.rmtree(self.private))
        else: failures.append('active-owned-swap')
        result = {'containersAbsent': self.owns_daemon and containers is not None and not containers.stdout.strip(),
                  'volumesAbsent': self.owns_daemon and owned_volumes is not None and not owned_volumes.stdout.strip(),
                  'networkAbsent': self.owns_daemon and networks is not None and not networks.stdout.strip(),
                  'privateRuntimeRemoved': not self.private.exists(), 'ownedBrowsersAbsent': browsers_absent, 'ownedSwapAbsent': swap_absent}
        if failures: raise RuntimeError('Owned cleanup not verified: ' + ','.join(sorted(set(failures))))
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', type=Path, default=ROOT / 'build/sentry-evidence'); args = parser.parse_args()
    require(not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT), 'Use a clean committed source tree')
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    lab = Rehearsal(); capture = Path(tempfile.mkdtemp(prefix='private-sentry-captures-', dir=ROOT / 'build')); capture.chmod(0o700)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(RuntimeError('Interrupted')))
    signal.signal(signal.SIGINT, lambda *_: (_ for _ in ()).throw(RuntimeError('Interrupted')))
    succeeded = False
    try:
        lab.preflight(); lab.prepare(); checks = lab.execute(capture); succeeded = True
    except Exception as error:
        print('SENTRY_FAILED_STAGE ' + lab.stage + ' ' + type(error).__name__, file=sys.stderr, flush=True)
        raise
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try: cleanup = lab.cleanup()
        except BaseException:
            shutil.rmtree(capture, ignore_errors=True)
            raise
        finally:
            if not succeeded: shutil.rmtree(capture, ignore_errors=True)
    try:
        require(all(cleanup.values()), 'Cleanup must pass before publication')
        sys.path.insert(0, str(ROOT / 'tools/security')); from artifacts import publish_artifacts
        report = {'schemaVersion': 1, 'profile': 'sentry', 'scope': 'synthetic self-hosted error-triage lab; not production capacity or availability',
                  'sourceRevision': sha, 'upstreamVersion': lab.lock['version'], 'upstreamCommit': lab.lock['commit'],
                  'archiveSha256': lab.lock['sha256'], 'measuredAt': dt.datetime.now(dt.timezone.utc).isoformat(),
                  'resources': lab.measured, 'checks': checks, 'cleanup': cleanup}
        publish_artifacts('sentry', capture, args.output, report)
    finally: shutil.rmtree(capture)


if __name__ == '__main__':
    try: main()
    except Exception as error:
        print('SENTRY_BLOCKED_OR_FAILED ' + type(error).__name__ + '; no evidence published; diagnostics are private.', file=sys.stderr); sys.exit(1)
