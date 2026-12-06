#!/usr/bin/env python3
"""Disposable authenticated ELK pipeline + actual Kibana incident investigation.

Only synthetic events are accepted. Generated credentials/configuration and raw
output live under .runtime (0700/0600), never in the published evidence bundle.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / 'profiles/elk'
LABEL = 'io.portfolio.incident.owner'
INDEX = 'incident-lab'
PHASES = [('baseline', 0), ('error-burst', 20), ('recovery', 0)]
SAFE_FIELDS = {'@timestamp', 'event_id', 'phase', 'route', 'status', 'duration_ms', 'synthetic', 'message'}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def private_file(path, content):
    path = Path(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, 'w') as stream:
        stream.write(content)


def synthetic_events(phase, canaries):
    require(phase in dict(PHASES), 'Invalid synthetic phase')
    failures = dict(PHASES)[phase]
    return [{
        'event_id': f'{phase}-{number:03}', 'phase': phase,
        'status': 503 if number < failures else 200,
        'duration_ms': 750 if number < failures else 25,
        'route': '/api/checkout?session=' + canaries[0],
        'message': 'Never index raw text: ' + canaries[1],
        'headers': {'authorization': 'Bearer ' + canaries[2], 'cookie': canaries[3]},
        'user': {'email': canaries[4], 'nested': {'private': canaries[5]}},
        'unexpected': {'deep': {'secret': canaries[6]}},
    } for number in range(40)]


def check_documents(documents, phase, canaries):
    require(len(documents) == 40, 'Unexpected indexed phase count')
    expected = synthetic_events(phase, canaries)
    by_id = {doc.get('event_id'): doc for doc in documents}
    require(len(by_id) == 40, 'Missing or duplicate event identity')
    for event in expected:
        doc = by_id.get(event['event_id'], {})
        require(set(doc) == SAFE_FIELDS, 'Backend document contains unexpected or missing fields')
        require(doc['phase'] == phase and doc['status'] == event['status']
                and doc['duration_ms'] == event['duration_ms'] and doc['route'] == '/api/checkout'
                and doc['synthetic'] is True, 'Backend document differs from synthetic contract')
        message = 'synthetic dependency unavailable' if doc['status'] == 503 else 'synthetic request completed'
        require(doc['message'] == message and isinstance(doc['@timestamp'], str), 'Unsafe or malformed indexed text')
        require(not any(canary in json.dumps(doc) for canary in canaries), 'Privacy canary reached indexed document')
    return sum(doc['status'] >= 500 for doc in documents)


CAPTURE_STAGES = {
    'configuration', 'browser-launch', 'browser-connect', 'login-navigation',
    'login-username', 'login-password', 'login-submit', 'login-redirect',
    'dashboard-navigation', 'dashboard-title', 'panel-titles', 'data-count',
    'chart-render', 'privacy-check', 'screenshot', 'browser-cleanup',
}
CAPTURE_KINDS = {'error', 'missing-browser', 'certificate-trust', 'timeout', 'privacy-canary', 'panel-error', 'cleanup'}


def capture_diagnostic(command, stderr):
    # Only the owned browser entrypoint may supply this narrow diagnostic. Every
    # other stderr byte remains private, including appended text on marker lines.
    if list(command[:2]) != ['node', 'tools/elk/capture.cjs']:
        return None
    for line in stderr.decode('utf-8', errors='replace').splitlines():
        match = re.fullmatch(r'ELK_CAPTURE_FAILURE stage=([a-z-]+) kind=([a-z-]+)', line)
        if match and match[1] in CAPTURE_STAGES and match[2] in CAPTURE_KINDS:
            return {'stage':match[1], 'kind':match[2]}
    return None


class Lab:
    def __init__(self, output):
        require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT),
                'Rehearsal requires a clean committed source tree')
        self.source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        self.name = 'elk-' + uuid.uuid4().hex[:12]
        runtime = ROOT / '.runtime'
        require(not runtime.is_symlink(), 'Runtime parent cannot be a symlink')
        runtime.mkdir(mode=0o700, exist_ok=True)
        runtime.chmod(0o700)
        self.private = Path(tempfile.mkdtemp(prefix=self.name + '-', dir=runtime))
        self.private.chmod(0o700)
        self.output = output
        self.stage = 'preflight'
        self.log = (self.private / 'commands.log').open('wb')
        os.chmod(self.private / 'commands.log', 0o600)
        self.containers, self.volumes, self.introduced_images = [], [], []
        self.network_created = False
        self.browser_identities, self.browser_groups = [], set()
        self.checks, self.phases = {}, []
        self.lock = json.loads((PROFILE / 'images.lock.json').read_text())
        self.passwords = {key: secrets.token_urlsafe(32) for key in ['elastic', 'kibana', 'writer', 'ingest', 'viewer']}
        self.canaries = ['PRIVATE_CANARY_' + secrets.token_hex(16) for _ in range(7)]
        # Only required runtime variables. No inherited cloud/repository tokens,
        # operator Docker credential config, kubeconfig or application variables.
        self.env = {key: os.environ[key] for key in ['PATH', 'LANG', 'LC_ALL', 'PLAYWRIGHT_BROWSERS_PATH'] if key in os.environ}
        for name in ['home', 'tmp', 'docker', 'captures', 'es', 'kibana', 'logstash', 'ca']:
            (self.private / name).mkdir(mode=0o700)
        self.env.update(HOME=str(self.private / 'home'), TMPDIR=str(self.private / 'tmp'),
                        DOCKER_CONFIG=str(self.private / 'docker'), DOCKER_HOST='unix:///var/run/docker.sock')

    def run(self, args, *, timeout=120, data=None, check=True):
        command = [str(x) for x in args]
        process = subprocess.Popen(command, cwd=ROOT, env=self.env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = process.communicate(data, timeout=timeout)
        except BaseException:
            # Chromium is detached by Playwright and needs its own identity check.
            try: self.cleanup_browsers()
            except Exception: pass
            try: os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                process.communicate(timeout=5)
            raise
        self.log.write(stdout + stderr)
        self.log.flush()
        if process.returncode:
            diagnostic = capture_diagnostic(command, stderr)
            if diagnostic:
                print('CAPTURE_DIAGNOSTIC '+json.dumps(diagnostic), flush=True)
        require(not check or process.returncode == 0, 'Tool failed in ' + self.stage)
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

    def docker(self, *args, **kwargs):
        return self.run(['docker', *args], **kwargs)

    def wait(self, condition, *, timeout=300, interval=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if condition(): return
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                pass
            time.sleep(interval)
        raise RuntimeError('Bounded wait expired in ' + self.stage)

    def preflight(self):
        require(sys.platform == 'linux' and os.uname().machine == 'x86_64' and os.getuid() > 0,
                'Verified profile requires nonroot Linuxamd64 operator')
        for name in ['docker', 'openssl', 'certutil', 'node']:
            require(shutil.which(name, path=self.env['PATH']), 'Missing required executable')
        memory_kib = int(re.search(r'MemAvailable:\s+(\d+)', Path('/proc/meminfo').read_text()).group(1))
        require(memory_kib >= 5_000_000 and os.cpu_count() >= 2, 'Requires >=5GB available RAM and two CPUs')
        require(shutil.disk_usage(ROOT).free >= 12 * 1024**3, 'Requires >=12GiB free disk; use disposable hosted runner')
        require(Path('/var/run/docker.sock').is_socket(), 'Requires local Unix Docker socket')
        self.docker('info', '--format', '{{.OSType}}')
        require(not self.output.exists() or not any(self.output.iterdir()), 'Evidence destination must be absent or empty')

    def prepare(self):
        self.stage = 'prepare-pinned-images'
        for image in self.lock['images'].values():
            before = self.docker('image', 'inspect', image, check=False)
            if before.returncode:
                require(before.returncode == 1 and b'No such image:' in before.stderr,
                        'Image ownership probe failed; refuse cleanup ownership assumption')
                self.introduced_images.append(image)
                self.docker('pull', '--platform', 'linux/amd64', image, timeout=600)
            inspected = json.loads(self.docker('image', 'inspect', image).stdout)[0]
            require(image.split('@')[0].split(':')[0] + '@' + image.split('@')[1] in inspected['RepoDigests'],
                    'Pulled image digest differs from reviewed pin')
        self.stage = 'prepare-private-TLS'
        ca = self.private / 'ca'
        self.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
                  '-subj', '/CN=Owned synthetic ELK CA', '-keyout', ca/'ca.key', '-out', ca/'ca.crt'])
        for component in ['es', 'kibana', 'logstash']:
            folder = self.private / component
            self.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-subj', '/CN='+component,
                      '-keyout', folder/'tls.key', '-out', ca/(component+'.csr')])
            private_file(ca/(component+'.ext'), 'subjectAltName=DNS:'+component+',DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n')
            self.run(['openssl', 'x509', '-req', '-in', ca/(component+'.csr'), '-CA', ca/'ca.crt', '-CAkey', ca/'ca.key',
                      '-CAcreateserial', '-days', '1', '-sha256', '-extfile', ca/(component+'.ext'), '-out', folder/'tls.crt'])
            shutil.copyfile(ca/'ca.crt', folder/'ca.crt')
        self.tls = ssl.create_default_context(cafile=str(ca/'ca.crt'))
        for path in self.private.rglob('*'):
            if path.is_file(): path.chmod(0o600)
        nss = self.private / 'home/.pki/nssdb'
        nss.mkdir(parents=True, mode=0o700)
        self.run(['certutil', '-N', '-d', 'sql:'+str(nss), '--empty-password'])
        self.run(['certutil', '-A', '-d', 'sql:'+str(nss), '-n', 'owned-elk-ca', '-t', 'C,,', '-i', ca/'ca.crt'])
        self.stage = 'create-owned-network-and-volumes'
        self.network_created = True
        self.docker('network', 'create', '--label', LABEL+'='+self.name, self.name)
        for component in ['es', 'kibana', 'logstash']:
            volume = self.name+'-'+component
            self.volumes.append(volume)
            self.docker('volume', 'create', '--label', LABEL+'='+self.name, volume)
        # One bounded root init only chowns the three newly owned empty volumes.
        # Runtime services use the unprivileged operator UID, matching0600files.
        init = self.name+'-init'
        self.containers.append(init)
        args = ['run', '--name', init, '--label', LABEL+'='+self.name, '--network', 'none', '--memory', '128m', '--cpus', '0.5',
                '--pids-limit', '32', '--cap-drop', 'ALL', '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE',
                '--security-opt', 'no-new-privileges', '--user', '0', '--entrypoint', '/bin/bash']
        for component, volume in zip(['es', 'kibana', 'logstash'], self.volumes):
            args += ['--mount', f'type=volume,source={volume},target=/owned/{component}']
        args += [self.lock['images']['elasticsearch'], '-c', f'chown {os.getuid()}:0 /owned/es /owned/kibana /owned/logstash']
        self.docker(*args)
        self.docker('rm', init)

    def start(self, component, service, memory, cpu, port, extra=()):
        name = self.name+'-'+component
        self.containers.append(name)
        volume = self.name+'-'+component
        args = ['run', '-d', '--name', name, '--label', LABEL+'='+self.name,
                '--network', self.name, '--network-alias', component, '--hostname', component,
                '--user', f'{os.getuid()}:0', '--memory', memory, '--memory-swap', memory,
                '--cpus', str(cpu), '--pids-limit', '256', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges', '--log-opt', 'max-size=5m', '--log-opt', 'max-file=1',
                '--publish', f'127.0.0.1::{port}', '--tmpfs', f'/tmp:rw,size=268435456,uid={os.getuid()},gid=0,mode=0700',
                '--mount', f'type=bind,source={self.private/component},target=/run/lab,readonly',
                '--mount', f'type=volume,source={volume},target=/usr/share/{service}/data',
                *extra, self.lock['images'][service]]
        self.docker(*args)
        inspected = json.loads(self.docker('inspect', name).stdout)[0]
        bindings = inspected['NetworkSettings']['Ports'][f'{port}/tcp']
        require(len(bindings) == 1 and bindings[0]['HostIp'] == '127.0.0.1', 'Port binding escaped loopback')
        return 'https://127.0.0.1:'+bindings[0]['HostPort']

    def request(self, base, path, *, user='elastic', method='GET', body=None, auth=True, expected=(200,), headers=None):
        h = {'Content-Type': 'application/json', **(headers or {})}
        if auth:
            password = self.passwords[{'lab_writer':'writer', 'synthetic_ingest':'ingest', 'lab_viewer':'viewer'}.get(user,user)]
            h['Authorization'] = 'Basic '+base64.b64encode((user+':'+password).encode()).decode()
        req = urllib.request.Request(base+path, method=method, headers=h,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, context=self.tls, timeout=15) as response:
                status, raw = response.status, response.read(2_000_001)
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read(2_000_001)
        require(status in expected and len(raw) <= 2_000_000, 'Unexpected authenticated HTTP status or response bound in '+self.stage)
        return json.loads(raw) if raw and raw.lstrip()[:1] in [b'{', b'['] else None

    def setup_elasticsearch(self):
        self.stage = 'start-TLS-Elasticsearch'
        folder = self.private / 'es'
        private_file(folder/'bootstrap-password', self.passwords['elastic'])
        private_file(folder/'elasticsearch.yml', '\n'.join([
            'cluster.name: synthetic-incident-lab', 'node.name: es', 'network.host: 0.0.0.0', 'discovery.type: single-node',
            'node.store.allow_mmap: false', 'xpack.security.enabled: true', 'xpack.security.enrollment.enabled: false',
            'xpack.license.self_generated.type: basic', 'xpack.ml.enabled: false', 'ingest.geoip.downloader.enabled: false',
            'xpack.security.http.ssl.enabled: true', 'xpack.security.http.ssl.key: lab/tls.key',
            'xpack.security.http.ssl.certificate: lab/tls.crt', 'xpack.security.http.ssl.certificate_authorities: ["lab/ca.crt"]',
            'xpack.security.transport.ssl.enabled: true', 'xpack.security.transport.ssl.verification_mode: certificate',
            'xpack.security.transport.ssl.key: lab/tls.key', 'xpack.security.transport.ssl.certificate: lab/tls.crt',
            'xpack.security.transport.ssl.certificate_authorities: ["lab/ca.crt"]',
        ])+'\n')
        self.es = self.start('es', 'elasticsearch', '2g', 1.5, 9200, [
            '-e', 'ELASTIC_PASSWORD_FILE=/run/lab/bootstrap-password', '-e', 'ES_JAVA_OPTS=-Xms512m -Xmx512m',
            #9.5TLS entitlements permit config-relative resources only.
            '--mount', f'type=bind,source={folder},target=/usr/share/elasticsearch/config/lab,readonly',
            '--mount', f'type=bind,source={folder/"elasticsearch.yml"},target=/usr/share/elasticsearch/config/elasticsearch.yml,readonly'])
        def ready():
            result = self.request(self.es, '/_cluster/health?wait_for_status=yellow&timeout=5s', expected=(200,503))
            return result.get('status') in ['yellow', 'green'] and not result.get('timed_out')
        self.wait(ready, timeout=300)
        require(self.request(self.es, '/')['version']['number'] == self.lock['version'], 'Elasticsearch version mismatch')
        self.request(self.es, '/', auth=False, expected=(401,))
        self.stage = 'configure-exact-index-retention-and-roles'
        self.request(self.es, '/_ilm/policy/incident-lab-retention', method='PUT', body={'policy':{'phases':{'delete':{'min_age':'1d','actions':{'delete':{}}}}}})
        mappings = {'dynamic':'strict', 'properties': {
            '@timestamp': {'type':'date'}, 'event_id':{'type':'keyword'}, 'phase':{'type':'keyword'}, 'route':{'type':'keyword'},
            'status':{'type':'short'}, 'duration_ms':{'type':'float'}, 'synthetic':{'type':'boolean'}, 'message':{'type':'text'},
        }}
        self.request(self.es, '/'+INDEX, method='PUT', body={'settings':{'number_of_shards':1,'number_of_replicas':0,'index.lifecycle.name':'incident-lab-retention'},'mappings':mappings})
        policy = self.request(self.es, '/_ilm/policy/incident-lab-retention')
        require(policy['incident-lab-retention']['policy']['phases']['delete']['min_age'] == '1d', 'Retention policy differs')
        self.checks['retentionConfigured'] = True
        self.request(self.es, '/_security/role/lab_writer', method='PUT', body={'cluster':['monitor'],'indices':[{'names':[INDEX],'privileges':['create_doc']}]})
        self.request(self.es, '/_security/user/lab_writer', method='PUT', body={'password':self.passwords['writer'],'roles':['lab_writer']})
        for path, method in [('/_security/user', 'GET'), ('/'+INDEX+'/_search', 'GET')]:
            self.request(self.es, path, method=method, user='lab_writer', expected=(403,))
        self.checks['ingestCredentialScoped'] = True
        self.request(self.es, '/_security/user/kibana_system/_password', method='POST', body={'password':self.passwords['kibana']})

    def setup_logstash(self):
        self.stage = 'start-TLS-Logstash'
        folder = self.private / 'logstash'
        shutil.copyfile(PROFILE/'redact.rb', folder/'redact.rb')
        os.chmod(folder/'redact.rb', 0o600)
        private_file(folder/'logstash.yml', '\n'.join([
            'api.http.host: 127.0.0.1', 'api.enabled: false', 'xpack.monitoring.enabled: false', 'pipeline.workers: 1',
            'pipeline.batch.size: 40', 'pipeline.batch.delay: 5', 'queue.type: memory', 'config.reload.automatic: false',
        ])+'\n')
        private_file(folder/'pipeline.conf', '''input { http { host => "0.0.0.0" port => 8080 codec => json ecs_compatibility => disabled
  user => "synthetic_ingest" password => "%s"
  ssl_enabled => true ssl_certificate => "/run/lab/tls.crt" ssl_key => "/run/lab/tls.key"
  threads => 2 max_pending_requests => 16 } }
filter { ruby { path => "/run/lab/redact.rb" } }
output { elasticsearch { hosts => ["https://es:9200"] user => "lab_writer" password => "%s"
  ssl_enabled => true ssl_certificate_authorities => ["/run/lab/ca.crt"] ssl_verification_mode => full
  index => "incident-lab" action => "create" document_id => "%%{[event_id]}"
  manage_template => false ilm_enabled => false data_stream => false } }
''' % (self.passwords['ingest'],self.passwords['writer']))
        self.ingest = self.start('logstash', 'logstash', '1g', 1, 8080, [
            '-e', 'LS_JAVA_OPTS=-Xms384m -Xmx384m -XX:MaxDirectMemorySize=128m',
            '--mount', f'type=bind,source={folder/"logstash.yml"},target=/usr/share/logstash/config/logstash.yml,readonly',
            '--mount', f'type=bind,source={folder/"pipeline.conf"},target=/usr/share/logstash/pipeline/logstash.conf,readonly'])
        def ready():
            self.request(self.ingest, '/', auth=False, method='POST', body={}, expected=(401,))
            return True
        self.wait(ready, timeout=300)

    def kibana_ready(self):
        # Kibana's preboot HTTP server can return a plain-text503 before the
        # status plugin is ready. This is a bounded retry, never a success.
        response = self.request(self.kibana, '/api/status', expected=(200,503))
        return isinstance(response, dict) and response.get('status',{}).get('overall',{}).get('level') == 'available'

    def setup_kibana(self):
        self.stage = 'start-TLS-Kibana'
        folder = self.private / 'kibana'
        # Secrets in this0600config are neither CLI args nor environment values.
        settings = {
            'server.host':'0.0.0.0', 'server.name':'synthetic-incident-lab', 'server.ssl.enabled':True,
            'server.ssl.certificate':'/run/lab/tls.crt', 'server.ssl.key':'/run/lab/tls.key',
            'elasticsearch.hosts':['https://es:9200'], 'elasticsearch.username':'kibana_system',
            'elasticsearch.password':self.passwords['kibana'], 'elasticsearch.ssl.certificateAuthorities':['/run/lab/ca.crt'],
            'elasticsearch.ssl.verificationMode':'full', 'xpack.security.encryptionKey':secrets.token_hex(24),
            'xpack.encryptedSavedObjects.encryptionKey':secrets.token_hex(24), 'xpack.reporting.encryptionKey':secrets.token_hex(24),
            'xpack.security.secureCookies':True, 'xpack.security.authc.providers':{'basic':{'basic':{'order':0}}},
            'telemetry.enabled':False, 'telemetry.optIn':False, 'newsfeed.enabled':False,
        }
        private_file(folder/'kibana.yml', '\n'.join(key+': '+json.dumps(value) for key,value in settings.items())+'\n')
        self.kibana = self.start('kibana', 'kibana', '1536m', 1.5, 5601, [
            '-e', 'NODE_OPTIONS=--max-old-space-size=768',
            '--mount', f'type=bind,source={folder/"kibana.yml"},target=/usr/share/kibana/config/kibana.yml,readonly'])
        self.wait(self.kibana_ready, timeout=480)
        self.request(self.kibana, '/api/saved_objects/_find?type=dashboard', auth=False, expected=(401,))
        self.checks['tlsVerified'] = self.checks['unauthenticatedRejected'] = True
        self.stage = 'create-actual-Kibana-dashboard-and-readonly-viewer'
        result = self.request(self.kibana, '/api/dashboards', method='POST', body=json.loads((PROFILE/'dashboard.json').read_text()), headers={'kbn-xsrf':'true'}, expected=(200,201))
        self.dashboard_id = result.get('id') or result.get('dashboard',{}).get('id')
        require(isinstance(self.dashboard_id,str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}',self.dashboard_id), 'Missing actual dashboard identity')
        self.request(self.kibana, '/api/security/role/lab_viewer', method='PUT', body={
            'elasticsearch':{'cluster':[],'indices':[{'names':[INDEX],'privileges':['read','view_index_metadata']}]},
            'kibana':[{'base':['read'],'spaces':['default']}],
        }, headers={'kbn-xsrf':'true'}, expected=(200,204))
        self.request(self.es, '/_security/user/lab_viewer', method='PUT', body={'password':self.passwords['viewer'],'roles':['lab_viewer']})
        self.request(self.kibana, '/api/dashboards', user='lab_viewer', method='POST', body={'title':'must-be-denied'},headers={'kbn-xsrf':'true'},expected=(403,))
        self.request(self.es, '/'+INDEX+'/_doc/must-be-denied', user='lab_viewer', method='PUT', body={'synthetic':True},expected=(403,))
        self.checks['viewerWriteDenied'] = True

    def scenario(self):
        for phase, expected_errors in PHASES:
            self.stage = 'ingest-and-verify-'+phase
            for event in synthetic_events(phase, self.canaries):
                self.request(self.ingest, '/', user='synthetic_ingest', method='POST', body=event, expected=(200,))
            documents = []
            def indexed():
                nonlocal documents
                self.request(self.es, '/'+INDEX+'/_refresh', method='POST')
                result = self.request(self.es, '/'+INDEX+'/_search', method='POST', body={'size':100,'query':{'term':{'phase':phase}}})
                documents = [hit['_source'] for hit in result['hits']['hits']]
                require(not any(canary in json.dumps(result) for canary in self.canaries), 'Canary reached full Elasticsearch response')
                return result['hits']['total']['value'] == 40 and len(documents) == 40
            self.wait(indexed, timeout=120, interval=1)
            errors = check_documents(documents, phase, self.canaries)
            require(errors == expected_errors, 'Indexed errors differ from submitted scenario')
            self.stage = 'capture-authenticated-Kibana-'+phase
            capture_config = self.private / (phase+'-browser.json')
            private_file(capture_config, json.dumps({
                'url':self.kibana, 'dashboard':self.dashboard_id, 'username':'lab_viewer','password':self.passwords['viewer'],
                'canaries':self.canaries + list(self.passwords.values()), 'total':40*(len(self.phases)+1),
                'phase':phase, 'owner':self.name, 'destination':str(self.private/'captures'),
            }))
            identity = self.private/(phase+'-browser-identity.json')
            self.browser_identities.append(identity)
            self.run(['node', 'tools/elk/capture.cjs', capture_config, identity], timeout=180)
            require(self.cleanup_browsers(), 'Owned Chromium cleanup failed')
            self.phases.append({'phase':phase,'submitted':40,'indexed':len(documents),'errors':errors,'errorRate':errors/len(documents),
                                'capturedAt':dt.datetime.now(dt.timezone.utc).isoformat()})
            print('VERIFIED_PHASE '+phase, flush=True)
        self.checks['redactionVerified'] = True

    def cleanup_browsers(self):
        """Resolve only the recorded/unique-marked Chromium groups, never pkill."""
        if not hasattr(self,'browser_identities'):
            return True
        marker = ('--class=portfolio-'+self.name).encode()
        def state(pid):
            try:
                fields = Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()
                return fields[0], int(fields[2]), fields[19]
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                return None
        def owned(pid):
            try:
                directory = Path(f'/proc/{pid}')
                return directory.stat().st_uid == os.getuid() and marker in (directory/'cmdline').read_bytes().split(b'\0')
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                return False
        # The private identity records the browser's actual detached PID, not Node.
        for path in self.browser_identities:
            if path.exists():
                identity = json.loads(path.read_text())
                require(set(identity) == {'pid','starttime','owner'} and identity['owner'] == self.name, 'Invalid private browser identity')
                pid = identity['pid']
                require(isinstance(pid,int) and pid>1, 'Invalid browser PID')
                current = state(pid)
                if current is not None and current[0] != 'Z':
                    require(current[2] == identity['starttime'] and owned(pid) and current[1] == pid, 'Browser process identity changed')
                self.browser_groups.add(pid)
        # Covers interruption during launch, before launchServer returns its PID.
        for path in Path('/proc').iterdir():
            if path.name.isdigit():
                pid = int(path.name)
                current = state(pid)
                if current and current[0] != 'Z' and current[1] == pid and owned(pid):
                    self.browser_groups.add(pid)
        def owned_profile(pid):
            try:
                args = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                prefix = ('--user-data-dir='+str(self.private/'tmp')+'/').encode()
                return any(arg.startswith(prefix) for arg in args)
            except (FileNotFoundError,ProcessLookupError,PermissionError):
                return False
        def members(group):
            return [int(p.name) for p in Path('/proc').iterdir() if p.name.isdigit()
                    and (item:=state(int(p.name))) and item[0] != 'Z' and item[1] == group]
        for group in self.browser_groups:
            present = members(group)
            if not present: continue
            require(any(owned(pid) or owned_profile(pid) for pid in present), 'Unverified browser process group')
            try: os.killpg(group,signal.SIGTERM)
            except ProcessLookupError: pass
            end = time.monotonic()+10
            while members(group) and time.monotonic()<end: time.sleep(0.1)
            if members(group):
                require(any(owned(pid) or owned_profile(pid) for pid in members(group)), 'Unverified browser process group')
                try: os.killpg(group,signal.SIGKILL)
                except ProcessLookupError: pass
                end = time.monotonic()+5
                while members(group) and time.monotonic()<end: time.sleep(0.1)
            if members(group): return False
        return True

    def cleanup(self):
        """Independent best-effort steps; a failed assertion cannot publish proof."""
        self.stage = 'cleanup-owned-resources'
        errors = []
        def attempt(name, function):
            try:
                return function()
            except Exception:
                errors.append(name)
                return False
        browsers_absent = attempt('browser', self.cleanup_browsers)
        def resources(kind, list_args):
            identifiers = self.docker(*list_args, '--filter', 'label='+LABEL+'='+self.name, '-q').stdout.decode().split()
            for identifier in identifiers:
                inspected = json.loads(self.docker(kind, 'inspect', identifier).stdout)[0]
                labels = inspected.get('Labels', {}) if kind != 'container' else inspected['Config'].get('Labels', {})
                require(labels.get(LABEL) == self.name, 'Cleanup ownership mismatch')
                command = ['rm', '-f', identifier] if kind == 'container' else [kind, 'rm', identifier]
                attempt(kind+'-remove', lambda command=command: self.docker(*command, timeout=90))
            remaining = self.docker(*list_args, '--filter', 'label='+LABEL+'='+self.name, '-q').stdout.strip()
            return not remaining
        containers_absent = attempt('containers', lambda: resources('container', ['ps','-a']))
        volumes_absent = attempt('volumes', lambda: resources('volume', ['volume','ls']))
        network_absent = attempt('network', lambda: resources('network', ['network','ls']))
        def remove_images():
            for image in self.introduced_images:
                # No force: never remove an image used by another container/ref.
                self.docker('image', 'rm', image, check=False, timeout=90)
            rows = self.docker('image', 'ls', '--digests', '--no-trunc', '--format', '{{json .}}').stdout.decode().splitlines()
            remaining = {(row['Repository'],row['Digest']) for row in map(json.loads,rows)}
            return all((image.split('@')[0].rsplit(':',1)[0],image.split('@')[1]) not in remaining for image in self.introduced_images)
        images_absent = attempt('images', remove_images)
        try:
            attempt('private-log', self.log.close)
        finally:
            # Even a log flush/close failure must not retain runtime credentials.
            attempt('private-files', lambda: shutil.rmtree(self.private))
        private_absent = not self.private.exists()
        return {
            'containersAbsent':bool(containers_absent) and not errors,
            'networkAbsent':bool(network_absent), 'volumesAbsent':bool(volumes_absent),
            'imagesAbsent':bool(images_absent), 'privateRuntimeRemoved':private_absent,
            'ownedBrowsersAbsent':bool(browsers_absent),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'build/elk-evidence')
    args = parser.parse_args()
    lab = Lab(args.output.resolve())
    staging = Path(tempfile.mkdtemp(prefix=lab.name+'-safe-staging-', dir=ROOT/'.runtime'))
    staging.chmod(0o700)
    success = False
    def interrupted(signum, frame):
        raise RuntimeError('Owned lab interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        try:
            lab.preflight()
            lab.prepare()
            lab.setup_elasticsearch()
            lab.setup_logstash()
            lab.setup_kibana()
            lab.scenario()
            # Private staging survives removal of runtime credentials but is never
            # an artifact. Only the closed publication helper may copy it to build.
            expected = {phase+'-kibana.png' for phase,_ in PHASES}
            require({path.name for path in (lab.private/'captures').iterdir()} == expected, 'Unexpected capture staging files')
            for name in expected:
                shutil.copyfile(lab.private/'captures'/name, staging/name)
                (staging/name).chmod(0o600)
            success = True
        except Exception as error:
            print('FAILED_STAGE '+lab.stage+' '+type(error).__name__, flush=True)
        finally:
            # A second signal must not interrupt credential removal halfway through.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            cleanup = lab.cleanup()
            print('CLEANUP '+json.dumps(cleanup), flush=True)
        if not success or not all(cleanup.values()):
            return 1
        report = {
            'schemaVersion':1, 'profile':'elk', 'sourceRevision':lab.source, 'stackVersion':lab.lock['version'],
            'phases':lab.phases, 'checks':lab.checks, 'cleanup':cleanup,
            'scope':'synthetic single-node functional lab; not production capacity or availability',
        }
        sys.path.insert(0,str(ROOT/'tools/security'))
        from artifacts import publish_artifacts
        publish_artifacts('elk', staging, lab.output, report)
        print('VERIFIED_REPORT summary.json', flush=True)
        return 0
    finally:
        # Includes unexpected cleanup/publication exceptions, not just normal failure.
        shutil.rmtree(staging)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        # Never print rejected values, command output, raw logs or credentials.
        print('ELK_RUN_FAILED '+type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
