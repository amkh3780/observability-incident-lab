import hashlib
import importlib.util
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import contextlib
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sentry_runner', ROOT / 'tools/sentry/run.py')
runner = importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)


class SentryBoundary(unittest.TestCase):
    def test_native_first_use_controls_dismiss_and_wait_without_hiding_dom(self):
        program = r"""
const assert=require('node:assert/strict');
const {dismissFirstUse}=require('./tools/sentry/overlays.cjs');
function fixture(initiallyVisible, stuck=false) {
 let visible=initiallyVisible;
 const calls=[];
 const page={getByRole(role,options){
   if(role==='dialog')return {waitFor:async options=>{calls.push('dialog-hidden');assert.equal(options.state,'hidden');assert.equal(visible,false)}};
   assert.equal(role,'button');assert.equal(options.exact,true);
   calls.push(options.name);
   return {waitFor:async options=>{
     if(options.state==='visible'&&!visible)throw Object.assign(Error(),{name:'TimeoutError'});
     if(options.state==='hidden'){calls.push('button-hidden');assert.equal(visible,false)}
   },isVisible:async()=>visible,click:async(...args)=>{assert.equal(args.length,0);calls.push('click');if(!stuck)visible=false}};
 },getByText(text){return {waitFor:async options=>{assert.equal(options.state,'hidden');calls.push('content-hidden');assert.equal(visible,false)}}}};
 return {page,calls};
}
(async()=>{
 for(const [view,label] of [['issues','Got It'],['detail','Maybe later']]) {
   const real=fixture(true);await dismissFirstUse(real.page,view);
   assert.equal(real.calls[0],label);
   assert.ok(real.calls.indexOf('click')<real.calls.indexOf('button-hidden'));
   assert.ok(real.calls.includes('content-hidden'));
   if(view==='detail')assert.ok(real.calls.includes('dialog-hidden'));
   const absent=fixture(false);await dismissFirstUse(absent.page,view);
   assert.ok(!absent.calls.includes('click'));
   await assert.rejects(dismissFirstUse(fixture(true,true).page,view));
 }
 await assert.rejects(dismissFirstUse(fixture(false).page,'unknown'),TypeError);
 const failure=fixture(false);failure.page.getByRole=()=>({waitFor:async()=>{throw new TypeError('closed')}});
 await assert.rejects(dismissFirstUse(failure.page,'issues'),TypeError);
})().catch(error=>{console.error(error);process.exitCode=1});
"""
        subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)

    def test_official_null_internal_and_external_volume_shapes(self):
        # The pinned 26.11.0 Compose has six external mappings and ten null
        # internal declarations; missing environments occur on three services.
        external = {name: {'external': True} for name in runner.EXTERNAL_VOLUMES}
        internal = {name: None for name in ('sentry-symbolicator', 'sentry-nginx-www', 'sentry-vroom', 'sentry-taskbroker', 'sentry-secrets', 'sentry-smtp', 'sentry-nginx-cache', 'sentry-kafka-log', 'sentry-smtp-log', 'sentry-clickhouse-log')}
        compose = {'services': {'absent': {}, 'null': {'environment': None}, 'mapped': {'environment': {'AWS_ACCESS_KEY_ID': 'sentry', 'AWS_SECRET_ACCESS_KEY': 'sentry', 'KEEP': None}}, 'listed': {'environment': ['AWS_ACCESS_KEY=old', 'AWS_SECRET_KEY=old', 'KEEP', 'EQUAL=a=b']}}, 'volumes': {**external, **internal, 'labeled': {'labels': ['existing=value']}}}
        runner.configure_compose(compose, 'fixture-owner', 'fixture-access', 'fixture-secret')
        for name in external: self.assertEqual(compose['volumes'][name], {'external': True})
        for name in internal: self.assertEqual(compose['volumes'][name], {'labels': {runner.OWNER_LABEL: 'fixture-owner'}})
        self.assertEqual(compose['volumes']['labeled']['labels']['existing'], 'value')
        self.assertNotIn('environment', compose['services']['absent'])
        self.assertEqual(compose['services']['null']['environment'], {})
        self.assertEqual(compose['services']['mapped']['environment']['AWS_SECRET_ACCESS_KEY'], 'fixture-secret')
        self.assertEqual(compose['services']['listed']['environment'], {'AWS_ACCESS_KEY': 'fixture-access', 'AWS_SECRET_KEY': 'fixture-secret', 'KEEP': None, 'EQUAL': 'a=b'})

    def test_unexpected_compose_types_fail_closed(self):
        for declaration in ('invalid', [], 1):
            with self.assertRaises(RuntimeError): runner.configure_compose({'services': {}, 'volumes': {'invalid': declaration}}, 'owner', 'access', 'secret')
        for environment in ('invalid', 1, [None], ['=value'], ['DUP=1', 'DUP=2']):
            with self.assertRaises(RuntimeError): runner.configure_compose({'services': {'invalid': {'environment': environment}}, 'volumes': {}}, 'owner', 'access', 'secret')
        with self.assertRaises(RuntimeError): runner.configure_compose({'services': {}, 'volumes': {'invalid': {'external': 'true'}}}, 'owner', 'access', 'secret')

    def test_runtime_cache_is_independent_of_private_home(self):
        with mock.patch.dict(os.environ, {'PLAYWRIGHT_BROWSERS_PATH': '/untrusted/cache'}):
            lab = runner.Rehearsal()
            try:
                self.assertEqual(lab.env['PLAYWRIGHT_BROWSERS_PATH'], str(ROOT / 'build/browser-cache'))
                self.assertNotEqual(Path(lab.env['HOME']), ROOT)
                self.assertFalse(lab.env['PLAYWRIGHT_BROWSERS_PATH'].startswith(lab.env['HOME']))
            finally:
                lab.log.close(); shutil.rmtree(lab.private)

    def test_browser_diagnostics_accept_only_exact_fixed_enums(self):
        lab = runner.Rehearsal.__new__(runner.Rehearsal); lab.stage = 'private-user-and-real-sdk-browser-triage'
        for invalid in (b'SENTRY_BROWSER_FAILED arbitrary', b'SENTRY_BROWSER_FAILED tls-login private-token', b'prefix SENTRY_BROWSER_FAILED launch', b'SENTRY_BROWSER_FAILED launch\x1b[31m'):
            lab.report_browser_failure(invalid)
            self.assertEqual(lab.stage, 'private-user-and-real-sdk-browser-triage')
        lab.report_browser_failure(b'private diagnostic content\nSENTRY_BROWSER_FAILED tls-login\n')
        self.assertEqual(lab.stage, 'browser-tls-login')

    def diagnostic_fixture(self, owner='fixture-owner', project='fixture-project'):
        return {'Id': 'a' * 64, 'Config': {'Labels': {'com.docker.compose.project': project, runner.OWNER_LABEL: owner, 'com.docker.compose.service': 'nginx'}, 'User': ''}, 'State': {'Status': 'restarting', 'Health': {'Status': 'unhealthy'}, 'ExitCode': 1, 'OOMKilled': False}}

    def test_closed_container_diagnostics_reject_foreign_owner_and_values(self):
        entry = self.diagnostic_fixture()
        result = runner.safe_container_status(entry, 'fixture-project', 'fixture-owner')
        self.assertEqual(result, {'service': 'nginx', 'state': 'restarting', 'health': 'unhealthy', 'exitCode': 1, 'oomKilled': False, 'imageUser': 'root-default'})
        self.assertNotIn('a' * 64, json.dumps(result))
        for field, value in ((runner.OWNER_LABEL, 'foreign'), ('com.docker.compose.project', 'foreign'), ('com.docker.compose.service', 'private-canary')):
            entry = self.diagnostic_fixture(); entry['Config']['Labels'][field] = value
            with self.assertRaises(RuntimeError): runner.safe_container_status(entry, 'fixture-project', 'fixture-owner')
        entry = self.diagnostic_fixture(); entry['State']['Status'] = 'private-canary'
        with self.assertRaises(RuntimeError): runner.safe_container_status(entry, 'fixture-project', 'fixture-owner')
        entry = self.diagnostic_fixture(); entry['State']['ExitCode'] = 'private-canary'
        with self.assertRaises(RuntimeError): runner.safe_container_status(entry, 'fixture-project', 'fixture-owner')

    def test_private_log_classification_is_closed_and_byte_bounded(self):
        value = runner.classify_private_logs(b'private-canary SSL cannot load certificate /private/key: Permission denied')
        self.assertIn('tls-key-permission', value)
        self.assertNotIn('private-canary', json.dumps(value)); self.assertNotIn('/private/key', json.dumps(value))
        self.assertEqual(runner.classify_private_logs(b'x' * 65536 + b'no space left on device'), ['no-recognized-error'])
        self.assertEqual(runner.classify_private_logs(b'InvalidAccessKeyId private-canary'), ['authentication-rejected'])

    def test_foreign_diagnostic_entry_never_reads_container_logs(self):
        lab = runner.Rehearsal.__new__(runner.Rehearsal)
        lab.owner = 'fixture-owner'; lab.project = 'fixture-project'
        entry = self.diagnostic_fixture(owner='foreign-owner')
        calls = []
        def command(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, (('a' * 12).encode() if args[1] == 'ps' else json.dumps([entry]).encode()), b'')
        lab.command = command; lab.private_container_log_tail = mock.Mock()
        output = io.StringIO()
        with contextlib.redirect_stdout(output): lab.startup_diagnostics()
        self.assertEqual(output.getvalue().strip(), 'SENTRY_STARTUP_DIAGNOSTIC inspection-rejected')
        lab.private_container_log_tail.assert_not_called()
        self.assertEqual(calls[0][-2:], ['--filter', 'label=' + runner.OWNER_LABEL + '=fixture-owner'])

    def test_diagnostic_log_capture_enforces_actual_child_file_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binary = root / 'docker'
            binary.write_text('#!' + sys.executable + '\nimport os\nos.write(1,b"x"*131072)\n')
            binary.chmod(0o700)
            lab = runner.Rehearsal.__new__(runner.Rehearsal)
            lab.private = root; lab.env = {'PATH': str(root)}
            captured = lab.private_container_log_tail('a' * 64)
            self.assertEqual(len(captured), 65536)
            self.assertEqual(captured, b'x' * 65536)

    def test_only_reviewed_official_nginx_image_is_overridden(self):
        override = json.loads((ROOT / 'profiles/sentry/image-overrides.lock.json').read_text())
        compose = {'services': {'nginx': {'image': 'nginx:1.31.8-alpine'}, 'web': {'image': 'ghcr.io/getsentry/sentry:26.11.0'}}}
        runner.apply_nginx_override(compose, override)
        self.assertEqual(compose['services']['nginx']['image'], override['image'])
        self.assertEqual(compose['services']['web']['image'], 'ghcr.io/getsentry/sentry:26.11.0')
        for field, value in (('service', 'web'), ('image', 'evil.invalid/nginx:1.31.10-alpine@' + override['indexDigest']), ('indexDigest', 'sha256:' + '0' * 64), ('configUser', '101')):
            changed = {**override, field: value}
            original = {'services': {'nginx': {'image': 'nginx:1.31.8-alpine'}}}
            with self.assertRaises(RuntimeError): runner.apply_nginx_override(original, changed)
            self.assertEqual(original['services']['nginx']['image'], 'nginx:1.31.8-alpine')
        with self.assertRaises(RuntimeError): runner.apply_nginx_override({'services': {'nginx': {'image': 'nginx:unexpected'}}}, override)

    def test_inventory_anonymous_owned_mount_is_diagnosed_but_rejected(self):
        anonymous = 'b' * 64
        container = self.diagnostic_fixture()
        container['Mounts'] = [{'Type': 'volume', 'Name': anonymous, 'Destination': '/private-canary/path'}]
        volumes = [{'Name': 'declared-fixture', 'Labels': {runner.OWNER_LABEL: 'fixture-owner'}}, {'Name': anonymous, 'Labels': {}}]
        summary = runner.inventory_summary([container], volumes, {'declared-fixture'}, 'fixture-project', 'fixture-owner')
        self.assertEqual(summary['unexpectedContainerCount'], 0)
        self.assertEqual(summary['unexpectedVolumeCount'], 1)
        undeclared = next(group for group in summary['volumeGroups'] if not group['declared'])
        self.assertTrue(undeclared['anonymousNameShape']); self.assertFalse(undeclared['ownerMatches'])
        self.assertEqual(undeclared['referencingServices'], ['nginx'])
        public = json.dumps(summary)
        for private in (anonymous, '/private-canary/path', 'declared-fixture', 'fixture-owner', 'fixture-project'):
            self.assertNotIn(private, public)

    def test_inventory_foreign_labels_do_not_authorize_mount_ownership(self):
        container = self.diagnostic_fixture(owner='foreign-private-canary')
        container['Config']['Labels']['com.docker.compose.service'] = 'private-canary-service'
        container['Mounts'] = [{'Type': 'volume', 'Name': 'private-canary-volume'}]
        summary = runner.inventory_summary([container], [{'Name': 'private-canary-volume', 'Labels': {}}], set(), 'fixture-project', 'fixture-owner')
        self.assertEqual(summary['unexpectedContainerCount'], 1)
        self.assertEqual(summary['containerGroups'][0]['service'], 'unknown-service')
        self.assertEqual(summary['volumeGroups'][0]['referencingServices'], [])
        self.assertNotIn('private-canary', json.dumps(summary))

    def test_verify_inventory_sets_distinct_stage_and_keeps_strict_rejection(self):
        lab = runner.Rehearsal.__new__(runner.Rehearsal)
        lab.owner = 'fixture-owner'; lab.project = 'fixture-project'; lab.volumes = set()
        entry = self.diagnostic_fixture(); entry['Mounts'] = []
        def command(args, **kwargs):
            if args[1] == 'ps': data = ('a' * 12).encode()
            elif args[1] == 'inspect': data = json.dumps([entry]).encode()
            elif args[2] == 'ls': data = b'private-canary-volume'
            else: data = json.dumps([{'Name': 'private-canary-volume', 'Labels': {}}]).encode()
            return subprocess.CompletedProcess(args, 0, data, b'')
        lab.command = command; output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError): lab.verify_inventory()
        self.assertEqual(lab.stage, 'verify-resource-inventory')
        self.assertIn('"unexpectedVolumeCount": 1', output.getvalue())
        self.assertNotIn('private-canary', output.getvalue())

    def test_exact_relay_parent_volumes_preserve_private_readonly_child(self):
        override = json.loads((ROOT / 'profiles/sentry/relay-volume-contract.json').read_text())
        child = {'type': 'bind', 'source': './relay', 'target': '/work/.relay', 'read_only': True}
        compose = {'services': {'relay': {'image': '$RELAY_IMAGE', 'volumes': [child.copy(), {'type': 'bind', 'source': './geoip', 'target': '/geoip', 'read_only': True}]}}, 'volumes': {}}
        runner.apply_relay_volume_overrides(compose, 'fixture-owner', override)
        self.assertEqual(compose['services']['relay']['volumes'][0], child)
        self.assertEqual({mount['target'] for mount in compose['services']['relay']['volumes']}, {'/work/.relay', '/geoip', '/etc/relay', '/work'})
        self.assertEqual(set(compose['volumes']), {'sentry-relay-config', 'sentry-relay-work'})
        self.assertTrue(all(volume['labels'][runner.OWNER_LABEL] == 'fixture-owner' for volume in compose['volumes'].values()))
        with self.assertRaises(RuntimeError): runner.apply_relay_volume_overrides(compose, 'fixture-owner', override)
        for field, value in (('image', 'ghcr.io/foreign/relay:26.11.0@' + override['indexDigest']), ('indexDigest', 'sha256:' + '0' * 64), ('imageVolumes', ['/etc/relay', '/unknown'])):
            with self.assertRaises(RuntimeError): runner.apply_relay_volume_overrides(compose, 'fixture-owner', {**override, field: value})
        changed = {**override, 'mappings': {**override['mappings'], 'arbitrary': '/unknown'}}
        with self.assertRaises(RuntimeError): runner.apply_relay_volume_overrides(compose, 'fixture-owner', changed)
        # Explicit declarations pass only with the verified owner; an unrelated
        # anonymous mount continues to fail the global inventory contract.
        owned = [{'Name': name, 'Labels': {runner.OWNER_LABEL: 'fixture-owner'}} for name in compose['volumes']]
        summary = runner.inventory_summary([], owned, set(compose['volumes']), 'fixture-project', 'fixture-owner')
        self.assertEqual(summary['unexpectedVolumeCount'], 0)
        summary = runner.inventory_summary([], owned + [{'Name': 'c' * 64, 'Labels': {}}], set(compose['volumes']), 'fixture-project', 'fixture-owner')
        self.assertEqual(summary['unexpectedVolumeCount'], 1)

    def test_reporting_override_preserves_required_frontend_metadata(self):
        original = {'release': 'fixture-release', 'environment': 'fixture-environment', 'dsn': 'private-target', 'backend_dsn': 'private-target', 'relay_dsn': 'private-target', 'sentry_mirror_dsn': 'private-target', 'upstreamOption': True}
        namespace = {'SENTRY_SDK_CONFIG': original.copy()}
        exec(runner.SENTRY_REPORTING_OVERRIDE, namespace)
        configured = namespace['SENTRY_SDK_CONFIG']
        self.assertEqual(configured['release'], original['release'])
        self.assertEqual(configured['environment'], original['environment'])
        self.assertTrue(configured['upstreamOption'])
        self.assertTrue(all(configured[key] is None for key in ('dsn', 'backend_dsn', 'relay_dsn', 'sentry_mirror_dsn')))
        self.assertEqual(original['dsn'], 'private-target')

    def test_node_browser_diagnostic_never_echoes_input_content(self):
        program = r"""
const {failureDiagnostic,pathClass}=require('./tools/sentry/diagnostics.cjs');
const diagnostic=failureDiagnostic('login-email',{name:'TimeoutError',message:'net::ERR_CERT_AUTHORITY_INVALID https://private-canary/path'}, {email:0,password:0,forms:0,username:'private-canary'},500,{visibleCounts:{email:0,password:0},pathClass:pathClass('https://private-canary/setup/wizard/'),apiRouteKind:'keys',apiStatus:403,requestNetworkCode:'ERR_CONNECTION_REFUSED'});
if(JSON.stringify(diagnostic).includes('private-canary'))throw Error('private data retained');
console.log(JSON.stringify(diagnostic));
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        diagnostic = json.loads(result.stdout)
        self.assertEqual(diagnostic['networkCode'], 'ERR_CERT_AUTHORITY_INVALID')
        self.assertEqual(diagnostic['pathClass'], 'setup')
        self.assertEqual(diagnostic['apiRouteKind'], 'keys')
        self.assertEqual(diagnostic['apiStatus'], 403)
        self.assertEqual(diagnostic['fieldCounts']['username'], -1)
        self.assertEqual(diagnostic['visibleFieldCounts']['email'], 0)
        accepted = runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + result.stdout)
        self.assertEqual(accepted, diagnostic)
        for field, value in (('networkCode', 'private-canary'), ('apiRouteKind', 'private-canary'), ('navigationStatus', True), ('apiStatus', 1000), ('fieldCounts', {**diagnostic['fieldCounts'], 'email': 'private-canary'}), ('visibleFieldCounts', {**diagnostic['visibleFieldCounts'], 'email': True}), ('pathClass', '/private-canary')):
            bad = {**diagnostic, field: value}
            self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + json.dumps(bad).encode()))
        self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + json.dumps({**diagnostic, 'url': 'private-canary'}).encode()))

    def test_legitimate_required_setup_skips_disk_fields_and_verifies_saved_options(self):
        program = r"""
const assert=require('node:assert/strict');
const {setupPayload,verifySetup}=require('./tools/sentry/setup.cjs');
const base='https://localhost:12345',email='fixture@example.invalid';
const options=Object.fromEntries(['system.admin-email','beacon.anonymous','beacon.record_cpu_ram_usage','auth.allow-registration'].map(key=>[key,{value:null,field:{disabled:false}}]));
options['system.url-prefix']={value:base,field:{disabled:true}};
options['private-unrelated-option']={value:'private-canary',field:{disabled:false}};
const payload=setupPayload(options,base,email);
assert.deepEqual(payload,{'system.admin-email':email,'beacon.anonymous':true,'beacon.record_cpu_ram_usage':false,'auth.allow-registration':false});
assert.ok(!('sentry:version-configured' in payload));
assert.ok(!('system.url-prefix' in payload));
for(const[key,value]of Object.entries(payload))options[key].value=value;
verifySetup(options,payload,base);
options['beacon.record_cpu_ram_usage'].value=true;
assert.throws(()=>verifySetup(options,payload,base));
options['system.url-prefix'].value='https://foreign.invalid';
assert.throws(()=>setupPayload(options,base,email));
console.log('SUPPORTED_SETUP_CONTRACT_PASS');
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        self.assertEqual(result.stdout.strip(), b'SUPPORTED_SETUP_CONTRACT_PASS')

    def test_navigation_diagnostics_keep_only_known_classes_and_counts(self):
        program = r"""
const assert=require('node:assert/strict');
const {failureDiagnostic,pathClass}=require('./tools/sentry/diagnostics.cjs');
assert.equal(pathClass('https://localhost:12345/organizations/private-canary/issues/'),'organization-issues');
assert.equal(pathClass('https://localhost:12345/organizations/private-canary/issues/123/'),'issue-detail');
assert.equal(pathClass('https://localhost:12345/organizations/private-canary/onboarding/'),'onboarding');
assert.equal(pathClass('https://localhost:12345/500/'),'error');
const state={originMatches:true,blockedNavigationCount:1,blockedResourceCount:2,pathClass:'organization-issues',apiRouteKind:'setup-options',apiStatus:200,resourceFailures:{script:3,'private-canary':8},networkFailures:{ERR_ABORTED:2,'private-canary':8}};
const diagnostic=failureDiagnostic('issues-title',{name:'TimeoutError',message:'private-canary'}, {name:1,adminEmail:1,urlPrefix:0,terms:0},200,state);
assert.ok(!JSON.stringify(diagnostic).includes('private-canary'));
console.log(JSON.stringify(diagnostic));
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        diagnostic = json.loads(result.stdout)
        self.assertTrue(diagnostic['originMatches']); self.assertEqual(diagnostic['blockedNavigationCount'], 1)
        self.assertEqual(diagnostic['resourceFailures']['script'], 3)
        self.assertEqual(diagnostic['networkFailures']['ERR_ABORTED'], 2)
        self.assertEqual(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + result.stdout), diagnostic)
        for field,value in (('originMatches','private-canary'),('blockedNavigationCount',True),('resourceFailures',{**diagnostic['resourceFailures'],'private-canary':1}),('networkFailures',{**diagnostic['networkFailures'],'ERR_ABORTED':-1})):
            self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC '+json.dumps({**diagnostic,field:value}).encode()))

    def test_closed_issue_feed_response_and_topology_diagnostics(self):
        program = r"""
const assert=require('node:assert/strict');
const {ownedApiKind,feedSummary,failureDiagnostic}=require('./tools/sentry/diagnostics.cjs');
const origin='https://localhost:12345';
assert.equal(ownedApiKind(origin+'/api/0/organizations/private-canary/issues/?query=private-canary',origin),'organization-issues');
assert.equal(ownedApiKind(origin+'/api/0/projects/private-canary/private-canary/issues/',origin),'project-issues');
assert.equal(ownedApiKind('https://foreign.invalid/api/0/organizations/x/issues/',origin),null);
assert.equal(ownedApiKind('https://private-canary@localhost:12345/api/0/organizations/x/issues/',origin),null);
assert.equal(ownedApiKind(origin+'/private-canary',origin),null);
const feed=feedSummary(Buffer.from(JSON.stringify([{title:'Synthetic dependency unavailable private-canary',id:'private-canary',secret:'private-canary'}])),200);
assert.deepEqual(feed,{seen:true,status:200,rowCount:1,bodyWithinLimit:true,containsSynthetic:true});
assert.equal(feedSummary(Buffer.alloc(65537),200).bodyWithinLimit,false);
assert.equal(feedSummary(Buffer.from('{}'),200).rowCount,-1);
const diagnostic=failureDiagnostic('issues-title',{name:'TimeoutError',message:'private-canary'}, {},200,{organizationFeed:feed,pageerrorCount:1,consoleErrorCount:2,jsErrorKinds:{TypeError:1,'private-canary':5},issueTopology:{lists:1,rows:1,selectableRows:1,syntheticType:1,syntheticValue:0,'private-canary':5},browserResponses:[{route:'organization-issues',status:200,count:2,url:'private-canary'},{route:'private-canary',status:500,count:1}]});
assert.ok(!JSON.stringify(diagnostic).includes('private-canary'));
assert.equal(diagnostic.browserResponses.length,1);
console.log(JSON.stringify(diagnostic));
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        diagnostic = json.loads(result.stdout)
        self.assertEqual(diagnostic['organizationFeed']['rowCount'], 1)
        self.assertTrue(diagnostic['organizationFeed']['containsSynthetic'])
        self.assertEqual(diagnostic['jsErrorKinds']['TypeError'], 1)
        self.assertEqual(diagnostic['issueTopology']['syntheticValue'], 0)
        self.assertEqual(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + result.stdout), diagnostic)
        changes = [('pageerrorCount',True),('consoleErrorCount',-1),('jsErrorKinds',{**diagnostic['jsErrorKinds'],'private-canary':1}),('browserResponses',[{'route':'private-canary','status':200,'count':1}]),('issueTopology',{**diagnostic['issueTopology'],'url':'private-canary'}),('organizationFeed',{**diagnostic['organizationFeed'],'containsSynthetic':'private-canary'})]
        for field,value in changes:
            self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC '+json.dumps({**diagnostic,field:value}).encode()))
        self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC '+json.dumps({**diagnostic,'browserResponses':diagnostic['browserResponses']*4}).encode()))

    def test_route_separated_feed_records_and_bootstrap_project_projection(self):
        program = r"""
const assert=require('node:assert/strict');
const {feedRecord,projectsBootstrap,queryProjection,failureDiagnostic}=require('./tools/sentry/diagnostics.cjs');
const expected={projectId:'42',projectSlug:'private-canary-project',organization:'private-canary-org',issueId:'19'};
const orgURL='https://localhost:12345/api/0/organizations/private-canary-org/issues/?project=42&query=environment%3Asynthetic-lab&statsPeriod=14d&sort=date&private-canary-key=private-canary';
const organization=feedRecord(Buffer.from(JSON.stringify([{id:'19',title:'Synthetic dependency unavailable',secret:'private-canary'}])),200,orgURL,expected);
const project=feedRecord(Buffer.from('[]'),200,'https://localhost:12345/api/0/projects/private-canary-org/private-canary-project/issues/?query=is%3Aunresolved',expected);
assert.equal(organization.projection.project,'expected');assert.equal(organization.projection.query,'exact-env');assert.equal(organization.projection.sort,'date');
assert.equal(organization.projection.unknownSearchKeyCount,1);
assert.equal(project.projection.pathnameProjectMatches,true);assert.equal(project.projection.query,'default-unresolved');
const bootstrap=projectsBootstrap(Buffer.from(JSON.stringify([{id:'42',hasAccess:true,name:'private-canary'}])),200,expected);
assert.equal(bootstrap.hasAccess,'granted');assert.equal(bootstrap.containsExpected,true);
assert.equal(projectsBootstrap(Buffer.from('[{"id":"42","hasAccess":false}]'),200,expected).hasAccess,'denied');
assert.equal(projectsBootstrap(Buffer.from('[{"id":"other"}]'),200,expected).containsExpected,false);
assert.equal(queryProjection('https://localhost/?project=-1&sort=recommended&environment=other',expected).project,'all');
assert.equal(queryProjection('https://localhost/?project=other',expected).project,'other');
assert.equal(queryProjection('https://localhost/?sort=recommended',expected).sort,'recommended');
assert.equal(queryProjection('https://localhost/api/0/projects/%ZZ/slug/issues/',expected).pathnameProjectMatches,false);
const diagnostic=failureDiagnostic('issues-title',{name:'TimeoutError'}, {},200,{organizationFeed:organization,projectFeed:project,projectsBootstrap:bootstrap,issueAttempt:2});
assert.equal(diagnostic.organizationFeed.rowCount,1);assert.equal(diagnostic.organizationFeed.containsKnownIssue,true);
assert.equal(diagnostic.projectFeed.rowCount,0);assert.equal(diagnostic.projectFeed.containsKnownIssue,false);
assert.ok(!JSON.stringify(diagnostic).includes('private-canary'));
console.log(JSON.stringify(diagnostic));
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        diagnostic = json.loads(result.stdout)
        self.assertEqual(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + result.stdout), diagnostic)
        self.assertEqual(diagnostic['issueAttempt'], 2)
        self.assertEqual(diagnostic['organizationFeed']['rowCount'], 1)
        self.assertEqual(diagnostic['projectFeed']['rowCount'], 0)
        for field,value in (('issueAttempt',3),('projectsBootstrap',{**diagnostic['projectsBootstrap'],'hasAccess':'private-canary'}),('organizationFeed',{**diagnostic['organizationFeed'],'projection':{**diagnostic['organizationFeed']['projection'],'query':'private-canary'}})):
            self.assertIsNone(runner.browser_diagnostic(b'SENTRY_BROWSER_DIAGNOSTIC ' + json.dumps({**diagnostic,field:value}).encode()))

    def test_exact_unit_disk_and_swap_gate(self):
        flags = {'avx', 'avx2', 'bmi1', 'bmi2', 'f16c', 'fma', 'movbe', 'xsave', 'sse4_1', 'sse4_2', 'popcnt', 'cx16', 'lahf_lm', 'abm'}
        measured = {'cpuCount': 4, 'memAvailableMiB': 9000}
        memory = {'MemTotal': 14000 * 1024, 'SwapTotal': 0}
        self.assertEqual(runner.resource_gate(measured, memory, flags, 36 * runner.GIB), 16 * runner.GIB)
        with self.assertRaises(RuntimeError): runner.resource_gate(measured, memory, flags, 36 * runner.GIB - 1)
        with self.assertRaises(RuntimeError): runner.resource_gate(measured, memory, flags - {'avx2'}, 40 * runner.GIB)
        with self.assertRaises(RuntimeError): runner.resource_gate({'cpuCount': 4, 'memAvailableMiB': 8023}, memory, flags, 40 * runner.GIB)

    def test_archive_rejects_mismatch_and_path_escape(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode='w:gz') as archive:
            member = tarfile.TarInfo('../outside'); member.size = 1; archive.addfile(member, io.BytesIO(b'x'))
        data = raw.getvalue()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError): runner.safe_archive(data, directory, '0' * 64)
            with self.assertRaises(tarfile.FilterError): runner.safe_archive(data, directory, hashlib.sha256(data).hexdigest())

    def test_sdk_event_allowlist_removes_canaries(self):
        program = """
const clean=require('./tools/sentry/privacy.cjs');
const result=clean({event_id:'a'.repeat(32),timestamp:100,request:{url:'private-canary'},user:{email:'private-canary'},extra:{token:'private-canary'},exception:{values:[{type:'private-canary',value:'private-canary',stacktrace:{frames:[{filename:'private-canary',abs_path:'private-canary',function:'private-canary',lineno:2,vars:{secret:'private-canary'}}]}}]}});
if(JSON.stringify(result).includes('private-canary'))throw Error('private event field retained');
console.log(JSON.stringify(result));
"""
        result = subprocess.run(['node', '-e', program], cwd=ROOT, capture_output=True, check=True)
        event = json.loads(result.stdout)
        self.assertEqual(event['exception']['values'][0]['type'], 'SyntheticDependencyError')
        self.assertEqual(event['exception']['values'][0]['stacktrace']['frames'][0]['filename'], 'synthetic-worker.cjs')

    def test_browser_sdk_failure_still_closes_browser_server(self):
        # Execute capture entry-point against API-shaped fakes, not Chromium.
        # This also catches accidental shadowing of process.argv before launch.
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'config.json'
            config.write_text(json.dumps({'base': 'https://localhost:12345', 'owner': 'sentry-' + 'a' * 32, 'runtime': directory}))
            marker = Path(directory) / 'server-closed'
            program = r"""
const fs=require('node:fs'),Module=require('node:module');
const original=Module._load;
const config=process.argv[1],marker=process.argv[2];
Module._load=function(name,...args){
 if(name==='@sentry/node')return {close:async()=>{throw Error('SDK close failure')}};
 if(name==='playwright')return {chromium:{launchServer:async()=>({process:()=>process,wsEndpoint:()=>'',close:async()=>fs.writeFileSync(marker,'closed'),kill:async()=>{throw Error('unexpected kill')}}),connect:async()=>({newContext:async()=>{throw Error('fixture context failure')},close:async()=>{}})}};
 return original.call(this,name,...args);
};
process.argv=['node','capture.cjs',config,'.'];
require('./tools/sentry/capture.cjs');
"""
            result = subprocess.run(['node', '-e', program, str(config), str(marker)], cwd=ROOT, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(marker.read_text(), 'closed')
            self.assertNotIn(b'fixture context failure', result.stderr)
            self.assertEqual(result.stderr.splitlines()[0], b'SENTRY_BROWSER_FAILED context')
            self.assertEqual(runner.browser_diagnostic(result.stderr)['stage'], 'context')

    def test_bad_docker_metadata_does_not_skip_private_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = runner.Rehearsal.__new__(runner.Rehearsal)
            lab.private = Path(directory) / 'private'; lab.private.mkdir()
            (lab.private / 'secret').write_text('private fixture')
            lab.owner = 'sentry-' + 'b' * 32; lab.project = 'incident-fixture'
            lab.stack = None; lab.swap = None; lab.owns_daemon = True
            lab.volumes = {'owned-fixture'}; lab.env = {}; lab.log = mock.Mock()
            lab.cleanup_browsers = lambda: True
            calls = []
            def command(args, **kwargs):
                calls.append(args)
                data = b'not-json' if args[:3] == ['docker', 'volume', 'inspect'] else b''
                return subprocess.CompletedProcess(args, 0, data, b'')
            lab.command = command
            with self.assertRaises(RuntimeError): lab.cleanup()
            self.assertFalse(lab.private.exists())
            for call in calls:
                if call[:3] == ['docker', 'ps', '-aq'] and '--filter' in call:
                    self.assertIn('label=com.docker.compose.project=incident-fixture', call)
            self.assertIn(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=incident-fixture'], calls)
            self.assertFalse(any(call[:3] == ['docker', 'volume', 'rm'] for call in calls))

    def test_unexpected_cleanup_failure_still_disables_owned_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = runner.Rehearsal.__new__(runner.Rehearsal)
            lab.private = Path(directory) / 'private'; lab.private.mkdir()
            lab.swap = lab.private / 'owned.swap'; lab.swap.touch()
            (lab.private / 'secret').write_text('private fixture')
            lab.log = mock.Mock(); lab.env = {}
            lab._cleanup = mock.Mock(side_effect=RuntimeError('unexpected inventory failure'))
            active = [True]
            original = Path.read_text
            def read(path, *args, **kwargs):
                return str(lab.swap) if str(path) == '/proc/swaps' and active[0] else ('' if str(path) == '/proc/swaps' else original(path, *args, **kwargs))
            def swapoff(args, **kwargs):
                self.assertEqual(args, ['sudo', 'swapoff', str(lab.swap)])
                active[0] = False
            with mock.patch.object(Path, 'read_text', read), mock.patch.object(runner.subprocess, 'run', side_effect=swapoff):
                with self.assertRaises(RuntimeError): lab.cleanup()
            self.assertFalse(active[0]); self.assertFalse(lab.private.exists())

    def test_browser_orphan_children_and_zombies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); proc = root / 'proc'; proc.mkdir()
            lab = runner.Rehearsal.__new__(runner.Rehearsal)
            lab.private = root / 'private'; lab.private.mkdir(); lab.owner = 'sentry-' + 'c' * 32
            (lab.private / 'browser-process.json').write_text(json.dumps({'pid': 500001, 'starttime': '123', 'owner': lab.owner}))
            child = proc / '500002'; child.mkdir()
            def stat(state): return '500002 (chrome child) ' + ' '.join([state, '1', '500001'] + ['0'] * 16 + ['124'])
            (child / 'stat').write_text(stat('S'))
            (child / 'cmdline').write_bytes(b'chrome\0--user-data-dir=' + str(lab.private / 'tmp' / 'owned-profile').encode() + b'\0')
            calls = []
            def terminate(group, sig):
                calls.append((group, sig)); (child / 'stat').write_text(stat('Z'))
            with mock.patch.object(runner.os, 'killpg', side_effect=terminate):
                self.assertTrue(lab.cleanup_browsers(proc))
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], 500001)
                # A dead leader and zombie-only child group are already absent.
                self.assertTrue(lab.cleanup_browsers(proc)); self.assertEqual(len(calls), 1)

    def test_browser_launch_gap_marker_fallback_rejects_foreign_group(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); proc = root / 'proc'; proc.mkdir()
            lab = runner.Rehearsal.__new__(runner.Rehearsal)
            lab.private = root / 'private'; lab.private.mkdir(); lab.owner = 'sentry-' + 'd' * 32
            child = proc / '500003'; child.mkdir()
            (child / 'stat').write_text('500003 (chrome) ' + ' '.join(['S', '1', '500003'] + ['0'] * 16 + ['125']))
            (child / 'cmdline').write_bytes(b'chrome\0--class=portfolio-' + lab.owner.encode() + b'\0')
            def terminate(group, sig): (child / 'stat').unlink()
            with mock.patch.object(runner.os, 'killpg', side_effect=terminate) as kill:
                self.assertTrue(lab.cleanup_browsers(proc)); kill.assert_called_once()
            # A stale record must not authorize killing a foreign reused PGID.
            (lab.private / 'browser-process.json').write_text(json.dumps({'pid': 500004, 'starttime': '123', 'owner': lab.owner}))
            foreign = proc / '500005'; foreign.mkdir()
            (foreign / 'stat').write_text('500005 (chrome) ' + ' '.join(['S', '1', '500004'] + ['0'] * 16 + ['126']))
            (foreign / 'cmdline').write_bytes(b'chrome\0--user-data-dir=/foreign/profile\0')
            with mock.patch.object(runner.os, 'killpg') as kill:
                with self.assertRaises(RuntimeError): lab.cleanup_browsers(proc)
                kill.assert_not_called()


if __name__ == '__main__': unittest.main()
