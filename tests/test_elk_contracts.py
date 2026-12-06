"""Offline failure/ownership/privacy contracts; actual ingestion is hosted proof."""
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('elk_runner', ROOT/'tools/elk/run.py')
elk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elk)


class ElkPrivacyContracts(unittest.TestCase):
    canaries = ['PRIVATE_CANARY_'+str(i) for i in range(7)]

    def documents(self, phase):
        # What the backend must actually return, not a local replacement for the
        # Logstash filter. The hosted scenario tests these against real _source.
        return [{
            '@timestamp':'2026-12-06T12:00:00Z', 'event_id':e['event_id'], 'phase':phase,
            'route':'/api/checkout','status':e['status'],'duration_ms':e['duration_ms'],'synthetic':True,
            'message':'synthetic dependency unavailable' if e['status']==503 else 'synthetic request completed',
        } for e in elk.synthetic_events(phase,self.canaries)]

    def test_synthetic_incident_and_recovery_contract(self):
        for phase, errors in elk.PHASES:
            with self.subTest(phase=phase):
                inputs = elk.synthetic_events(phase,self.canaries)
                self.assertEqual(len(inputs),40)
                self.assertEqual(len({e['event_id'] for e in inputs}),40)
                for canary in self.canaries:
                    self.assertIn(canary,json.dumps(inputs))
                self.assertEqual(elk.check_documents(self.documents(phase),phase,self.canaries),errors)

    def test_real_backend_checker_rejects_leaks_and_incorrect_counts(self):
        mutations = [
            lambda d: d.pop(),
            lambda d: d.append(deepcopy(d[0])),
            lambda d: d[0].update(headers={'authorization':'Bearer '+self.canaries[2]}),
            lambda d: d[0].update(message=self.canaries[1]),
            lambda d: d[0].update(route='/api/checkout?secret='+self.canaries[0]),
            lambda d: d[0].update(phase='wrong'),
            lambda d: d[0].update(status=503),
            lambda d: d[0].update(duration_ms=1234),
            lambda d: d[0].update(event_id=d[1]['event_id']),
            lambda d: d[0].update(synthetic=False),
        ]
        for mutate in mutations:
            docs=self.documents('baseline');mutate(docs)
            with self.subTest(mutation=mutate),self.assertRaises(RuntimeError):
                elk.check_documents(docs,'baseline',self.canaries)

    def test_kibana_preboot_plaintext503_retries_without_false_success(self):
        lab=object.__new__(elk.Lab);lab.kibana='https://127.0.0.1:5601'
        for response, expected in [(None,False),({},False),({'status':{'overall':{'level':'unavailable'}}},False),
                                   ({'status':{'overall':{'level':'available'}}},True)]:
            with self.subTest(response=response):
                lab.request=lambda *args,**kwargs:response
                self.assertEqual(lab.kibana_ready(),expected)

    def test_real_ES_TLS_config_is_readonly_mounted_beneath_config_entitlement(self):
        # Exercise the actual generated config and Docker argument builder up to
        # the service launch, rather than restating a separate settings fixture.
        class StopBeforeDocker(Exception): pass
        with tempfile.TemporaryDirectory() as temporary:
            lab=object.__new__(elk.Lab);lab.private=Path(temporary)
            (lab.private/'es').mkdir(mode=0o700)
            lab.passwords={'elastic':'synthetic-fixture-only'}
            recorded=[]
            def start(*args):
                recorded.extend(args)
                raise StopBeforeDocker()
            lab.start=start
            with self.assertRaises(StopBeforeDocker):lab.setup_elasticsearch()
            config=dict(line.split(': ',1) for line in (lab.private/'es/elasticsearch.yml').read_text().splitlines())
            for protocol in ['http','transport']:
                prefix='xpack.security.'+protocol+'.ssl.'
                self.assertEqual(config[prefix+'key'],'lab/tls.key')
                self.assertEqual(config[prefix+'certificate'],'lab/tls.crt')
                self.assertEqual(json.loads(config[prefix+'certificate_authorities']),['lab/ca.crt'])
                for name in ['key','certificate','certificate_authorities']:
                    self.assertNotIn('/run/lab',config[prefix+name])
            self.assertIn('type=bind,source='+str(lab.private/'es')+',target=/usr/share/elasticsearch/config/lab,readonly',recorded[-1])
            self.assertIn('ELASTIC_PASSWORD_FILE=/run/lab/bootstrap-password',recorded[-1])

    def test_private_file_permissions_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'credential'
            elk.private_file(path,'synthetic')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            with self.assertRaises(FileExistsError):elk.private_file(path,'replacement')
            target=Path(temporary)/'target';target.write_text('owned by someone else')
            link=Path(temporary)/'link';link.symlink_to(target)
            with self.assertRaises(FileExistsError):elk.private_file(link,'replacement')
            self.assertEqual(target.read_text(),'owned by someone else')


class ElkDiagnosticContracts(unittest.TestCase):
    def test_only_owned_capture_and_exact_closed_markers_are_public(self):
        marker=b'ELK_CAPTURE_FAILURE stage=browser-launch kind=missing-browser'
        self.assertEqual(elk.capture_diagnostic(['node','tools/elk/capture.cjs','private-config','private-identity'], marker),
                         {'stage':'browser-launch','kind':'missing-browser'})
        for command, output in [
            (['docker','logs'],marker),
            (['node','another-script.cjs'],marker),
            (['node','tools/elk/capture.cjs'],marker+b' PRIVATE_CANARY'),
            (['node','tools/elk/capture.cjs'],b'ELK_CAPTURE_FAILURE stage=PRIVATE_CANARY kind=error'),
            (['node','tools/elk/capture.cjs'],b'ELK_CAPTURE_FAILURE stage=browser-launch kind=private-secret'),
        ]:
            with self.subTest(command=command,output=output):
                self.assertIsNone(elk.capture_diagnostic(command,output))

    def test_actual_node_classifier_never_emits_private_error_content(self):
        script = """
const {failureMarker} = require('./tools/elk/diagnostics.cjs');
const privateText = 'PRIVATE_CANARY_DO_NOT_PUBLISH';
const examples = [
  new Error("Executable doesn't exist at /private/"+privateText),
  new Error('net::ERR_CERT_AUTHORITY_INVALID '+privateText),
  Object.assign(new Error(privateText), {name:'TimeoutError'}),
  Object.assign(new Error(privateText), {name:privateText}),
];
console.log(JSON.stringify(examples.map(error => failureMarker('browser-launch',error))));
console.log(failureMarker(privateText,new Error(privateText)));
"""
        result=subprocess.run(['node','-e',script],cwd=ROOT,text=True,capture_output=True,check=True)
        self.assertNotIn('PRIVATE_CANARY',result.stdout+result.stderr)
        markers=json.loads(result.stdout.splitlines()[0])
        self.assertEqual(markers,[
            'ELK_CAPTURE_FAILURE stage=browser-launch kind=missing-browser',
            'ELK_CAPTURE_FAILURE stage=browser-launch kind=certificate-trust',
            'ELK_CAPTURE_FAILURE stage=browser-launch kind=timeout',
            'ELK_CAPTURE_FAILURE stage=browser-launch kind=error',
        ])
        self.assertEqual(result.stdout.splitlines()[1], 'ELK_CAPTURE_FAILURE stage=configuration kind=error')


class ElkCleanupContracts(unittest.TestCase):
    def lab(self, temporary):
        lab=object.__new__(elk.Lab)
        lab.name='elk-0123456789ab';lab.stage='test';lab.private=Path(temporary)/'private';lab.private.mkdir(mode=0o700)
        (lab.private/'credential').write_text('PRIVATE_CANARY')
        lab.log=io.BytesIO();lab.introduced_images=[]
        lab.cleanup_browsers=lambda:True
        return lab

    def test_container_query_failure_does_not_skip_private_or_other_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            lab=self.lab(temporary);commands=[]
            def docker(*args,**kwargs):
                commands.append(args)
                if args[:2]==('ps','-a'):raise subprocess.TimeoutExpired('docker',120)
                return subprocess.CompletedProcess(args,0,b'',b'')
            lab.docker=docker
            result=lab.cleanup()
            self.assertFalse(result['containersAbsent'])
            self.assertTrue(result['privateRuntimeRemoved'])
            self.assertTrue(result['networkAbsent'])
            self.assertTrue(result['volumesAbsent'])
            self.assertTrue(any(c[:2]==('network','ls') for c in commands))
            self.assertTrue(any(c[:2]==('volume','ls') for c in commands))
            self.assertFalse(lab.private.exists())

    def test_foreign_label_never_deleted_and_other_cleanup_continues(self):
        with tempfile.TemporaryDirectory() as temporary:
            lab=self.lab(temporary);commands=[]
            def docker(*args,**kwargs):
                commands.append(args)
                raw=b''
                if args[:2]==('ps','-a'):raw=b'foreign\n'
                elif args[:2]==('container','inspect'):raw=json.dumps([{'Config':{'Labels':{elk.LABEL:'another-owner'}}}]).encode()
                return subprocess.CompletedProcess(args,0,raw,b'')
            lab.docker=docker
            result=lab.cleanup()
            self.assertFalse(result['containersAbsent'])
            self.assertTrue(result['privateRuntimeRemoved'])
            self.assertFalse(any(c[:1]==('rm',) for c in commands))

    def test_log_close_failure_still_removes_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            lab=self.lab(temporary)
            class BrokenLog:
                def close(self): raise OSError('synthetic disk failure')
            lab.log=BrokenLog()
            lab.docker=lambda *args,**kwargs:subprocess.CompletedProcess(args,0,b'',b'')
            result=lab.cleanup()
            self.assertTrue(result['privateRuntimeRemoved'])
            self.assertFalse(result['containersAbsent'])

    def test_failed_image_probe_never_assumes_new_image_ownership(self):
        lab=object.__new__(elk.Lab)
        lab.stage='test';lab.lock={'images':{'elasticsearch':'docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:'+'1'*64}}
        lab.introduced_images=[]
        lab.docker=lambda *args,**kwargs:subprocess.CompletedProcess(args,1,b'',b'Cannot connect to Docker daemon')
        with self.assertRaisesRegex(RuntimeError,'Image ownership probe failed'):
            lab.prepare()
        self.assertEqual(lab.introduced_images,[])

    def test_only_new_exact_image_refs_removed_without_force(self):
        with tempfile.TemporaryDirectory() as temporary:
            lab=self.lab(temporary);commands=[]
            image='docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:'+'1'*64
            lab.introduced_images=[image]
            def docker(*args,**kwargs):
                commands.append(args)
                return subprocess.CompletedProcess(args,0,b'',b'')
            lab.docker=docker;result=lab.cleanup()
            self.assertTrue(result['imagesAbsent'])
            self.assertIn(('image','rm',image),commands)
            self.assertFalse(any('prune' in c or '--force' in c for c in commands))


if __name__=='__main__':unittest.main()
