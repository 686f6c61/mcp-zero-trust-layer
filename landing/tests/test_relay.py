"""Synthetic signed JWTs and fake Coolify, never a real deployment."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

spec = importlib.util.spec_from_file_location('landing_relay', Path(__file__).resolve().parents[1] / 'relay.py')
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)

COMMIT = 'a' * 40
APP = 'app1'  # Actual UUIDs are strictly alphanumeric.


def claims():
    now = int(time.time())
    return {'iss':relay.ISSUER,'aud':relay.AUDIENCE,'sub':f'repo:{relay.REPOSITORY}:environment:{relay.ENVIRONMENT}',
            'repository':relay.REPOSITORY,'repository_id':relay.REPOSITORY_ID,'repository_owner_id':relay.OWNER_ID,
            'ref':relay.REF,'workflow_ref':relay.WORKFLOW,'event_name':'push','environment':relay.ENVIRONMENT,
            'sha':COMMIT,'run_id':'123','run_attempt':'1','iat':now,'nbf':now-1,'exp':now+120}


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.jwks = Mock()
        cls.jwks.get_signing_key_from_jwt.return_value = SimpleNamespace(key=cls.key.public_key())

    def token(self, data=None, key=None):
        return jwt.encode(data or claims(),key or self.key,algorithm='RS256',headers={'kid':'synthetic-jwk'})

    def test_valid_signed_workload_identity(self):
        self.assertEqual(relay.VerifyGitHub(self.jwks)(self.token())['sha'],COMMIT)

    def test_wrong_workflow_repository_ref_and_scope(self):
        for name,value in [('workflow_ref','another/workflow'),('repository','another/repo'),('repository_id','123'),('repository_owner_id','123'),('ref','refs/heads/main'),('event_name','pull_request'),('environment','staging'),('sub','repo:other/repo:pull_request'),('sha','evil')]:
            with self.subTest(name=name):
                data=claims();data[name]=value
                with self.assertRaises(relay.Refused) as exc: relay.VerifyGitHub(self.jwks)(self.token(data))
                self.assertEqual(exc.exception.status,403)

    def test_invalid_signature_expiry_audience_issuer(self):
        tokens=[self.token(key=self.other),self.token({**claims(),'exp':1}),self.token({**claims(),'aud':'wrong'}),self.token({**claims(),'iss':'https://other.example'}),jwt.encode(claims(),'synthetic-secret-not-a-real-key-1234',algorithm='HS256',headers={'kid':'fake'})]
        for token in tokens:
            with self.assertRaises(relay.Refused) as exc: relay.VerifyGitHub(self.jwks)(token)
            self.assertEqual(exc.exception.status,401)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.enabled=self.root/'enable'
        self.app={'uuid':APP,'git_branch':'landing','git_repository':relay.REPOSITORY,'settings':{'is_auto_deploy_enabled':True}}
        self.coolify=Mock(side_effect=self.fake)
        self.gate=Mock();self.head=Mock(return_value=COMMIT)
        self.relay=relay.Relay(self.coolify,APP,self.root,self.enabled,head=self.head,gate=self.gate)

    def fake(self,method,path,body=None):
        if method=='GET' and path=='/applications/'+APP: return self.app
        if method=='PATCH': return {}
        if method=='POST': return {'deployments':[{'deployment_uuid':'dep1'}]}
        return {'deployment_uuid':'dep1','commit':COMMIT,'status':'finished'}

    def test_preflight_read_only_and_disabled_deployment(self):
        self.assertFalse(self.relay.dispatch('GET','/preflight',None,claims())['enabled'])
        self.coolify.assert_called_once_with('GET','/applications/'+APP)
        self.coolify.reset_mock()
        with self.assertRaises(relay.Refused):self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        self.coolify.assert_not_called()

    def test_exact_commit_gate_then_patch_once_and_deploy_once(self):
        self.enabled.touch()
        self.assertEqual(self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims()),{'deployment_uuid':'dep1','commit':COMMIT})
        self.gate.assert_called_once();self.head.assert_called_once()
        self.assertEqual(self.coolify.call_args_list[1].args,('PATCH','/applications/'+APP,{'git_commit_sha':COMMIT,'is_auto_deploy_enabled':False}))
        self.assertEqual(self.coolify.call_args_list[2].args,('POST','/deploy',{'uuid':APP,'force':False}))
        self.assertEqual(self.relay.dispatch('GET','/deployments/dep1',None,claims()),{'status':'finished','commit':COMMIT})
        # Same commit workflow replay returns the same ID, never a second deploy.
        self.coolify.reset_mock();self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims());self.coolify.assert_not_called()

    def test_wrong_method_path_body_app_or_unknown_deployment(self):
        self.enabled.touch()
        for method,path,body in [('POST','/deploy',{'commit':COMMIT,'uuid':'other'}),('POST','/deploy',{'commit':'b'*40}),('POST','/api/v1/deploy',{'commit':COMMIT}),('PATCH','/deploy',{'commit':COMMIT}),('GET','/deployments/unknown',None),('GET','/applications/other',None),('GET','/preflight?secret=true',None)]:
            with self.subTest(method=method,path=path),self.assertRaises(relay.Refused): self.relay.dispatch(method,path,body,claims())
        self.coolify.assert_not_called()

    def test_stale_commit_or_failed_test_gate_never_mutates(self):
        self.enabled.touch();self.head.return_value='b'*40
        with self.assertRaises(relay.Refused):self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        self.coolify.assert_not_called()
        self.head.return_value=COMMIT;self.gate.side_effect=relay.Refused(409,'checks not green')
        with self.assertRaises(relay.Refused):self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        self.coolify.assert_not_called()

    def test_wrong_coolify_app_never_mutates(self):
        self.enabled.touch();self.app['uuid']='other'
        with self.assertRaises(relay.Refused):self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        self.coolify.assert_called_once_with('GET','/applications/'+APP)

    def test_uncertain_mutation_never_automatically_replayed(self):
        self.enabled.touch()
        def fail(method,path,body=None):
            if method=='POST':raise relay.Refused(502,'uncertain upstream')
            return self.fake(method,path,body)
        self.coolify.side_effect=fail
        with self.assertRaises(relay.Refused):self.relay.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        # Simulate fresh process with journal left on disk.
        restarted=relay.Relay(self.coolify,APP,self.root,self.enabled,head=self.head,gate=self.gate)
        self.coolify.reset_mock()
        with self.assertRaises(relay.Refused):restarted.dispatch('POST','/deploy',{'commit':COMMIT},claims())
        self.coolify.assert_not_called()

    def test_coolify_proxy_never_passes_other_app_or_arbitrary_fields(self):
        with patch.object(relay,'build_opener') as opener:
            api=relay.Coolify('synthetic-token',APP)
            for method,path,body in [('GET','/applications/other',None),('POST','/deploy',{'uuid':'other','force':False}),('PATCH','/applications/'+APP,{'git_commit_sha':COMMIT,'is_auto_deploy_enabled':False,'docker_compose_raw':'evil'}),('DELETE','/applications/'+APP,None),('GET','/servers',None)]:
                with self.subTest(method=method,path=path),self.assertRaises(relay.Refused):api(method,path,body)
            opener.return_value.open.assert_not_called()


class GitHubGateTests(unittest.TestCase):
    def run_gate(self, run=None, website='success', release='success'):
        valid_run={'head_sha':COMMIT,'head_branch':'landing','event':'push','run_attempt':1,'path':'.github/workflows/landing.yml'}
        jobs={'jobs':[{'name':'website','conclusion':website},{'name':'Deploy tested landing commit','steps':[{'name':'Require public package, release and documentation','conclusion':release}]}]}
        with patch.object(relay,'build_opener') as opener:
            opener.return_value.open.side_effect=[io.BytesIO(json.dumps(run or valid_run).encode()),io.BytesIO(json.dumps(jobs).encode())]
            relay.check_test_gate(claims())

    def test_exact_run_attempt_and_required_checks(self): self.run_gate()

    def test_wrong_run_or_check_failure(self):
        for run in ({'head_sha':'b'*40},{'head_sha':COMMIT,'head_branch':'main'},{'head_sha':COMMIT,'head_branch':'landing','event':'pull_request'}):
            with self.subTest(run=run),self.assertRaises(relay.Refused):self.run_gate(run)
        for website,release in [('failure','success'),('success','failure'),('success',None)]:
            with self.subTest(website=website,release=release),self.assertRaises(relay.Refused):self.run_gate(website=website,release=release)


class HTTPBoundaryTests(unittest.TestCase):
    def test_actual_listener_requires_jwt_and_blocks_wrong_paths(self):
        from threading import Thread
        from urllib.request import Request,urlopen
        from urllib.error import HTTPError
        server=relay.ThreadingHTTPServer(('127.0.0.1',0),relay.Handler)
        checker=Mock(return_value=claims());server.verify=checker
        server.relay=Mock();server.relay.dispatch.side_effect=lambda method,path,body,c: {'ok':True} if method=='GET' and path=='/preflight' else (_ for _ in ()).throw(relay.Refused(404,'wrong route'))
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        base=f'http://127.0.0.1:{server.server_port}'
        try:
            with self.assertRaises(HTTPError) as err:urlopen(base+'/preflight',timeout=2)
            self.assertEqual(err.exception.code,401);err.exception.close();checker.assert_not_called()
            with urlopen(Request(base+'/preflight',headers={'Authorization':'Bearer synthetic-jwt'}),timeout=2) as response:self.assertTrue(json.load(response)['ok'])
            with self.assertRaises(HTTPError) as err:urlopen(Request(base+'/api/v1/applications/other',headers={'Authorization':'Bearer synthetic-jwt'}),timeout=2)
            self.assertEqual(err.exception.code,404);err.exception.close()
            with self.assertRaises(HTTPError) as err:urlopen(Request(base+'/preflight?secret=true',headers={'Authorization':'Bearer synthetic-jwt'}),timeout=2)
            self.assertEqual(err.exception.code,400);err.exception.close()
        finally:
            server.shutdown();server.server_close();thread.join()
