"""Exercise deployment guards without contacting Coolify or a public site."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('landing_deploy',Path(__file__).resolve().parents[1]/'deploy.py')
deploy=importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)

def public_response():
    body=io.BytesIO(b'expected-html')
    body.headers={}
    return body

class DeployTests(unittest.TestCase):
    def setUp(self):
        access=patch.dict('os.environ',{'CF_ACCESS_CLIENT_ID':'synthetic-id','CF_ACCESS_CLIENT_SECRET':'synthetic-access-secret'},clear=True)
        access.start()
        self.addCleanup(access.stop)
    def run_deploy(self,branch='landing',status='finished',revision=None):
        commit='a'*40
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'landing').mkdir()
            (root/'landing/release.json').write_text(json.dumps({'site_url':'https://site.example'}))
            for lang in ['es','en']:
                (root/'dist'/lang).mkdir(parents=True)
                (root/'dist'/lang/'index.html').write_bytes(b'expected-html')
            responses=[{'git_branch':branch,'git_repository':'686f6c61/mcp-zero-trust-layer'}, {}, {'deployments':[{'deployment_uuid':'deployment1'}]}, {'status':status,'commit':revision or commit}]
            with patch.dict('os.environ',{'COOLIFY_URL':'https://panel.686f6c61.dev','COOLIFY_TOKEN':'synthetic-test-token','CF_ACCESS_CLIENT_ID':'synthetic-id','CF_ACCESS_CLIENT_SECRET':'synthetic-access-secret','COOLIFY_APP_UUID':'app1','GITHUB_SHA':commit},clear=True), patch.object(deploy,'__file__',str(root/'landing/deploy.py')), patch.object(deploy.subprocess,'check_output',return_value=commit+'\n'), patch.object(deploy,'api',side_effect=responses) as api, patch.object(deploy,'urlopen',side_effect=lambda *a,**k:public_response()) as public:
                if branch!='landing':
                    with self.assertRaises(AssertionError): deploy.main()
                    self.assertEqual(api.call_count,1)
                    public.assert_not_called()
                elif status=='failed':
                    with self.assertRaises(RuntimeError): deploy.main()
                    public.assert_not_called()
                elif revision:
                    with self.assertRaises(AssertionError): deploy.main()
                    public.assert_not_called()
                else:
                    deploy.main()
                    self.assertEqual(api.call_args_list[1].args[-1],{'git_commit_sha':commit,'is_auto_deploy_enabled':False})
                    self.assertEqual(public.call_count,2)
    def test_deploys_only_exact_commit_and_compares_public_bytes(self): self.run_deploy()
    def test_wrong_application_branch_is_not_mutated(self): self.run_deploy(branch='main')
    def test_failed_deployment_never_reports_public_success(self): self.run_deploy(status='failed')
    def test_finished_wrong_commit_is_rejected(self): self.run_deploy(revision='b'*40)

    def test_transient_read_connection_failure_is_retried(self):
        with patch.object(deploy, 'build_opener') as opener, patch.object(deploy.time, 'sleep'):
            request=opener.return_value.open
            request.side_effect=[deploy.URLError('timed out'), io.BytesIO(b'{"status":"finished"}')]
            self.assertEqual(deploy.api('https://coolify.example', 'synthetic', '/deployments/test'), {'status':'finished'})
            self.assertEqual(request.call_count, 2)

    def test_uncertain_mutation_is_never_repeated(self):
        for method in ['POST', 'PATCH']:
            with self.subTest(method=method), patch.object(deploy, 'build_opener') as opener, patch.object(deploy.time, 'sleep') as sleep:
                request=opener.return_value.open
                request.side_effect=deploy.URLError('timed out')
                with self.assertRaisesRegex(RuntimeError, 'connection failed'):
                    deploy.api('https://coolify.example', 'synthetic', '/deploy', method, {})
                self.assertEqual(request.call_count, 1)
                sleep.assert_not_called()

    def test_requires_both_access_credentials_before_network(self):
        for env in ({}, {'CF_ACCESS_CLIENT_ID':'synthetic-id'}, {'CF_ACCESS_CLIENT_SECRET':'synthetic-secret'}):
            with self.subTest(env=env), patch.dict('os.environ',env,clear=True), patch.object(deploy,'build_opener') as opener:
                with self.assertRaisesRegex(RuntimeError,'Missing Cloudflare Access service identity'):
                    deploy.api('https://panel.686f6c61.dev','synthetic','/applications/test')
                opener.assert_not_called()

    def test_protected_api_headers_and_denied_responses(self):
        for code, reason in [(302,'redirect refused'),(403,'authorization refused')]:
            with self.subTest(code=code), patch.object(deploy,'build_opener') as opener, patch.object(deploy.time,'sleep') as sleep:
                request=opener.return_value.open
                request.side_effect=deploy.HTTPError('https://panel.686f6c61.dev/api/v1/applications/test',code,'denied',{'Location':'https://other.example'},io.BytesIO(b''))
                with self.assertRaisesRegex(RuntimeError,reason) as failure:
                    deploy.api('https://panel.686f6c61.dev','synthetic-token','/applications/test')
                self.assertNotIn('synthetic',str(failure.exception))
                self.assertEqual(request.call_count,1)
                sleep.assert_not_called()
                headers=dict(request.call_args.args[0].header_items())
                self.assertEqual(headers['Cf-access-client-id'],'synthetic-id')
                self.assertEqual(headers['Cf-access-client-secret'],'synthetic-access-secret')
                self.assertEqual(headers['Authorization'],'Bearer synthetic-token')
                self.assertIsInstance(opener.call_args.args[0],deploy.NoRedirect)

    def test_redirect_handler_rejects_all_locations(self):
        handler=deploy.NoRedirect()
        for status in (301,302,303,307,308):
            for target in ('https://other.example','https://panel.686f6c61.dev/api/v1/other'):
                self.assertIsNone(handler.redirect_request(None,None,status,'redirect',{},target))

    def test_public_html_is_exact_except_recognized_edge_injection(self):
        expected=b'<html><body>correct</body></html>'
        ray='a6e08c51d892cc43'
        injection=deploy.CF_JSD_TEMPLATE.replace(b'__RAY__',ray.encode()).replace(b'__TIME__',b'MTc5Nzk1NzQxNA==')
        actual=expected.replace(b'</body>',injection+b'</body>')
        self.assertTrue(deploy.matches_public_html(expected,expected))
        self.assertTrue(deploy.matches_public_html(expected,actual,ray+'-MAD'))
        for modified, header in [(actual,'wrong'),(actual.replace(b'correct',b'stale'),ray),(actual.replace(b'createElement',b'unsafeElement'),ray),(actual.replace(b'MTc5Nzk1NzQxNA==',b'YWJjZGVmZ2hpaw=='),ray),(actual.replace(b'</body>',injection+b'</body>'),ray),(expected.replace(b'</body>',b'<script>evil()</script></body>'),ray)]:
            with self.subTest(header=header):
                self.assertFalse(deploy.matches_public_html(expected,modified,header))
