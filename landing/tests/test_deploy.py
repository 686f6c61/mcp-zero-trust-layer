"""Exercise deployment guards without contacting the private relay or a public site."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location('landing_deploy', Path(__file__).resolve().parents[1] / 'deploy.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class DeployTests(unittest.TestCase):
    def run_deploy(self, status='finished', revision=None, enabled=True):
        commit = 'a' * 40
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'landing').mkdir()
            (root/'landing/release.json').write_text(json.dumps({'site_url':'https://site.example'}))
            for lang in ['es', 'en']:
                (root/'dist'/lang).mkdir(parents=True)
                (root/'dist'/lang/'index.html').write_bytes(b'expected-html')
            responses = [{'ok': True, 'application_matches': True, 'enabled': enabled},
                         {'commit': commit, 'deployment_uuid': 'deployment1'},
                         {'status': status, 'commit': revision or commit}]
            with patch.dict('os.environ', {'MCPZT_RELAY_URL':'http://private.example.ts.net:9444', 'GITHUB_SHA':commit}, clear=True), patch.object(deploy, '__file__', str(root/'landing/deploy.py')), patch.object(deploy.subprocess,'check_output',return_value=commit+'\n'), patch.object(deploy,'RelayClient') as client, patch.object(deploy,'fetch_public_html',return_value=(b'expected-html','',200)) as public:
                relay = client.return_value
                relay.side_effect = responses
                if not enabled:
                    with self.assertRaises(RuntimeError): deploy.main()
                    self.assertEqual(relay.call_count, 1)
                    public.assert_not_called()
                elif status == 'failed' or revision:
                    with self.assertRaises(RuntimeError): deploy.main()
                    public.assert_not_called()
                else:
                    deploy.main()
                    self.assertEqual(relay.call_args_list[1].args, ('/deploy','POST',{'commit':commit}))
                    self.assertEqual(public.call_count,2)
                    self.assertEqual([c.args[0] for c in public.call_args_list], ['https://site.example/es/','https://site.example/en/'])

    def test_deploys_only_exact_commit_and_compares_public_bytes(self): self.run_deploy()
    def test_disabled_relay_never_mutates(self): self.run_deploy(enabled=False)
    def test_failed_deployment_never_reports_public_success(self): self.run_deploy(status='failed')
    def test_finished_wrong_commit_is_rejected(self): self.run_deploy(revision='b'*40)

    def test_private_relay_origin_required(self):
        for url in ('https://panel.example','http://external.example:9444','http://private.example.ts.net:8000','http://user@private.example.ts.net:9444','http://private.example.ts.net:9444/path'):
            with self.subTest(url=url), self.assertRaises(RuntimeError): deploy.RelayClient(url)

    def test_transient_read_connection_failure_is_retried(self):
        with patch.object(deploy, 'build_opener') as opener, patch.object(deploy.time,'sleep'):
            request=opener.return_value.open
            request.side_effect=[deploy.URLError('timed out'), io.BytesIO(b'{"status":"finished"}')]
            client=deploy.RelayClient('http://private.example.ts.net:9444',identity=lambda:'synthetic-jwt')
            self.assertEqual(client('/deployments/test'), {'status':'finished'})
            self.assertEqual(request.call_count,2)

    def test_uncertain_mutation_is_never_repeated(self):
        with patch.object(deploy,'build_opener') as opener, patch.object(deploy.time,'sleep') as sleep:
            request=opener.return_value.open
            request.side_effect=deploy.URLError('timed out')
            client=deploy.RelayClient('http://private.example.ts.net:9444',identity=lambda:'synthetic-jwt')
            with self.assertRaisesRegex(RuntimeError,'connection failed'): client('/deploy','POST',{})
            self.assertEqual(request.call_count,1)
            sleep.assert_not_called()

    def test_authorization_and_redirect_fail_closed(self):
        for code in (302, 401, 403):
            with self.subTest(code=code), patch.object(deploy,'build_opener') as opener, patch.object(deploy.time,'sleep') as sleep:
                request=opener.return_value.open
                request.side_effect=deploy.HTTPError('http://private.example.ts.net:9444/preflight',code,'denied',{'Location':'https://other.example'},io.BytesIO(b''))
                client=deploy.RelayClient('http://private.example.ts.net:9444',identity=lambda:'synthetic-jwt')
                with self.assertRaisesRegex(RuntimeError,f'HTTP {code}') as failure: client('/preflight')
                self.assertNotIn('synthetic',str(failure.exception))
                self.assertEqual(request.call_count,1)
                sleep.assert_not_called()
                self.assertEqual(dict(request.call_args.args[0].header_items())['Authorization'],'Bearer synthetic-jwt')
                self.assertIsInstance(opener.call_args.args[0],deploy.NoRedirect)

    def test_redirect_handler_rejects_all_locations(self):
        handler=deploy.NoRedirect()
        for code in (301,302,303,307,308):
            self.assertIsNone(handler.redirect_request(None,None,code,'redirect',{},'https://other.example'))

    def test_public_html_is_exact_except_recognized_edge_injection(self):
        expected=b'<html><body>correct</body></html>'
        ray='a6e08c51d892cc43'
        injection=deploy.CF_JSD_TEMPLATE.replace(b'__RAY__',ray.encode()).replace(b'__TIME__',b'MTc5Nzk1NzQxNA==')
        actual=expected.replace(b'</body>',injection+b'</body>')
        self.assertTrue(deploy.matches_public_html(expected,expected))
        self.assertTrue(deploy.matches_public_html(expected,actual,ray+'-MAD'))
        for modified, header in [(actual,'wrong'),(actual.replace(b'correct',b'stale'),ray),(actual.replace(b'createElement',b'unsafeElement'),ray),(actual.replace(b'MTc5Nzk1NzQxNA==',b'YWJjZGVmZ2hpaw=='),ray),(actual.replace(b'</body>',injection+b'</body>'),ray),(expected.replace(b'</body>',b'<script>evil()</script></body>'),ray)]:
            with self.subTest(header=header): self.assertFalse(deploy.matches_public_html(expected,modified,header))

    def test_public_fetch_identifies_monitor_and_never_forwards_auth(self):
        with patch.object(deploy,'build_opener') as opener:
            response=io.BytesIO(b'public-html');response.status=200;response.headers={'CF-Ray':'synthetic-ray'}
            opener.return_value.open.return_value=response
            actual,ray,status=deploy.fetch_public_html('https://site.example/es/')
            self.assertEqual((actual,ray,status),(b'public-html','synthetic-ray',200))
            headers=dict(opener.return_value.open.call_args.args[0].header_items())
            self.assertEqual(headers['User-agent'],'MCPZT-Landing-Deployment-Check/1.0')
            self.assertEqual(headers['Accept'],'text/html')
            self.assertNotIn('Authorization',headers)
            self.assertIsInstance(opener.call_args.args[0],deploy.NoRedirect)

    def test_public_fetch_blocked_response_not_treated_as_content(self):
        for status in (302,403,503):
            with self.subTest(status=status),patch.object(deploy,'build_opener') as opener:
                opener.return_value.open.side_effect=deploy.HTTPError('https://site.example/es/',status,'denied',{},io.BytesIO(b'body'))
                self.assertEqual(deploy.fetch_public_html('https://site.example/es/'),(None,'',status))

    def test_public_verification_still_fails_403_or_stale_html(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'landing').mkdir();(root/'landing/release.json').write_text(json.dumps({'site_url':'https://site.example'}));(root/'dist/es').mkdir(parents=True);(root/'dist/es/index.html').write_bytes(b'expected')
            for response in ((None,'',403),(b'stale','',200)):
                with self.subTest(response=response),patch.object(deploy,'__file__',str(root/'landing/deploy.py')),patch.object(deploy,'fetch_public_html',return_value=response) as fetch,patch.object(deploy.time,'sleep'):
                    with self.assertRaisesRegex(RuntimeError,'does not match the tested build'):deploy.verify_public_pages()
                    self.assertEqual(fetch.call_count,12)

    def test_exact_pinned_beacon_with_jsd_and_no_other_content(self):
        import hashlib
        expected=b'<html><body>correct</body></html>'
        ray='a6e08c51d892cc43'
        jsd=deploy.CF_JSD_TEMPLATE.replace(b'__RAY__',ray.encode()).replace(b'__TIME__',b'MTc5Nzk1NzQxNA==')
        # Synthetic independent fixture; real public beacon is pinned by whole-byte digest.
        beacon=b'<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js/example" data-cf-beacon="synthetic-public-site-id"></script>\n'
        def injected(extra):return expected.replace(b'</body>',extra+b'</body>')
        with patch.object(deploy,'CF_BEACON_LENGTH',len(beacon)),patch.object(deploy,'CF_BEACON_SHA256',hashlib.sha256(beacon).hexdigest()):
            self.assertTrue(deploy.matches_public_html(expected,injected(beacon+jsd),ray+'-EWR'))
            self.assertTrue(deploy.matches_public_html(expected,injected(beacon),ray))
            for extra in (beacon.replace(b'example',b'changed')+jsd,beacon.replace(b'synthetic-public-site-id',b'forgedxx-public-site-id')+jsd,beacon+beacon+jsd,beacon+jsd+b'<script>evil()</script>',jsd+beacon):
                self.assertFalse(deploy.matches_public_html(expected,injected(extra),ray))
            self.assertFalse(deploy.matches_public_html(expected,injected(beacon+jsd).replace(b'correct',b'tampered'),ray))
            self.assertFalse(deploy.matches_public_html(expected,injected(beacon+jsd),'wrong-ray'))
