"""Deploy the CI-tested landing commit through Coolify and verify public bytes."""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    """Never forward GitHub identity credentials to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# The Cloudflare edge can inject a script into HTML responses, even with no-cache.
# Accept only the observed JavaScript Detections template with the current CF-Ray
# and a base64-encoded numeric timestamp; any other modification still fails.
CF_JSD_TEMPLATE = (
    b'<script>(function(){function c(){var b=a.contentDocument||(a.contentWindow&&a.contentWin'
    b'dow.document);if(b){var d=b.createElement(\'script\');d.innerHTML="window.__CF$cv$params={'
    b"r:'__RAY__',t:'__TIME__'};var l=window.parent.location,o;try{o=new URL(l.origin).origin}"
    b"catch(e){try{o=new URL(new URL(l.href).origin).origin}catch(e){o=''}}var u='/cdn-cgi/cha"
    b"llenge-platform/scripts/jsd/main.js?ray=__RAY__',a=document.createElement('script');a.sr"
    b'c=o?new URL(u,o).href:u;document.getElementsByTagName(\'head\')[0].appendChild(a);";b.getE'
    b"lementsByTagName('head')[0].appendChild(d)}}if(document.body){var a=document.createEleme"
    b"nt('iframe');a.height=1;a.width=1;a.style.position='absolute';a.style.top=0;a.style.left"
    b"=0;a.style.border='none';a.style.visibility='hidden';document.body.appendChild(a);if('lo"
    b"ading'!==document.readyState)c();else if(window.addEventListener)document.addEventListen"
    b"er('DOMContentLoaded',c);else{var e=document.onreadystatechange||function(){};document.o"
    b"nreadystatechange=function(b){e(b);'loading'!==document.readyState&&(document.onreadysta"
    b'techange=e,c())}}}})();</script>'
)


# Cloudflare Web Analytics may additionally inject one fixed beacon snippet
# before JSD in some regions. Pin its complete observed bytes by hash and length
# (including the public site identifier and SRI), never accept an arbitrary token,
# script URL, integrity attribute, extra script, or transformed page content.
CF_BEACON_LENGTH = 367
CF_BEACON_SHA256 = '597f6d42f8a1b735f2dbc43b2f7f8d413e30553b76b07110e2f5b036d1debd81'


def matches_public_html(expected, actual, cf_ray=''):
    if actual == expected:
        return True
    ray_text = cf_ray.split('-', 1)[0]
    if not re.fullmatch(r'[a-f0-9]{16}', ray_text) or expected.count(b'</body>') != 1:
        return False
    before, after = expected.split(b'</body>')
    suffix = b'</body>' + after
    if not actual.startswith(before) or not actual.endswith(suffix):
        return False
    delta = actual[len(before):-len(suffix)]
    if hashlib.sha256(delta[:CF_BEACON_LENGTH]).hexdigest() == CF_BEACON_SHA256:
        delta = delta[CF_BEACON_LENGTH:]
        if not delta:
            return True
    ray = ray_text.encode('ascii')
    template = re.escape(CF_JSD_TEMPLATE.replace(b'__RAY__', ray))
    template = template.replace(re.escape(b'__TIME__'), rb'([A-Za-z0-9+/]{12,24}={0,2})')
    match = re.fullmatch(template, delta)
    if not match:
        return False
    try:
        timestamp = base64.b64decode(match[1], validate=True)
    except binascii.Error:
        return False
    return re.fullmatch(rb'[0-9]{10}', timestamp) is not None


class GitHubIdentity:
    """Fetch short-lived GitHub OIDC tokens only from the provided runner endpoint."""

    def __init__(self):
        self.token = None
        self.refresh = 0

    def __call__(self):
        if self.token is not None and time.monotonic() < self.refresh:
            return self.token
        from urllib.parse import parse_qsl, urlencode, urlunsplit
        endpoint = urlsplit(os.environ['ACTIONS_ID_TOKEN_REQUEST_URL'])
        if (endpoint.scheme != 'https' or not endpoint.hostname or not endpoint.hostname.endswith('.actions.githubusercontent.com')
                or endpoint.username or endpoint.password or endpoint.fragment):
            raise RuntimeError('Unexpected GitHub OIDC token endpoint')
        query = [(key, value) for key, value in parse_qsl(endpoint.query) if key != 'audience']
        query.append(('audience', 'mcpzt-landing-relay'))
        request = Request(urlunsplit(endpoint._replace(query=urlencode(query))),
                          headers={'Authorization': 'Bearer ' + os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
        try:
            with build_opener(NoRedirect()).open(request, timeout=15) as response:
                self.token = json.load(response)['value']
        except (HTTPError, URLError, ValueError, KeyError):
            raise RuntimeError('Could not obtain GitHub workload identity') from None
        self.refresh = time.monotonic() + 120
        return self.token


class RelayClient:
    def __init__(self, base, identity=None):
        parsed = urlsplit(base)
        if (parsed.scheme != 'http' or not parsed.hostname or not parsed.hostname.endswith('.ts.net') or parsed.port != 9444
                or parsed.username or parsed.password or any((parsed.path, parsed.query, parsed.fragment))):
            raise RuntimeError('Refusing to send credentials outside the private deployment relay')
        self.base = base
        self.identity = identity or GitHubIdentity()
        self.opener = build_opener(NoRedirect())

    def __call__(self, path, method='GET', payload=None):
        request = Request(self.base + path, data=json.dumps(payload).encode() if payload is not None else None,
                          headers={'Authorization': 'Bearer ' + self.identity(), 'Content-Type': 'application/json'}, method=method)
        attempts = 3 if method == 'GET' else 1
        for attempt in range(attempts):
            try:
                with self.opener.open(request, timeout=120) as response:
                    return json.load(response)
            except HTTPError as error:
                code = error.code
                error.close()
                raise RuntimeError(f'Private deployment relay {method}: HTTP {code}') from None
            except (URLError, TimeoutError):
                if attempt + 1 == attempts:
                    raise RuntimeError(f'Private deployment relay {method}: connection failed; check Tailnet connectivity') from None
                time.sleep(5)


def main():
    relay = RelayClient(os.environ['MCPZT_RELAY_URL'])
    commit = os.environ['GITHUB_SHA']
    if not re.fullmatch(r'[a-f0-9]{40}', commit) or subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() != commit:
        raise RuntimeError('Refusing to deploy untested commit')
    preflight = relay('/preflight')
    if preflight.get('ok') is not True or preflight.get('application_matches') is not True or preflight.get('enabled') is not True:
        raise RuntimeError('Private relay not ready; operator activation required')
    queued = relay('/deploy', 'POST', {'commit': commit})
    deployment = queued.get('deployment_uuid')
    if queued.get('commit') != commit or not isinstance(deployment, str) or not re.fullmatch(r'[a-zA-Z0-9]+', deployment):
        raise RuntimeError('Relay deployment identity mismatch')
    print(f'Queued deployment {deployment} for {commit}', flush=True)
    previous = None
    for _ in range(120):
        state = relay('/deployments/' + deployment)
        status = state['status']
        if state.get('commit') != commit:
            raise RuntimeError('Deployment revision mismatch')
        if status != previous:
            print('Deployment:', status, flush=True)
            previous = status
        if status == 'finished':
            break
        if status in {'failed', 'cancelled', 'canceled'}:
            raise RuntimeError('Deployment ' + status)
        time.sleep(10)
    else:
        raise RuntimeError('Deployment timed out')
    verify_public_pages()
    print('Exact landing commit deployed and both languages verified.')


def fetch_public_html(url):
    # Use an honest, service-specific HTTP client identity. The default
    # Python-urllib identity receives 403 from the public edge; this identifies
    # the automated check explicitly, without pretending to be a browser.
    request = Request(url, headers={'Cache-Control': 'no-cache', 'Accept': 'text/html',
                                    'User-Agent': 'MCPZT-Landing-Deployment-Check/1.0'})
    try:
        with build_opener(NoRedirect()).open(request, timeout=30) as response:
            return response.read(), response.headers.get('CF-Ray', ''), response.status
    except HTTPError as error:
        code = error.code
        error.close()
        return None, '', code
    except (URLError, TimeoutError):
        return None, '', None


def verify_public_pages():
    root = Path(__file__).resolve().parent
    origin = json.loads((root / 'release.json').read_text())['site_url']
    # A production build is compared against PUBLIC HTTPS output, not merely a
    # success status or an origin response. Non-200 and content mismatch fail.
    for lang in ['es', 'en']:
        expected = (root.parent / 'dist' / lang / 'index.html').read_bytes()
        for attempt in range(12):
            actual, cf_ray, status = fetch_public_html(f'{origin}/{lang}/')
            if status == 200 and actual is not None and matches_public_html(expected, actual, cf_ray):
                break
            detail = f'HTTP {status}' if status is not None else 'connection failed'
            if actual is not None:
                detail += f', received SHA-256={hashlib.sha256(actual).hexdigest()}, expected SHA-256={hashlib.sha256(expected).hexdigest()}, bytes={len(actual)}/{len(expected)}'
            if attempt == 11:
                raise RuntimeError(f'Public {lang} page does not match the tested build ({detail})')
            print(f'Public {lang} check failed ({detail}); retry {attempt+1}/11', flush=True)
            time.sleep(5)
        if actual != expected:
            print(f'Public {lang} HTML includes only recognized Cloudflare edge injections.', flush=True)
        print(f'Public {lang} HTML matches build: {hashlib.sha256(expected).hexdigest()}', flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--verify-public']:
        verify_public_pages()  # Read-only: no OIDC, no relay, no deployment.
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit('Usage: deploy.py [--verify-public]')
