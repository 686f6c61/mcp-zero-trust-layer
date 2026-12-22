"""Deploy the CI-tested landing commit through Coolify and verify public bytes."""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


class NoRedirect(HTTPRedirectHandler):
    """Never forward Coolify or Cloudflare Access credentials to a redirect target."""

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


def matches_public_html(expected, actual, cf_ray=''):
    if actual == expected:
        return True
    ray_text = cf_ray.split('-', 1)[0]
    if not re.fullmatch(r'[a-f0-9]{16}', ray_text) or expected.count(b'</body>') != 1:
        return False
    ray = ray_text.encode('ascii')
    template = re.escape(CF_JSD_TEMPLATE.replace(b'__RAY__', ray))
    template = template.replace(re.escape(b'__TIME__'), rb'([A-Za-z0-9+/]{12,24}={0,2})')
    before, after = expected.split(b'</body>')
    match = re.fullmatch(re.escape(before) + template + re.escape(b'</body>' + after), actual)
    if not match:
        return False
    try:
        timestamp = base64.b64decode(match[1], validate=True)
    except binascii.Error:
        return False
    return re.fullmatch(rb'[0-9]{10}', timestamp) is not None


def access_headers():
    client_id = os.environ.get('CF_ACCESS_CLIENT_ID', '')
    client_secret = os.environ.get('CF_ACCESS_CLIENT_SECRET', '')
    if not client_id or not client_secret:
        raise RuntimeError('Missing Cloudflare Access service identity (CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET)')
    return {'CF-Access-Client-Id': client_id, 'CF-Access-Client-Secret': client_secret}


def api(base, token, path, method='GET', payload=None):
    headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json', 'Content-Type': 'application/json'}
    headers.update(access_headers())
    request = Request(base + '/api/v1' + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers=headers, method=method)
    opener = build_opener(NoRedirect())
    # Only reads may be retried: a timed-out mutation may already have succeeded.
    attempts = 3 if method == 'GET' else 1
    for attempt in range(attempts):
        try:
            with opener.open(request, timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            detail = ''
            if 300 <= error.code < 400:
                detail = '; redirect refused (check Access service identity)'
            elif error.code in {401, 403}:
                detail = '; authorization refused (check Access policy and Coolify token)'
            raise RuntimeError(f'Coolify {method} {path}: HTTP {error.code}{detail}') from None
        except (URLError, TimeoutError):
            if attempt + 1 == attempts:
                raise RuntimeError(f'Coolify {method} {path}: connection failed; check runner connectivity') from None
            print(f'Coolify read connection failed; retry {attempt + 1}/{attempts - 1}', flush=True)
            time.sleep(5)


def main():
    base = os.environ['COOLIFY_URL'].rstrip('/')
    token = os.environ['COOLIFY_TOKEN']
    application = os.environ['COOLIFY_APP_UUID']
    commit = os.environ['GITHUB_SHA']
    parsed = urlsplit(base)
    if parsed.scheme != 'https' or parsed.netloc != 'panel.686f6c61.dev' or any((parsed.path, parsed.query, parsed.fragment)):
        raise RuntimeError('Refusing to send credentials to an unexpected Coolify origin')
    if not token:
        raise RuntimeError('Missing Coolify token')
    assert re.fullmatch(r'[a-zA-Z0-9]+', application)
    assert re.fullmatch(r'[a-f0-9]{40}', commit)
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == commit
    access_headers()  # Fail before any requests if the environment secrets are incomplete.
    app = api(base, token, '/applications/' + application)
    assert app['git_branch'] == 'landing', 'Refusing a non-landing application'
    assert app['git_repository'].removesuffix('.git').endswith('686f6c61/mcp-zero-trust-layer')
    api(base, token, '/applications/' + application, 'PATCH',
        {'git_commit_sha': commit, 'is_auto_deploy_enabled': False})
    queued = api(base, token, '/deploy', 'POST', {'uuid': application, 'force': False})
    deployments = queued.get('deployments', [])
    assert len(deployments) == 1, 'Expected one queued deployment'
    deployment = deployments[0]['deployment_uuid']
    print(f'Queued deployment {deployment} for {commit}', flush=True)
    previous = None
    for _ in range(120):
        state = api(base, token, '/deployments/' + deployment)
        status = state['status']
        if status != previous:
            print('Deployment:', status, flush=True)
            previous = status
        if status == 'finished':
            assert state['commit'] == commit, 'Deployment revision mismatch'
            break
        if status in {'failed', 'cancelled', 'canceled'}:
            raise RuntimeError('Deployment ' + status)
        time.sleep(10)
    else:
        raise RuntimeError('Deployment timed out')
    root = Path(__file__).resolve().parent
    origin = json.loads((root / 'release.json').read_text())['site_url']
    # A production build is compared with public output, not only a success status.
    for lang in ['es', 'en']:
        expected = (root.parent / 'dist' / lang / 'index.html').read_bytes()
        for attempt in range(12):
            try:
                with urlopen(Request(f'{origin}/{lang}/', headers={'Cache-Control': 'no-cache'}), timeout=30) as response:
                    actual = response.read()
                    cf_ray = response.headers.get('CF-Ray', '')
            except (HTTPError, URLError):
                actual = None
                cf_ray = ''
            if actual is not None and matches_public_html(expected, actual, cf_ray):
                break
            if attempt == 11:
                raise RuntimeError(f'Public {lang} page differs from tested production build')
            time.sleep(5)
        if actual != expected:
            print(f'Public {lang} HTML includes only the expected Cloudflare JSD injection.', flush=True)
        print(f'Public {lang} HTML matches build: {hashlib.sha256(expected).hexdigest()}', flush=True)
    print('Exact landing commit deployed and both languages verified.')


if __name__ == '__main__':
    main()
