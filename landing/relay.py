"""Private MCPZT deployment relay. No public listener and no generic Coolify proxy."""
import json
import os
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

import jwt

ISSUER = 'https://token.actions.githubusercontent.com'
AUDIENCE = 'mcpzt-landing-relay'
REPOSITORY = '686f6c61/mcp-zero-trust-layer'
REPOSITORY_ID = '1268652645'
OWNER_ID = '6115107'
REF = 'refs/heads/landing'
WORKFLOW = f'{REPOSITORY}/.github/workflows/landing.yml@{REF}'
ENVIRONMENT = 'landing-production'
COOLIFY = 'http://127.0.0.1:8000/api/v1'
SHA = re.compile(r'[a-f0-9]{40}')
DEPLOYMENT_ID = re.compile(r'[a-zA-Z0-9]+')
TERMINAL = {'finished', 'failed', 'cancelled', 'canceled'}


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class VerifyGitHub:
    def __init__(self, jwks=None):
        self.jwks = jwks or jwt.PyJWKClient(ISSUER + '/.well-known/jwks', cache_jwk_set=True, lifespan=300, timeout=5)

    def __call__(self, token):
        if not token or len(token) > 16000:
            raise Refused(401, 'Missing or invalid GitHub identity')
        try:
            header = jwt.get_unverified_header(token)
            if header.get('alg') != 'RS256' or not isinstance(header.get('kid'), str):
                raise ValueError('bad signing header')
            key = self.jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=['RS256'], issuer=ISSUER, audience=AUDIENCE,
                                options={'require': ['iss', 'aud', 'sub', 'exp', 'iat', 'nbf', 'sha', 'run_id', 'run_attempt']}, leeway=5)
        except (jwt.PyJWTError, ValueError, TypeError):
            raise Refused(401, 'Invalid GitHub identity') from None
        expected = {'aud': AUDIENCE, 'repository': REPOSITORY, 'repository_id': REPOSITORY_ID,
                    'repository_owner_id': OWNER_ID, 'ref': REF, 'workflow_ref': WORKFLOW,
                    'event_name': 'push', 'environment': ENVIRONMENT,
                    'sub': f'repo:{REPOSITORY}:environment:{ENVIRONMENT}'}
        if any(claims.get(name) != value for name, value in expected.items()):
            raise Refused(403, 'GitHub identity outside deployment scope')
        if not isinstance(claims['sha'], str) or not SHA.fullmatch(claims['sha']):
            raise Refused(403, 'Invalid tested commit identity')
        if not all(isinstance(claims[x], str) and claims[x].isdigit() for x in ('run_id', 'run_attempt')):
            raise Refused(403, 'Invalid workflow run identity')
        return claims


class Coolify:
    def __init__(self, token, application):
        if not re.fullmatch(r'[a-zA-Z0-9]+', application):
            raise ValueError('Invalid application UUID')
        self.application = application
        self.token = token
        self.opener = build_opener(NoRedirect())

    def __call__(self, method, path, body=None):
        # Never route a caller-supplied path, method, token, or object to Coolify.
        valid = ((method in ('GET', 'PATCH') and path == '/applications/' + self.application)
                 or (method == 'POST' and path == '/deploy')
                 or (method == 'GET' and re.fullmatch(r'/deployments/[a-zA-Z0-9]+', path)))
        if not valid:
            raise Refused(403, 'Coolify operation outside relay scope')
        if method == 'PATCH' and (not isinstance(body, dict) or set(body) != {'git_commit_sha', 'is_auto_deploy_enabled'}
                                  or not isinstance(body['git_commit_sha'], str) or not SHA.fullmatch(body['git_commit_sha'])
                                  or body['is_auto_deploy_enabled'] is not False):
            raise Refused(403, 'Invalid deployment configuration')
        if method == 'POST' and body != {'uuid': self.application, 'force': False}:
            raise Refused(403, 'Invalid deployment target')
        request = Request(COOLIFY + path, data=json.dumps(body).encode() if body is not None else None,
                          headers={'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json', 'Content-Type': 'application/json'}, method=method)
        try:
            with self.opener.open(request, timeout=25) as response:
                raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise Refused(502, 'Coolify response exceeds safe limit')
            return json.loads(raw)
        except HTTPError as error:
            code = error.code
            error.close()
            raise Refused(502, f'Coolify API rejected operation ({code})') from None
        except (OSError, ValueError):
            raise Refused(502, 'Coolify API unavailable or invalid response') from None


def current_head():
    try:
        raw = subprocess.check_output(['git', 'ls-remote', '--exit-code', f'https://github.com/{REPOSITORY}.git', REF],
                                      text=True, timeout=15, stderr=subprocess.DEVNULL)
        commit, ref = raw.strip().split('\t')
    except (ValueError, OSError, subprocess.SubprocessError):
        raise Refused(502, 'Cannot verify landing branch head') from None
    if ref != REF or not SHA.fullmatch(commit):
        raise Refused(502, 'Invalid landing branch head')
    return commit


def check_test_gate(claims):
    # Independently confirm the same run attempt passed the website gate; never
    # trust a caller-provided success flag or deploy an older branch revision.
    base = f'https://api.github.com/repos/{REPOSITORY}/actions/runs/{claims["run_id"]}'
    opener = build_opener(NoRedirect())
    def read(url):
        try:
            request = Request(url, headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'MCPZT-private-relay'})
            with opener.open(request, timeout=10) as response:
                return json.load(response)
        except (OSError, ValueError):
            raise Refused(502, 'Cannot independently verify GitHub test gate') from None
    run = read(base)
    if (run.get('head_sha') != claims['sha'] or run.get('head_branch') != 'landing'
            or run.get('event') != 'push' or str(run.get('run_attempt')) != claims['run_attempt']
            or run.get('path') != '.github/workflows/landing.yml'):
        raise Refused(403, 'GitHub run identity does not match signed workflow')
    jobs = read(f'{base}/attempts/{claims["run_attempt"]}/jobs?per_page=100').get('jobs', [])
    website = [job for job in jobs if job.get('name') == 'website']
    release = [step for job in jobs if job.get('name') == 'Deploy tested landing commit'
               for step in job.get('steps', []) if step.get('name') == 'Require public package, release and documentation']
    if (len(website) != 1 or website[0].get('conclusion') != 'success'
            or len(release) != 1 or release[0].get('conclusion') != 'success'):
        raise Refused(409, 'Required website and release checks not verified')


class Relay:
    def __init__(self, coolify, application, state_dir, enabled_file, head=current_head, gate=check_test_gate):
        self.coolify = coolify
        self.application = application
        self.state_dir = Path(state_dir)
        self.enabled_file = Path(enabled_file)
        self.head = head
        self.gate = gate
        self.lock = Lock()

    def app(self):
        app = self.coolify('GET', '/applications/' + self.application)
        if (app.get('uuid') != self.application or app.get('git_branch') != 'landing'
                or app.get('git_repository', '').removesuffix('.git') not in (REPOSITORY, f'https://github.com/{REPOSITORY}')):
            raise Refused(409, 'Coolify application identity mismatch')
        return app

    def dispatch(self, method, path, body, claims):
        if method == 'GET' and path == '/preflight' and body is None:
            app = self.app()
            return {'ok': True, 'enabled': self.enabled_file.is_file(), 'application_matches': True,
                    'auto_deploy': app.get('is_auto_deploy_enabled', (app.get('settings') or {}).get('is_auto_deploy_enabled'))}
        if method == 'POST' and path == '/deploy':
            if not isinstance(body, dict) or set(body) != {'commit'} or body['commit'] != claims['sha']:
                raise Refused(403, 'Deployment commit must match the signed workflow identity')
            if not self.enabled_file.is_file():
                raise Refused(503, 'Deployment relay awaiting operator activation')
            return self.queue(claims)
        if method == 'GET' and body is None and (match := re.fullmatch(r'/deployments/([a-zA-Z0-9]+)', path)):
            return self.status(match[1], claims)
        raise Refused(404, 'Unknown relay operation')

    def read_record(self, path):
        try:
            return json.loads(path.read_text())
        except FileNotFoundError:
            return None

    def write_record(self, path, record):
        tmp = path.with_suffix('.tmp')
        with tmp.open('w') as stream:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def queue(self, claims):
        commit = claims['sha']
        # A persistent transaction journal prevents an uncertain PATCH/POST from
        # being retried, including after process interruption or workflow rerun.
        with self.lock:
            pending = self.state_dir / 'pending.json'
            previous = self.read_record(pending)
            if previous:
                if previous.get('id') and previous.get('commit') == commit:
                    return {'deployment_uuid': previous['id'], 'commit': commit}
                if not previous.get('id') or self.status(previous['id'], previous)['status'] not in TERMINAL:
                    raise Refused(409, 'Previous deployment needs operator reconciliation')
            if self.head() != commit:
                raise Refused(409, 'Signed commit is no longer the landing branch head')
            self.gate(claims)
            self.app()
            # Write ahead of mutation; no automatic retry after uncertain results.
            record = {'commit': commit, 'sha': commit, 'run_id': claims['run_id'], 'run_attempt': claims['run_attempt'], 'created': int(time.time())}
            self.write_record(pending, record)
            self.coolify('PATCH', '/applications/' + self.application, {'git_commit_sha': commit, 'is_auto_deploy_enabled': False})
            queued = self.coolify('POST', '/deploy', {'uuid': self.application, 'force': False})
            deployments = queued.get('deployments', [])
            if len(deployments) != 1:
                raise Refused(502, 'Expected one deployment from Coolify; reconcile before retry')
            deployment = deployments[0].get('deployment_uuid')
            if not isinstance(deployment, str) or not DEPLOYMENT_ID.fullmatch(deployment):
                raise Refused(502, 'Invalid deployment ID from Coolify')
            record['id'] = deployment
            self.write_record(self.state_dir / (deployment + '.json'), record)
            self.write_record(pending, record)
            return {'deployment_uuid': deployment, 'commit': commit}

    def status(self, deployment, claims):
        record = self.read_record(self.state_dir / (deployment + '.json'))
        if not record or record['commit'] != claims['sha']:
            raise Refused(404, 'Unknown deployment for this commit')
        state = self.coolify('GET', '/deployments/' + deployment)
        if state.get('deployment_uuid') != deployment or state.get('commit') != record['commit']:
            raise Refused(409, 'Coolify deployment identity mismatch')
        status = state.get('status')
        if not isinstance(status, str) or not re.fullmatch(r'[a-z_-]+', status):
            raise Refused(502, 'Unexpected deployment status')
        return {'status': status, 'commit': record['commit']}


class Handler(BaseHTTPRequestHandler):
    server_version = 'MCPZT-relay'
    sys_version = ''
    protocol_version = 'HTTP/1.0'

    def log_message(self, fmt, *args):
        # Never log bearer JWT, raw request target, body, or upstream response.
        pass

    def reply(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def process(self):
        try:
            auth = self.headers.get_all('Authorization') or []
            if len(auth) != 1 or not auth[0].startswith('Bearer '):
                raise Refused(401, 'GitHub identity required')
            claims = self.server.verify(auth[0][7:])
            if self.headers.get('Transfer-Encoding') or '?' in self.path or '%' in self.path:
                raise Refused(400, 'Unsupported request encoding')
            length_raw = self.headers.get_all('Content-Length') or ['0']
            if len(length_raw) != 1 or not re.fullmatch(r'[0-9]{1,4}', length_raw[0]):
                raise Refused(400, 'Invalid request length')
            length = int(length_raw[0])
            if length > 256 or (self.command != 'POST' and length):
                raise Refused(400, 'Invalid request body size')
            body = None if length == 0 else json.loads(self.rfile.read(length))
            self.reply(200, self.server.relay.dispatch(self.command, self.path, body, claims))
        except Refused as error:
            self.reply(error.status, {'error': str(error)})
        except (ValueError, TypeError):
            self.reply(400, {'error': 'Invalid request'})
        except Exception:
            # Do not expose upstream response bodies, credentials, or tracebacks.
            self.reply(502, {'error': 'Relay operation failed'})

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = do_OPTIONS = process

    def setup(self):
        self.request.settimeout(8)
        super().setup()


def main():
    token = (Path(os.environ['CREDENTIALS_DIRECTORY']) / 'coolify-token').read_text().strip()
    if not token:
        raise SystemExit('Missing relay credential')
    server = ThreadingHTTPServer(('127.0.0.1', 19444), Handler)
    server.verify = VerifyGitHub()
    application = os.environ['MCPZT_APPLICATION_UUID']
    server.relay = Relay(Coolify(token, application), application, '/var/lib/mcpzt-landing-relay', '/opt/mcpzt-landing-relay/enable-deploy')
    server.serve_forever()


if __name__ == '__main__':
    main()
