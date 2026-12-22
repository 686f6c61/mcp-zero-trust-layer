# MCPZT landing

Static ES/EN site for the 0.6.0 release, built with the Python standard library. This directory owns the website. The historical Python package files on the `landing` branch are not the product source: build and publish MCPZT from `main`.

## Preview

```sh
python3 landing/build.py
python3 -m http.server 8938 --bind 127.0.0.1 --directory dist
```

Open `/es/` or `/en/`. Preview builds omit analytics and block indexing. The Docker deployment additionally checks headers, redirects, language preference cookies and genuine 404 responses.

```sh
docker build --build-arg ENABLE_ANALYTICS=false -t mcpzt-landing:0.6.0 .
docker run --rm -p 127.0.0.1:8938:8080 mcpzt-landing:0.6.0
```

The image runs as `uid=101` (`nginx`) and serves HTTP on port `8080`. Docker and Coolify must publish that container port.

## Production build

The default Docker build uses `https://mcp-zero-trust.686f6c61.dev` from `release.json` and enables the existing Umami analytics. Override `SITE_URL` only if the production HTTPS origin changes, without a trailing path. Enable analytics only for production. Docker/Coolify must pass these as **build arguments**, not only runtime environment variables.

```sh
docker build --build-arg SITE_URL=https://mcp-zero-trust.686f6c61.dev \
  --build-arg ENABLE_ANALYTICS=true -t mcpzt-landing:0.6.0 .
```

Canonical URLs, language alternates, social image URLs, sitemap and robots are generated from that origin. Analytics respects Do Not Track, excludes search parameters and is restricted to that hostname. The language cookie stores only `es` or `en`; it affects `/`, never an explicit language URL. Click events have fixed names and contain no user-supplied tool arguments.

Publish the package and tag before making this page public: installation commands and release notes target `0.6.0`; examples and documentation target the product branch `main`. Use `python3 landing/check_release.py` as the final public-release gate. It requires the GitHub tag, PyPI version and every documentation/example link to be reachable. Passing local website tests does not establish that these public artifacts exist.

## Sources and updates

- `release.json`: release version for commands and release links; `source_ref` selects the branch for documentation and examples.
- `content.json`: complete Spanish and English copy; language pages work without JavaScript.
- `template.html`, `assets/site.css`, `assets/site.js`: structure, existing visual identity and progressive interactions.
- `fixtures/`: frozen synthetic public fixtures copied from the product's 0.6.0 `examples/evidence/external-checks`. No private keys. On release updates, copy the reviewed public fixture set and run product signature verification as well as site checks.
- `build.py`: extracts displayed claims, results and method traces from fixtures. The UI does not perform cryptographic verification or contact payment providers.
- Fonts: self-hosted Archivo and Archivo Black from Google Fonts, with the accompanying OFL licenses. No third-party font request at runtime.

The social card uses release-neutral typography. Assets and fixture directories use content hashes for immutable caching. HTML is revalidated. Clear `dist` before release builds so removed assets cannot remain published; Docker always builds in a clean stage.

## Checks

```sh
python3 landing/build.py --site-url https://preview.example
python3 -m unittest discover -s landing/tests -p 'test_*.py'
npm ci --prefix landing
npx --prefix landing playwright install chromium
# Against the Docker preview (or a static server for UI-only checks):
LANDING_URL=http://127.0.0.1:8938 npm test --prefix landing
```

Browser checks cover both languages, 320/375/768/1280 widths, all evidence states, contract-map bindings and missing-document states, keyboard/menu behavior, language URLs, copy success/failure, missing fixtures, JavaScript-disabled content and accessibility. CI stores screenshots on failure. Production publication also requires the actual deployment's origin, headers and exact commit to be checked.

To regenerate policy fixtures, run `generate_policy_fixtures.py --config /path/to/product/examples/github-readonly/mcpzt.yaml` using the product 0.6.0 environment. The script invokes the actual pipeline with a fake upstream and checks that denied and approval-pending calls never dispatch.

## CI-gated deployment

The `Landing` workflow tests the static build and unprivileged Nginx container (port `8080`) before its deployment job. That job requires the public product release and all documentation links, then pins Coolify to the exact tested commit and verifies both public HTML pages against the production build. Coolify push-triggered auto-deployment is disabled so it cannot bypass CI.

The `landing-production` GitHub environment accepts only the `landing` branch. It supplies `MCPZT_RELAY_URL`, `MCPZT_TS_CLIENT_ID`, and `MCPZT_TS_AUDIENCE` as protected configuration, so the private route is masked in public CI logs. There is no Coolify credential, SSH credential, or Cloudflare Access token in GitHub. Deployment runs are serialized; a failed test or release-availability check leaves the existing site running.

### Private deployment relay

The public management panel is protected by Cloudflare Access. The production workflow connects to a dedicated ephemeral Tailnet identity using GitHub workload identity federation; its tag grants only the relay port on the target server. The relay is loopback-only, published by Tailnet Serve (not Funnel), and never opens public SSH, management ports, or the origin firewall. Do not reuse another project's monitor identity. Member rules are not changed.

The relay also verifies a second short-lived, audience-specific GitHub OIDC JWT (RS256 and issuer JWKS). It requires the exact repository and immutable repository/owner IDs, production environment, landing ref, push event, workflow path, commit and run attempt. Before mutations, it checks that the signed commit is the current landing branch HEAD and independently verifies the same attempt passed the website and release gates using the public GitHub Actions API. The only reachable operations are read-only `/preflight`, `/deploy` with exactly the signed commit, and `/deployments/<id>` for a deployment recorded by this relay for that commit. It never forwards a caller-supplied Coolify URL, arbitrary fields, methods, application UUIDs, or deployment IDs. No Coolify secret or unfiltered response is returned. The Coolify credential is local to the service, scoped to only this app and `read`/`write`/`deploy`, without root or deletion permissions. The relay's root-owned configuration fixes the application UUID. Token expiry must be monitored and rotated. A persistent journal prevents repeating uncertain mutations; on an incomplete journal, stop and reconcile the actual Coolify application and deployment queue before retrying. Do not delete the journal to force a retry.

The service starts without an operator-owned activation marker, allowing read-only validation before deployment is permitted. Preserve the existing auto-deploy setting until this PR and the private flow are approved; at the first authorized cutover, disable auto-deploy for this application only before its merge can trigger independent publication, preserving its current running commit. The relay then pins the exact checked commit and queues one deployment. If a failed test, identity check, or deployment blocks a rollout, the current site remains running. Operators can restore the recorded previous application settings and commit through the existing private management path; do not modify other apps.

For rollback: remove the activation marker and stop only the dedicated relay service; remove only its dedicated Serve port (do not reset Tailnet Serve); revoke only its workload trust and local Coolify token; restore the saved ACL keeping the Radar rule and member access; restore the captured auto-deploy and commit settings if a cutover changed them. Verify the prior live site, other relay, and SSH availability before declaring rollback complete. The relay's local token never belongs in the repository or runner. During preflight, a missing/invalid identity must fail, unauthorized methods and paths must fail, and the runner must not reach management/other relay ports.

The public HTTPS fetch identifies the automated monitor explicitly with `MCPZT-Landing-Deployment-Check/1.0` and `Accept: text/html` (the default Python-urllib identity was refused HTTP 403 by the public edge). Any non-200, redirect, or mismatched content still fails; the verifier uses the public CDN hostname, not a bypass or private origin. To run this check without deploying, build production pages and run `python3 landing/deploy.py --verify-public`. The final public comparison is exact except for Cloudflare's observed JavaScript Detections template added immediately before `</body>`, with response CF-Ray and encoded timestamp, and one independently observed regional Cloudflare Web Analytics beacon. The entire beacon fragment (including its public site identifier, script URL, SRI and newline) is pinned by byte length and SHA-256, never by stripping arbitrary script tags. Arbitrary scripts, stale HTML, modified CDN scripts and every other difference fail. Both Cloudflare protections stay enabled. Revalidate the exact templates if the edge changes them. Only a successful deployment with matching revision and both language pages can produce a green production deployment check. PR workflow checks exercise isolated test fixtures, not a public deploy.
