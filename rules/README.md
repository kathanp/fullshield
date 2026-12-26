# FullShield rules

New work is `SECURITY_SCANNER_SPEC.md` Section 32. These pages describe rules that already exist. They are not the Phase 46–59 designs.

Each Core rule has a positive fixture in `test/fixtures/vulnerable-app` and a
negative counterpart in `test/fixtures/clean-app`.

## Secrets

| ID | What |
|---|---|
| [SECRET-AWS-001](SECRET-AWS-001.md) | AWS access key id |
| [SECRET-STRIPE-001](SECRET-STRIPE-001.md) | Stripe secret key |
| [SECRET-GITHUB-001](SECRET-GITHUB-001.md) | GitHub token |
| [SECRET-SLACK-001](SECRET-SLACK-001.md) | Slack token |
| [SECRET-GOOGLE-001](SECRET-GOOGLE-001.md) | Google API key |
| [SECRET-AIKEY-001](SECRET-AIKEY-001.md) | OpenAI/Anthropic-style key |
| [SECRET-PRIVKEY-001](SECRET-PRIVKEY-001.md) | PEM private key |
| [SECRET-DBURL-001](SECRET-DBURL-001.md) | DB URL with inline password |
| [SECRET-JWT-001](SECRET-JWT-001.md) | Hardcoded JWT secret |
| [SECRET-SESSION-001](SECRET-SESSION-001.md) | Hardcoded express-session secret |
| [SECRET-ENTROPY-001](SECRET-ENTROPY-001.md) | High-entropy assignment (low confidence) |
| [SECRET-ENVFILE-001](SECRET-ENVFILE-001.md) | Committed `.env` file |
| [SECRET-FILE-002](SECRET-FILE-002.md) | `.npmrc` `_authToken` / `_auth` literal (experimental) |
| [SECRET-FILE-003](SECRET-FILE-003.md) | Docker `config.json` `auths` auth value (experimental) |
| [SECRET-FILE-004](SECRET-FILE-004.md) | kubeconfig `token` or `client-key-data` (experimental) |
| [SECRET-FILE-005](SECRET-FILE-005.md) | Committed Terraform state (experimental) |
| [SECRET-FILE-006](SECRET-FILE-006.md) | JSON service-account `private_key` (experimental) |
| [SECRET-FILE-007](SECRET-FILE-007.md) | `id_rsa`, `id_ed25519`, `*.p12`, `*.pfx`, `*.keystore` (experimental) |
| [SECRET-BUNDLE-001](SECRET-BUNDLE-001.md) | Secret-shaped `NEXT_PUBLIC_`/`VITE_` value in a client bundle (experimental) |

## Dependencies

| ID | What |
|---|---|
| [DEPS-VULN-001](DEPS-VULN-001.md) | OSV-known vulnerable package |
| [DEPS-TYPOSQUAT-001](DEPS-TYPOSQUAT-001.md) | Direct dep 1 edit from a popular name |
| [DEPS-DEPRECATED-001](DEPS-DEPRECATED-001.md) | Lockfile `deprecated` field |
| [DEPS-NOLOCK-001](DEPS-NOLOCK-001.md) | package.json without a lockfile |
| [SUPPLY-PROV-001](SUPPLY-PROV-001.md) | Experimental: provenance regression, publisher change, or new release |
| [SUPPLY-WORM-001](SUPPLY-WORM-001.md) | Experimental: token read + publish/registry/GitHub/workflow write |
| [SUPPLY-WORKFLOW-001](SUPPLY-WORKFLOW-001.md) | Experimental: dep writes `.github/` / git hooks / CI config |

## SAST

| ID | What |
|---|---|
| [SAST-SQLI-001](SAST-SQLI-001.md) | Tainted SQL concatenation |
| [SAST-NOSQLI-001](SAST-NOSQLI-001.md) | Raw `req.body`/`query` as Mongo filter, or a request field as a filter value |
| [SAST-CMDI-001](SAST-CMDI-001.md) | Tainted shell `exec` |
| [SAST-PATH-001](SAST-PATH-001.md) | Tainted path without resolve+prefix |
| [SAST-EVAL-001](SAST-EVAL-001.md) | `eval` / `new Function` / `vm` / `*.eval` |
| [SAST-SSRF-001](SAST-SSRF-001.md) | Tainted URL to HTTP client |
| [SAST-REDIRECT-001](SAST-REDIRECT-001.md) | Tainted `res.redirect` |
| [SAST-REDIRECT-002](SAST-REDIRECT-002.md) | Redirect allowlist uses `includes()` |
| [SAST-JWT-001](SAST-JWT-001.md) | `jwt.decode` / `algorithms: none` |
| [SAST-CRYPTO-001](SAST-CRYPTO-001.md) | `Math.random` tokens / md5 passwords |
| [SAST-CIPHER-001](SAST-CIPHER-001.md) | ECB, deprecated cipher, literal IV (experimental) |
| [SAST-CIPHER-002](SAST-CIPHER-002.md) | String-literal key to `createCipheriv` / `createHmac` (experimental) |
| [SAST-RSA-001](SAST-RSA-001.md) | RSA below 2048 or `secp192*` (experimental) |
| [SAST-JWT-002](SAST-JWT-002.md) | `jwt.sign` with no expiry or a short HMAC secret (experimental) |
| [SAST-TLS-001](SAST-TLS-001.md) | `rejectUnauthorized: false` and a no-op identity check (experimental) |
| [SAST-TLS-002](SAST-TLS-002.md) | `NODE_TLS_REJECT_UNAUTHORIZED=0` (experimental) |
| [SAST-PROTO-001](SAST-PROTO-001.md) | Unguarded recursive merge |
| [SAST-XSS-001](SAST-XSS-001.md) | HTML `res.send` or `<%-` / `{{{` |
| [SAST-AUTH-001](SAST-AUTH-001.md) | Data route with no auth middleware |
| [SAST-REDOS-001](SAST-REDOS-001.md) | Nested/overlapping regex quantifiers on tainted input (experimental) |
| [SAST-DESER-001](SAST-DESER-001.md) | Unsafe deserialize (`node-serialize`, js-yaml, funcster, serialize-javascript) (experimental) |
| [SAST-XXE-001](SAST-XXE-001.md) | XML external entities on tainted input (experimental) |
| [SAST-UPLOAD-001](SAST-UPLOAD-001.md) | multer/busboy/formidable without size/type, or `originalname` path (experimental) |
| [SAST-COOKIE-001](SAST-COOKIE-001.md) | Cookies missing httpOnly/secure/sameSite; hardcoded session secret (experimental) |
| [SAST-CSRF-001](SAST-CSRF-001.md) | Cookie-auth state-changing route without CSRF and sameSite (experimental) |
| [SAST-MASSASSIGN-001](SAST-MASSASSIGN-001.md) | `Model.create/update(req.body)` / `Object.assign(user, req.body)` (experimental) |
| [SAST-TIMING-001](SAST-TIMING-001.md) | Secret/token/HMAC compared with `===` not `timingSafeEqual` (experimental) |
| [SAST-HASH-001](SAST-HASH-001.md) | bcrypt/argon2/pbkdf2 below OWASP minimums (experimental) |
| [SAST-GQL-001](SAST-GQL-001.md) | GraphQL introspection in production, no depth limit, tainted resolver args (experimental) |

## Config

| ID | What |
|---|---|
| [CONFIG-HELMET-001](CONFIG-HELMET-001.md) | `express()` without `helmet()` |
| [CONFIG-BODYLIMIT-001](CONFIG-BODYLIMIT-001.md) | `express.json()` without `limit` |
| [CONFIG-CORS-001](CONFIG-CORS-001.md) | `origin:'*'` + `credentials:true` |
| [CONFIG-RATELIMIT-001](CONFIG-RATELIMIT-001.md) | Auth route without a limiter |
| [CONFIG-ERRSTACK-001](CONFIG-ERRSTACK-001.md) | `err.stack` sent to the client |
| [CONFIG-DIRLIST-001](CONFIG-DIRLIST-001.md) | `serveIndex()` directory listing |
| [CONFIG-DOCKER-LATEST-001](CONFIG-DOCKER-LATEST-001.md) | `FROM *:latest` |
| [CONFIG-DOCKER-ROOT-001](CONFIG-DOCKER-ROOT-001.md) | Dockerfile with no `USER` |
| [CONFIG-DOCKER-ENV-001](CONFIG-DOCKER-ENV-001.md) | `ENV *_SECRET=` / `*_KEY=` |
| [CONFIG-INSTALLSCRIPT-001](CONFIG-INSTALLSCRIPT-001.md) | Lockfile `hasInstallScript` |
| [CONFIG-TRUSTPROXY-001](CONFIG-TRUSTPROXY-001.md) | `trust proxy: true` with IP rate limiting (experimental) |

## Runtime DLP (experimental)

Requires `FULLSHIELD_EXPERIMENTAL_DLP=1` and `shieldGuard({ dlp: { mode } })`. Not a scan module.

| ID | What |
|---|---|
| [DLP-SECRET-001](DLP-SECRET-001.md) | Secret pattern in a JSON/text response |
| [DLP-STACK-001](DLP-STACK-001.md) | Stack trace in a response |
| [DLP-INTERNAL-001](DLP-INTERNAL-001.md) | Internal IP or hostname in a response |
| [DLP-CARD-001](DLP-CARD-001.md) | Luhn-valid card number in a response |
| [DLP-PII-001](DLP-PII-001.md) | Many emails on a one-email route |

## MCP config (experimental, `FULLSHIELD_EXPERIMENTAL_MCPCFG=1`)

| ID | What |
|---|---|
| [MCP-001](MCP-001.md) | Inline secret in MCP client config |
| [MCP-002](MCP-002.md) | Unpinned `npx` / `@latest` MCP server |
| [MCP-003](MCP-003.md) | Shell/exec or unrestricted fs-write tool, no allowlist |
| [MCP-004](MCP-004.md) | Tool-description instruction injection / hidden / ZWC |
| [MCP-005](MCP-005.md) | Remote MCP over plaintext `http://` |

## Host (experimental, `fullshield host --experimental-host`)

| ID | What |
|---|---|
| [HOST-SSH-001](HOST-SSH-001.md) | OpenSSH version in the CVE-2024-6387 range |
| [HOST-SSH-002](HOST-SSH-002.md) | Vulnerable OpenSSH without `LoginGraceTime 0` |
| [HOST-SSH-003](HOST-SSH-003.md) | Possible SSH authentication-timeout attempts |

## Breadth 1.2.0 (experimental, off by default)

| ID | What |
|---|---|
| [CONFIG-ELECTRON-001](CONFIG-ELECTRON-001.md) | Unsafe Electron `webPreferences` (`FULLSHIELD_EXPERIMENTAL_ELECTRON`) |
| [CONFIG-ELECTRON-002](CONFIG-ELECTRON-002.md) | `shell.openExternal` without an https check |
| [CONFIG-ELECTRON-003](CONFIG-ELECTRON-003.md) | Remote `loadURL` without navigation guards |
| [DEPS-VENDORED-001](DEPS-VENDORED-001.md) | Vendored library matched by banner or VERSION (`FULLSHIELD_EXPERIMENTAL_VENDORED`) |
| [DEPS-UNFIXED-001](DEPS-UNFIXED-001.md) | Production dependency with no fixed version, last publish over 730 days (`FULLSHIELD_EXPERIMENTAL_HEALTH`) |
| [SAST-SSTI-001](SAST-SSTI-001.md) | Tainted template source (`FULLSHIELD_EXPERIMENTAL_SSTI`) |
| [SAST-WEBHOOK-001](SAST-WEBHOOK-001.md) | Known webhook provider with no verifier (`FULLSHIELD_EXPERIMENTAL_WEBHOOK`) |
| [SAST-SESSION-002](SAST-SESSION-002.md) | Login session write without regenerate (`FULLSHIELD_EXPERIMENTAL_SESSION2`) |
| [SAST-LOGLEAK-001](SAST-LOGLEAK-001.md) | Secret written to a log (`FULLSHIELD_EXPERIMENTAL_LOGLEAK`) |
| [SAST-NEXT-001](SAST-NEXT-001.md) | `use server` write without auth (`FULLSHIELD_EXPERIMENTAL_NEXT`) |
| [CONFIG-NEXT-001](CONFIG-NEXT-001.md) | Auth only in Next.js middleware |
| [CONFIG-NEXT-002](CONFIG-NEXT-002.md) | Unrestricted Next.js image hosts |
| [SECRET-NEXTPUB-001](SECRET-NEXTPUB-001.md) | `NEXT_PUBLIC_` name that looks like a secret |
| [SAST-DOMXSS-001](SAST-DOMXSS-001.md) | DOM XSS sink (`FULLSHIELD_EXPERIMENTAL_BROWSER`) |
| [SAST-REACT-001](SAST-REACT-001.md) | Unsanitized HTML binding |
| [SAST-POSTMSG-001](SAST-POSTMSG-001.md) | postMessage without an origin check |
| [SAST-TOKENSTORE-001](SAST-TOKENSTORE-001.md) | Token written to localStorage |
| [SAST-IDOR-001](SAST-IDOR-001.md) | Load-by-id hint that never fails CI (`FULLSHIELD_EXPERIMENTAL_IDOR`) |

## Agents (experimental, `FULLSHIELD_EXPERIMENTAL_AGENTS=1` and `--modules agents`)

| ID | What |
|---|---|
| [AGENTS-SYSTEM-001](AGENTS-SYSTEM-001.md) | Request data in a system message |
| [AGENTS-TOOL-001](AGENTS-TOOL-001.md) | Request data in a tool argument |
| [AGENTS-SINK-001](AGENTS-SINK-001.md) | Tool handler forwards its argument to a shell, a file write, or SQL |

## Contract (experimental, `FULLSHIELD_EXPERIMENTAL_CONTRACT=1` and `--modules contract`)

| ID | What |
|---|---|
| [CONTRACT-SPEC-001](CONTRACT-SPEC-001.md) | OpenAPI path and method with no registered route |
| [CONTRACT-ROUTE-001](CONTRACT-ROUTE-001.md) | Registered route with no OpenAPI path and method |

## GraphQL (experimental, `FULLSHIELD_EXPERIMENTAL_GRAPHQL=1` and `--modules graphql`)

| ID | What |
|---|---|
| [GRAPHQL-SQL-001](GRAPHQL-SQL-001.md) | Resolver argument reaches SQL |
| [GRAPHQL-CMD-001](GRAPHQL-CMD-001.md) | Resolver argument reaches a shell |
| [GRAPHQL-PATH-001](GRAPHQL-PATH-001.md) | Resolver argument reaches a path |
| [GRAPHQL-SSRF-001](GRAPHQL-SSRF-001.md) | Resolver argument reaches a URL |

## tRPC (experimental, `FULLSHIELD_EXPERIMENTAL_TRPC=1` and `--modules trpc`)

| ID | What |
|---|---|
| [TRPC-SQL-001](TRPC-SQL-001.md) | Procedure input reaches SQL |
| [TRPC-CMD-001](TRPC-CMD-001.md) | Procedure input reaches a shell |
| [TRPC-PATH-001](TRPC-PATH-001.md) | Procedure input reaches a path |
| [TRPC-SSRF-001](TRPC-SSRF-001.md) | Procedure input reaches a URL |

## Workers (experimental, `FULLSHIELD_EXPERIMENTAL_WORKERS=1` and `--modules workers`)

| ID | What |
|---|---|
| [WORKERS-SQL-001](WORKERS-SQL-001.md) | BullMQ job payload reaches SQL |
| [WORKERS-CMD-001](WORKERS-CMD-001.md) | bee-queue job payload reaches a shell |
| [WORKERS-PATH-001](WORKERS-PATH-001.md) | SQS record body reaches a path |
| [WORKERS-SSRF-001](WORKERS-SSRF-001.md) | WebSocket or Socket.IO message reaches a URL |
