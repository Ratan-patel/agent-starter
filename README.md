# Agent Starter

![npm i agents command](./npm-agents-banner.svg)

<a href="https://deploy.workers.cloudflare.com/?url=https://github.com/cloudflare/agents-starter"><img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare"/></a>

A security-hardened starter template (`v2.8.0`) for building AI chat & ethical-hacking agents on Cloudflare, powered by the [Agents SDK](https://developers.cloudflare.com/agents/).

Uses Cloudflare Workers AI free-tier model `@cf/meta/llama-4-scout-17b-16e-instruct` (no third-party API key required, supports vision + tool calling) with **35 verified tools** dynamically exposed via `/api/tools`, live Open-Meteo weather, SQLite durable notes & task tracking, human-in-the-loop approvals, task scheduling with structured JSON logging, Markdown export, vision input, and production/red-team security auditing engines.

## Quick start

```bash
npx create-cloudflare@latest --template cloudflare/agents-starter
cd agents-starter
npm install
npm run dev
```

> **Cloudflare authentication is required to run locally.** This template uses
> Workers AI with `"ai": { "remote": true }` in `wrangler.jsonc`, and Workers AI
> has no local simulator — so `npm run dev` opens a remote proxy session against
> Cloudflare and needs you to be authenticated. Either run `wrangler login` once
> in an interactive terminal, or set a `CLOUDFLARE_API_TOKEN` environment
> variable (e.g. in a `.env` file).

Open [http://localhost:5173](http://localhost:5173) to see your agent in action.

Try these prompts:

- **"What's the weather in Paris?"** — live Open-Meteo geocoding + forecast tool
- **"What timezone am I in?"** — client-side tool (browser provides the answer)
- **"Calculate 5000 \* 3"** — approval tool (asks you before running)
- **"Remind me in 5 minutes to take a break"** — scheduling with structured JSON logging
- **"Audit this MCP config for 2026-07-28 compliance"** — stateless MCP & tool-poisoning auditor
- **Drop an image and ask "What's in this image?"** — vision (image understanding, 5 MB cap)

## Project structure

```
src/
  server.ts       # ChatAgent Durable Object, 35-tool catalog, /api/* endpoints & OAuth callback
  helpers.ts      # Pure TypeScript security auditors, SSRF/fetch guards & utility engines (APP_VERSION = 2.8.0)
  app.tsx         # Hardened React + Kumo chat UI
  client.tsx      # React entry point
  styles.css      # Tailwind + Kumo styles
tests/
  agent.test.mjs  # Node native unit & security regression tests
.github/
  workflows/ci.yml # Least-privilege CI pipeline (npm ci, npm run check, npm test, vite build)
```

## HTTP API endpoints (`/api/*`)

All `/api/*` routes are handled by the Worker before static assets (`assets.run_worker_first` in `wrangler.jsonc`), enforce **GET-only (`405 Method Not Allowed` with `Allow: GET`)**, and include `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.

| Endpoint         | Method | Description                                                                                                       |
| ---------------- | ------ | ----------------------------------------------------------------------------------------------------------------- |
| `/api/health`    | `GET`  | Service liveness, `APP_VERSION` (`2.8.0`), dynamic registered tool count (`35`), default model, and standards     |
| `/api/providers` | `GET`  | Free Workers AI & OpenRouter model catalog, `mcpSpec`, `pqcStandards`, and `owaspAgenticControls` (`ASI01–ASI10`) |
| `/api/tools`     | `GET`  | Full dynamic `TOOL_CATALOG` (name, category, execution mode, description) synced at compile time with `server.ts` |

## Verified Tools (35 Total)

| Category   | Count | Tools                                                                                                                                                                                                                                                    |
| ---------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --- | ---------- | --- | -------- |
| Security   | 11    | `auditOwaspAgenticRisks`, `auditMcp2026Stateless`, `auditPqcCryptoConfig`, `buildSarifReport`, `detectSensitivePatterns`, `scorePasswordEntropy`, `parseJwtUnverified`, `buildHttpCurl`, `generateSriHash`, `analyzeHeadersGrade`, `generateEnvTemplate` |
| Dev        | 7     | `jsonToTypeScript`, `testRegex`, `parseCron`, `generateUuidOrSlug`, `buildMarkdownTable`, `diffTextLines`, `inspectJson`                                                                                                                                 |
| Memory     | 3     | `rememberNote`, `recallNotes`, `deleteNote`                                                                                                                                                                                                              |
| Tasks      | 4     | `addTask`, `listTasks`, `completeTask`, `deleteTask`                                                                                                                                                                                                     |
| Scheduling | 3     | `scheduleTask`, `getScheduledTasks`, `cancelScheduledTask`                                                                                                                                                                                               |
| Network    | 2     | `fetchPublicUrl`, `calculateSubnetCidr`                                                                                                                                                                                                                  |
| Data       | 2     | `getWeather`, `parseCsvPreview`                                                                                                                                                                                                                          |
| Context    | 2     | `getUserTimezone` (client-side), `getCurrentTime`                                                                                                                                                                                                        |
| Math       | 1     | `calculate` (human-in-the-loop approval when `                                                                                                                                                                                                           | a   | > 1000`or` | b   | > 1000`) |

Count check: `11 + 7 + 3 + 4 + 3 + 2 + 2 + 2 + 1 = 35` verified built-in tools.

## Security & Observability Architecture (`v2.8.0`)

- **OWASP Agentic Top 10 (2026) Auditor (`auditOwaspAgenticRisks`)**: Covers all 10 categories (`ASI01`–`ASI10`) including supply chain (`ASI04`), memory/RAG poisoning (`ASI06`), inter-agent comms (`ASI07`), cascading failures (`ASI08`), and human-agent trust exploitation (`ASI09`). Features negation-aware clause parsing (`"no auth, no approval, no audit log"` fails instead of passing), `\b` word boundaries (`"author"` != `auth`, `"blog"` != `log`), and structured `{ id, category, cwe, atlasId, severity, cvssBase, status, evidence, remediation }` output.
- **MCP `2026-07-28` Stateless & Tool-Poisoning Auditor (`auditMcp2026Stateless`)**: Negation-safe `Mcp-Session-Id` detection, strict `OAuth 2.1 AND PKCE`, both `Mcp-Method AND Mcp-Name`, RFC 9728 Protected Resource Metadata, RFC 9207 `iss`, RFC 8707 `resource` audience binding, HTTPS enforcement, `Origin` validation, `Mcp-Protocol-Version`, caller-scoped tasks, and tool-description prompt-injection/shadowing detection.
- **PQC Readiness & CBOM Auditor (`auditPqcCryptoConfig`)**: Negation-aware assessment across `FIPS 203 ML-KEM`, `FIPS 204 ML-DSA`, and `FIPS 205 SLH-DSA`; separates KEX from signatures; distinguishes broken classical (`MD4/MD5/SHA-1/DES/3DES/RC4/Blowfish/CAST5/ECB/RIPEMD-160/TLS 1.0–1.1/SSLv2–v3/RSA-1024`) from quantum-vulnerable asymmetric (`RSA-2048/3072/4096`, `ECDSA`, `P-256/secp256r1`, `Ed25519`, `X25519`-only, `DH/FFDHE`, `DSA`, `ssh-rsa`); requires TLS 1.3 for hybrid KEM; reports `cryptoReadiness` (`"deprecated" | "classical-strong" | "hybrid-pqc" | "pqc-native"`) and CBOM entries.
- **SARIF 2.1.0 Multi-Result Builder (`buildSarifReport` / `buildSarifFinding`)**: Emits `tool.driver.{name, version, informationUri, rules[]}`, `ruleIndex`, valid `physicalLocation.{artifactLocation.uri, region}` (defaulting safe URI when omitted), and deterministic `partialFingerprints`.
- **SSRF, Fetch, ReDoS & Helper Hardening**:
  - `isSafePublicUrl`: Blocks RFC 1918, loopback, CGNAT, link-local, Azure wireserver (`168.63.129.16`), TEST-NET (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), benchmarking (`198.18.0.0/15`), 6to4 relay (`192.88.99.0/24`), IPv4 obfuscation (decimal/hex/octal/shorthand), IPv6 loopback/unspecified/mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), discard (`100::/64`), doc (`2001:db8::/32`), ULA (`fc00::/7`), link-local (`fe80::/10`), site-local (`fec0::/10`), multicast (`ff00::/8`), and metadata hostnames (`metadata.google.internal`, `metadata.tencentyun.com`, `instance-data`).
  - `safeFetchPublicUrl`: Manual redirect loop (max 5 hops, re-validating every `Location` and cancelling bodies), 8 s timeout, strict text/JSON/XML `Content-Type` allowlist, and bounded 256 KB streaming byte reader.
  - `getWeather`: Live Open-Meteo geocoding + forecast API with 8 s timeout and structured error handling (no random placeholder data).
  - `addServer`: Validates MCP server URLs with `isSafePublicUrl` and enforces `https://`.
  - `testRegex`: Length caps, flag allowlist, nested quantifier / overlapping alternation / quantified backreference ReDoS blocking, and lazy 50-match cap.
  - Fixed RFC 4180 CSV preview, count-aware multiset diff, `export `-aware `.env` template masker, UTF-8 + plain-object + `alg:"none"` JWT parser, Shannon + unique-char password entropy scorer, value-aware security header grader, TypeScript generator (`{}` / identifier / union arrays), and leading-zero CIDR rejection.
- **Observability**: `wrangler.jsonc` enables `observability.enabled: true` and `observability.traces.enabled: true`; `executeTask` emits structured JSON logs.
- **Hardened UI & OAuth**: Validates `auth_url` scheme (`https:`/`http:`) with `noopener,noreferrer`, `charset=utf-8` + `nosniff` + `no-store` on OAuth callbacks, 5 MB attachment cap, double-submit guard & draft preservation on send error, object URL cleanup, deferred export URL revocation, `CopyButton` error/timeout handling, MCP `Escape` close + error toasts, approval JSON wrapping, disabled Approve/Reject without `approvalId`, `crypto.randomUUID()`, and guarded `localStorage`.

## Verification

```bash
npm ci
npm run check   # oxfmt --check . && oxlint src/ && tsc
npm test        # node --test tests/*.test.mjs
npx vite build  # production Worker + client bundle
```

## Deploy

```bash
npm run deploy
```

## Making it your own

- **Name your project**: Update `name` in `package.json` and `wrangler.jsonc`.
- **Change the system prompt**: Edit the `system` string in `src/server.ts`.
- **Add tools**: Add an entry to `TOOL_CATALOG` and its matching implementation in `builtInTools` in `src/server.ts`. TypeScript enforces compile-time parity so `/api/health` and `/api/tools` can never drift from registered tools.
- **Use a different AI provider**: Install `@ai-sdk/openai` or `@ai-sdk/anthropic`, set your API key, and swap the `model` in `onChatMessage`.

## Learn more

- [Swastik Equator — Enterprise Cybersecurity & AI Defense](https://swastik-equator.vercel.app/) ([GitHub](https://github.com/Ratan-patel/swastik-equator))
- [RatanSec Ethical Hacking Academy — Live AI Security Labs](https://ratan-patel.github.io/academy.html)
- [Master’s RS-MS 600 (AI & LLM Red Teaming Curriculum)](https://ratan-patel.github.io/masters-curriculum.html)
- [Advanced Theory Library (OWASP LLM, RFC 9700, NIST AI RMF)](https://ratan-patel.github.io/theory.html)
- [Agents SDK documentation](https://developers.cloudflare.com/agents/)
- [Workers AI models](https://developers.cloudflare.com/workers-ai/models/)

## License

MIT
