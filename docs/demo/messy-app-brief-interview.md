# VibeCheck Brief — messy_app

schema 2.2 · mode interview · AI disabled · incomplete true

## 30-second pitch

This repository is built with python and flask. Its graph shows 4 active layer(s), 1 API route(s), and 1 request flow(s). The current deploy posture is DO NOT DEPLOY — CRITICAL LEAKS, with 3 fix-now and 12 fix-soon finding(s).

## System overview

- **Stack:** python, flask
- **Architecture pattern:** Layered architecture across 4 layers: client → api → external → infra.
- **Layer inventory:** client: 1, api: 2, external: 3, infra: 1
- **Entrypoints:** app.py
- **External services:** example.invalid
- **Env contract:** API_TOKEN: read in 1 file(s), DATABASE_URL: read in 1 file(s)

## Architecture sketch

```mermaid
flowchart LR
%% vibecheck schema 2.1
subgraph lane_client["Client / UI"]
  n001["static/app.js"]
end
subgraph lane_api["API & Routes"]
  n002["app.py"]
  n003["/api/items<br/>app.py"]
end
subgraph lane_external["External Services"]
  n004["API_TOKEN<br/>app.py"]
  n005["DATABASE_URL<br/>app.py"]
  n006["example.invalid<br/>app.py"]
end
subgraph lane_infra["Infrastructure"]
  n007["requirements.txt"]
end
class n001 risk_fix_soon
class n002 risk_fix_now
class n005 risk_fix_soon
class n006 risk_fix_soon
class n007 risk_fix_now
n001 -->|"GET /api/items"| n003
n002 -->|"GET"| n003
n002 -->|"calls example.invalid"| n006
n002 -->|"API_TOKEN"| n004
n002 -->|"DATABASE_URL"| n005
classDef risk_fix_now fill:#fdecea,stroke:#b42318,color:#7a160f,stroke-width:2px
classDef risk_fix_soon fill:#fff5e0,stroke:#9a5b06,color:#6b3e00,stroke-width:2px
classDef risk_minor fill:#eef4ff,stroke:#2154d6,color:#173a8f,stroke-width:1px
```

## Flows

### 1. GET /api/items — `GET /api/items`

- **Auth:** unguarded
- **Risk:** fix_now
- **Env:** `API_TOKEN`, `DATABASE_URL`
- **Risks:** fix_now finding in app.py; A DATABASE_PASSWORD is written into the code in app.py; requests is imported but not declared as a dependency in app.py; Debug mode is switched on in app.py; DATABASE_URL is read but not listed in .env.example in app.py

1. The browser client static/app.js starts the request.
2. The HTTP route GET /api/items is defined in app.py.
3. The request or event enters through app.py.
4. The flow reads environment variable(s) API_TOKEN and DATABASE_URL.
5. The flow calls the external service example.invalid.

## Guided reading tour

- [ ] 1. `app.py` (api) — entrypoint; defines 1 API routes; calls 1 external services; reads 2 env variables; fan-out 4; fix_now finding; fix_soon finding; minor finding
  - **Owns:** Application entrypoint. Exports: API_TOKEN, DATABASE_PASSWORD, DATABASE_URL, DEBUG, app, helper, list_items, load_settings, send_report.
  - **Targets:** /api/items, API_TOKEN, DATABASE_URL, example.invalid
  - **Env:** API_TOKEN, DATABASE_URL
  - **Risks:** A DATABASE_PASSWORD is written into the code, A placeholder was left in the code, An error is caught and then ignored
  - **Check:** Without looking, explain what app.py owns, who calls it, and what would break if it changed. Include the contract of API_TOKEN.

- [ ] 2. `static/app.js` (client) — fan-out 1; fix_soon finding
  - **Owns:** Browser client script.
  - **Targets:** /api/items
  - **Risks:** 'error' is defined but never used., An error is caught and then ignored, CORS is open to every origin
  - **Check:** Without looking, explain what static/app.js owns, who calls it, and what would break if it changed.

## Interview questions

### Q1 — What depends on app.py, and what would break if its interface changed? It has 4 graph connection(s).

**Topic:** architecture · **Difficulty:** core · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Module responsibility, coupling, and change-impact reasoning.

**Model answer:** app.py has 4 incoming and outgoing graph connections. A strong answer identifies its callers, downstream targets, and the contract that must remain stable during a refactor.

**Honest gap note:** Graph degree counts deterministic static edges and may omit dynamic imports, reflection, or runtime wiring.

**Follow-up:** Which callers of app.py need an integration test before this interface changes?

</details>

### Q2 — Trace a request or event through static/app.js → GET /api/items (app.py) → example.invalid: what happens along this path, and where can it fail?

**Topic:** data_flow · **Difficulty:** core · **Source:** deterministic

**References:** `app.py`, `static/app.js`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** End-to-end request tracing and dependency awareness.

**Model answer:** The graph traces static/app.js → GET /api/items (app.py) → example.invalid through 2 graph-grounded file(s). It touches external services example.invalid; environment names API_TOKEN, DATABASE_URL.

**Honest gap note:** Static graph edges do not prove runtime branch order, middleware order, or retry behavior.

**Follow-up:** Which step in static/app.js → GET /api/items (app.py) → example.invalid would you inspect first to verify authentication and failure handling?

</details>

### Q3 — In `app.py`, review the finding: “A DATABASE_PASSWORD is written into the code”. How could this credential be compromised, rotated, removed from git history, and replaced with proper secret injection?

**Topic:** security · **Difficulty:** core · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Credential compromise, rotation, and secret-management practice.

**Model answer:** Finding: “A DATABASE_PASSWORD is written into the code” in app.py. A strong answer treats the value as compromised, rotates it in the provider, removes it from git history, and injects it at runtime through a secret manager or environment variable. DATABASE_PASSWORD is set to a literal value (hunt************alue). The value is shown only in part.

**Honest gap note:** This answer relies on static scan evidence; confirm the live request path and deployment configuration.

**Follow-up:** Which rotation step and history cleanup would you verify before considering the credential safe?

</details>

### Q4 — In `app.py`, the outbound request to `example.invalid` has no timeout — what happens if `example.invalid` hangs indefinitely?

**Topic:** failure_modes · **Difficulty:** core · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Failure-mode reasoning for an external dependency without a bounded timeout.

**Model answer:** The graph connects app.py to example.invalid without a recorded timeout. A robust answer names the timeout, bounded retry policy, fallback response, and the signal that reports the failure.

**Honest gap note:** Timeout values and fallback behavior are not represented in the static graph and must be verified in source or runtime configuration.

**Follow-up:** What response should a user see when example.invalid hangs, and how would you test that path?

</details>

### Q5 — In app.py, should route handlers stay coupled to outbound HTTP calls and environment loading, or be isolated behind client and configuration seams?

**Topic:** tradeoffs · **Difficulty:** core · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Small-app modularity and dependency-boundary tradeoffs.

**Model answer:** The route and dependency setup are concentrated in app.py. A strong answer weighs the simplicity of one module against testability, configuration isolation, and clearer HTTP error handling.

**Honest gap note:** The graph shows co-location, not team size, release cadence, or expected growth.

**Follow-up:** Which test becomes easier if outbound HTTP is isolated behind a small client interface?

</details>

### Q6 — What has to change before this project can move from DO NOT DEPLOY — CRITICAL LEAKS to READY TO SHIP?

**Topic:** operations · **Difficulty:** core · **Source:** deterministic

**References:** `.gitignore`, `app.py`, `requirements.txt`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Deployment readiness and operational risk prioritization.

**Model answer:** The merged readiness state is DO NOT DEPLOY — CRITICAL LEAKS. The graph reports these reasons: 3 fix-now issue(s), including 2 leaked secret(s).

**Honest gap note:** Readiness is a static scan summary and does not verify a live deployment or production configuration.

**Follow-up:** Which readiness reason would you close first, and how would you verify it?

</details>

### Q7 — What depends on GET /api/items (app.py), and what would break if its interface changed? It has 2 graph connection(s).

**Topic:** architecture · **Difficulty:** deep_dive · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Module responsibility, coupling, and change-impact reasoning.

**Model answer:** GET /api/items (app.py) has 2 incoming and outgoing graph connections. A strong answer identifies its callers, downstream targets, and the contract that must remain stable during a refactor.

**Honest gap note:** Graph degree counts deterministic static edges and may omit dynamic imports, reflection, or runtime wiring.

**Follow-up:** Which callers of GET /api/items (app.py) need an integration test before this interface changes?

</details>

### Q8 — In `requirements.txt`, review the finding: “reqeusts looks like a typo for requests”. How could dependency hijacking or slopsquatting exploit this, and what lockfile or resolver verification prevents it?

**Topic:** security · **Difficulty:** deep_dive · **Source:** deterministic

**References:** `requirements.txt`

<details>
<summary>Show answer</summary>

**What it tests:** Software-supply-chain integrity and dependency verification.

**Model answer:** Finding: “reqeusts looks like a typo for requests” in requirements.txt. A strong answer verifies the exact package name and source, rebuilds from a reviewed lockfile, and rejects unexpected resolver changes. reqeusts is only a small spelling change from the popular package requests.

**Honest gap note:** This answer relies on static scan evidence; confirm the live request path and deployment configuration. No route is connected to the finding in the graph.

**Follow-up:** What lockfile diff or package-name check would block this before installation?

</details>

### Q9 — In `app.py`, examine the swallowed-error finding: “An error is caught and then ignored”. What hidden failure can this create, and how should the error be logged or surfaced?

**Topic:** failure_modes · **Difficulty:** deep_dive · **Source:** deterministic

**References:** `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Failure visibility, error handling, and observability.

**Model answer:** The finding reports that an error in app.py is discarded. A good answer names the affected operation, the user-visible failure mode, a bounded log or error response, and a test that proves the error is no longer silent.

**Honest gap note:** The static finding shows the swallowed error path but not the runtime frequency or downstream business impact.

**Follow-up:** What log field or response code would let an operator diagnose this failure?

</details>

### Q10 — Should the browser client static/app.js stay tightly coupled to the backend API contract in app.py, or should the contract be versioned?

**Topic:** tradeoffs · **Difficulty:** deep_dive · **Source:** deterministic

**References:** `app.py`, `static/app.js`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Frontend/backend contract ownership and change tradeoffs.

**Model answer:** The graph links static/app.js to the backend route in app.py. A strong answer weighs a simple shared contract against versioning, typed boundaries, and independent client releases.

**Honest gap note:** The graph records the call edge but not API versioning or compatibility guarantees.

**Follow-up:** What breaks first when the backend response shape changes?

</details>

### Q11 — Which environment contract, health check, or deployment setting is still missing from the graph?

**Topic:** operations · **Difficulty:** deep_dive · **Source:** deterministic

**References:** `.env.example`, `.gitignore`, `app.py`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Configuration contract and operational completeness.

**Model answer:** A complete operational answer names required environment variables without values, a startup health check, and a reproducible install or deploy command grounded in .env.example, .gitignore, app.py.

**Honest gap note:** The graph records names and topology only; it cannot prove that a setting is configured correctly in production.

**Follow-up:** How would you verify a fresh deployment from an empty environment?

</details>

### Q12 — In `static/app.js`, review the finding: “CORS is open to every origin”. What trust boundary does this expose, how could an unauthorized caller cross it, and where is authentication enforced?

**Topic:** security · **Difficulty:** curveball · **Source:** deterministic

**References:** `static/app.js`, `GET /api/items`

<details>
<summary>Show answer</summary>

**What it tests:** Authentication, authorization, and trust-boundary review.

**Model answer:** Finding: “CORS is open to every origin” in static/app.js. A strong answer identifies the exposed trust boundary, explains how an unauthorized caller could cross it, and places the enforcement at the server boundary where every request passes. cors() with no options, or with origin '*', lets any website call this API.

**Honest gap note:** This answer relies on static scan evidence; confirm the live request path and deployment configuration.

**Follow-up:** Which request should return 401 or 403, and where would you test that rejection?

</details>

## Production posture

**Readiness:** DO NOT DEPLOY — CRITICAL LEAKS
- 3 fix-now issue(s), including 2 leaked secret(s)

| lens | status | score | findings | top rules |
| --- | --- | --- | --- | --- |
| architecture | pass | 100 | 0 | — |
| boundaries | pass | 100 | 0 | — |
| ops | pass | 100 | 0 | — |
| reliability | warn | 87 | 2 | vibecheck.lens.reliability.missing-healthcheck, vibecheck.lens.reliability.missing-outbound-timeout |

### Strengths

- Architecture lens passed with score 100.
- Boundaries lens passed with score 100.
- Operations lens passed with score 100.
- No dependency cycles were detected.
- No orphan modules were detected.

### Honest gaps

- fix_now finding: A .env file exists but git would commit it (.gitignore).
- fix_now finding: A DATABASE_PASSWORD is written into the code (app.py).
- fix_now finding: reqeusts looks like a typo for requests (requirements.txt).
- fix_soon finding: requests is imported but not declared as a dependency (app.py).
- fix_soon finding: Debug mode is switched on (app.py).
- fix_soon finding: DATABASE_URL is read but not listed in .env.example (app.py).
- fix_soon finding: A placeholder was left in the code (app.py).
- fix_soon finding: Do not catch blind exception: `Exception` (app.py).
- fix_soon finding: An error is caught and then ignored (app.py).
- fix_soon finding: Outbound request has no timeout (app.py).
- fix_soon finding: helper() does nothing (app.py).
- fix_soon finding: CORS is open to every origin (static/app.js).
- Reliability lens: 2 finding(s): 0 fix_now, 1 fix_soon, 1 minor.

### Next steps

- Fix A .env file exists but git would commit it in .gitignore.
- Fix A DATABASE_PASSWORD is written into the code in app.py.
- Fix reqeusts looks like a typo for requests in requirements.txt.
- Review vibecheck.lens.reliability.missing-healthcheck from the Reliability lens.
- Review vibecheck.lens.reliability.missing-outbound-timeout from the Reliability lens.

## Warnings

- The brief is incomplete because its inputs were incomplete.
