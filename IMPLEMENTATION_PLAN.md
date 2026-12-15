# ReconIQ Implementation Plan

**Status:** Phase 0 implementation in progress on
`feature/phase-0-runtime-bootstrap`.

This plan turns the current code and documentation review into ordered,
reviewable stages. Complete each stage's exit criteria before moving to the
next. Until the security gates in Stage 1 are met, active fuzzing must remain
disabled and the service must not be exposed as a general-purpose scanner.

## Guiding decisions

- Make `backend/` the Python import root and use package-qualified imports.
- Keep Streamlit and FastAPI as separate entry points while reusing the same
  pipeline and persistence layer.
- Treat persisted scan sessions as the source of truth for status and results.
- Treat all target-derived content as untrusted data; structural controls and
  evidence grounding are primary defenses. Keep regex prompt checks as
  telemetry, not as the security boundary.
- Do not claim a scan is queued unless it is held by a real queue or rejected
  explicitly.
- Fail visibly on operational errors; do not silently drop scans or findings.

## Stage 0: Restore boot and establish a runnable baseline (P0)

### Work

- [x] Fix `backend/services/scan_session.py`: correct the SQLAlchemy import,
  use `Table`/`Column`, remove the stray character, repair `list_sessions`,
  and avoid shadowing the session factory in `save_session`.
- [x] Fix `backend/services/monitored_sites.py`: correct indentation and
  database references in `add_site`, and use the actual `row_to_dict`
  function.
- [x] Fix `backend/api/routes/reports.py`: correct indentation and spelling,
  import the response/exception types, call the actual S3 presigning
  function, and declare report paths with the required leading slash.
- [x] Normalize imports across agents, `pipeline.py`, API routes, and services
  for the `backend/` package layout. Resolve the `ui/` import boundary so
  both entry points can reach the Streamlit pages without relying on the
  current working directory.
- [x] Replace `SIGALRM` timeouts in the crawler, auth crawler, and fuzzer with
  a timeout mechanism that works from worker threads and on Windows. Ensure a
  timed-out operation terminates or is safely abandoned and reports a clear
  stage error.
- [x] Consolidate dependencies into one pinned, deployment-appropriate
  requirements file. Add `groq`; pin `torch`; remove `pgvector`, `pandas`,
  and `plotly` if repository-wide usage confirms they are unused. Keep
  dependencies required by the UI and backend.
- [x] Split the mixed `backend/app.py` entry point into `backend/api/main.py`
  and a root Streamlit entry point, preserving route and page behavior.
- [x] Rename `backend/deployment/DockerFile` to `Dockerfile`; fix Compose build
  context and command; pass required runtime environment variables; add
  LocalStack bucket initialization and a database healthcheck/gating before
  `init_db()` runs.
- [x] Remove import-time Streamlit execution and avoid import-time database
  initialization where needed to make app startup deterministic.

### Exit criteria

- [x] Python modules compile and imports work from the documented launch
  commands.
- [x] The API starts independently of Streamlit; the UI starts independently
  of the API.
- [ ] Compose builds from a clean checkout, waits for the database, initializes
  the object-store bucket, and exposes the configured services.
- [x] Add a smoke test that boots the API, checks `/health`, and runs one
  deterministic scan through a completed persisted session using fake LLM and
  TinyFish adapters. The test must not make external network calls.

## Stage 1: Establish safe request and target boundaries (P2 security gates)

Complete this stage before enabling scan or fuzzing endpoints for untrusted
users. Any temporarily disabled capability should return an explicit,
actionable response rather than pretending to run.

### Work

- [x] Keep active form fuzzing disabled until target-scoped authorization is
  implemented, and bind Compose-published services to loopback while the API
  lacks authentication and tenant isolation.
- [ ] Replace the client-asserted `fuzzing_authorized` boolean and
  `md5(url)` authorization ID with verifiable, target-scoped authorization.
  Bind authorization to the requester, target, permitted test class, and
  validity window; audit its use. If ownership/authorization cannot be
  established, disable active fuzzing.
- [ ] Remove destructive payloads, including `1; DROP TABLE users--`.
  Correct the fuzzer's unauthorized branch so it does not run probes, use the
  configured safe-probe set, and impose a strict per-scan request/agent-run
  budget. Do not let an LLM alone decide that a target is vulnerable.
- [ ] Enforce crawl scope at every URL enqueue and request: same-origin by
  default, with redirects revalidated. Do not mark rate-limited URLs visited
  until they can be retried; prevent relative or off-domain URLs from entering
  the queue.
- [ ] Harden target validation against SSRF: require HTTP(S), reject empty or
  malformed hosts, resolve and validate IPv4/IPv6 addresses, and re-check
  resolved destinations to reduce DNS-rebinding risk.
- [ ] Validate webhook destinations using the same SSRF protections at save
  and send time. Validate the "Test webhook" endpoint as well.
- [ ] Keep untrusted form actions, fields, page content, credentials, and
  cookies out of interpolated agent instructions. Pass them as bounded,
  structured data with explicit separation; do not put passwords or cookies
  into goal text or logs.
- [ ] Sanitize and bound page-derived data before triage and report prompts,
  and ground generated findings in retained evidence. Treat prompt-guard
  regexes as detection/telemetry only.
- [ ] Redact exposed secrets before persistence, model calls, UI rendering,
  and report generation. Store only the minimum necessary masked evidence.
- [ ] Escape untrusted strings in Streamlit HTML output; avoid raw
  `unsafe_allow_html` rendering of findings, URLs, titles, and agent audit
  text.
- [ ] Add authentication, authorization, and tenant scoping before exposing
  session/report/monitor operations. Scope destructive actions such as
  `clear_all_sessions`; stop logging presigned URLs and protect their
  distribution.

### Exit criteria

- [ ] Tests demonstrate rejection of malformed, private, IPv6-local, and
  redirect-to-private targets, plus invalid webhook destinations.
- [ ] Tests prove unauthorized requests cannot trigger active probes and
  authorization cannot be reused for a different target or requester.
- [ ] Tests demonstrate crawl requests stay within the configured origin and
  rate-limited URLs remain retryable.
- [ ] No raw secrets or unescaped attacker-controlled strings appear in
  persisted records, logs, UI output, or generated reports.
- [ ] Authorization and access-control decisions are auditable and
  tenant-scoped.

## Stage 2: Correct scan lifecycle and persisted results (P1)

### Work

- [ ] Fix completion and failure persistence in `backend/pipeline.py` so
  status, `completed_at`, and `error_message` are saved from the updated
  session rather than overwritten by a stale in-memory object.
- [ ] Validate targets and acquire the actual execution slot before consuming
  rate-limit quota or creating a session. Ensure every rejection or early
  return either creates no session or persists a terminal status and reason.
- [ ] Define and implement honest concurrency semantics: either a real bounded
  queue with observable queued/running/rejected states, or explicit rejection
  when capacity is unavailable. Remove README/API claims of silent queuing if
  no queue is implemented.
- [ ] Fix `backend/api/routes/health.py` status comparisons to use enum values
  consistently and make history retrieval support the requested range rather
  than silently capping at 20.
- [ ] Make monitored-site diffing compare against the previous persisted scan.
  Update only the site being scanned; do not upsert a stale full-list
  snapshot. Preserve removals and pauses, and advance `next_scan` after both
  successful and failed attempts.
- [ ] Start the monitor scheduler as part of application lifecycle rather
  than as a side effect of opening the Monitor page. Give scheduled scans a
  separate, explicit quota policy.
- [ ] Fix scan diff identity to use a stable finding fingerprint rather than
  LLM-authored titles.
- [ ] Make `output_validator` tolerate missing optional keys, coerce supported
  confidence representations safely, reject invalid values explicitly, and
  handle duplicate finding IDs without overwriting verification results.
- [ ] Make triage summary counts deterministic from the resulting findings.
  Validate chain and triaged finding IDs against input IDs. Deduplicate using
  stable identity/evidence and confidence/verification—not CVSS alone.
- [ ] Ensure `prompt_guard` role patterns match actual role-boundary syntax,
  not substrings such as `filesystem:` or `user:pass@host`. Sanitize crawl
  data once and avoid duplicate timestamped detections.

### Exit criteria

- [ ] Completed and failed scans persist terminal status, completion time,
  and failure details correctly; dashboard, reports, audit, and history read
  the same persisted records.
- [ ] Invalid, rate-limited, or capacity-rejected scans do not leave zombie
  queued/running rows or consume quota before admission.
- [ ] Monitor tests cover new/resolved/unchanged findings, deleted/paused
  sites, and failed runs.
- [ ] Validator and triage tests cover missing keys, string confidence,
  duplicate IDs, invalid references, and distinct findings at the same
  location.
- [ ] Prompt-guard tests cover benign substring lookalikes and ensure a
  single sanitation pass yields non-duplicated detection counts.

## Stage 3: Make evidence flow through agents and harden model outputs (P1)

### Work

- [ ] Fix `backend/services/scan_context.py` cross-reference hints to consume
  the actual fuzz summary shape (including finding counts) and available auth
  data. Initialize skipped-stage values and avoid unbound variables; use
  structured recon field data rather than a mismatched "form fields" key.
- [ ] Pass bounded, structured fuzz and auth results—including XSS findings,
  IDOR hints, and admin-panel evidence—to detection and downstream triage.
- [ ] Give the verifier relevant crawl evidence and require evidence-grounded
  verification. Route verification through a suitably independent model or
  provider; do not describe same-model self-review as independent.
- [ ] Collect real response headers, cookie attributes, and TLS observations
  through the controlled crawler so missing-header and transport findings
  are based on measurements, not HTML-only inference.
- [ ] Supply actual prior scan history to report generation before asking for
  risk-trend context; omit the trend claim when no comparison data exists.
- [ ] Define an explicit credential/cookie input contract for authenticated
  crawling. If no safe UI/API path and secure handling are implemented, keep
  auth crawling disabled rather than launching unauthenticated runs.
- [ ] Implement provider selection in `model_router` (including the existing
  provider routing hook) or remove unsupported Bedrock labeling. Ensure
  configured fallback models match documented capability and routing.
- [ ] Add bounded retries with backoff and request timeouts for transient
  model errors such as 429s. Surface exhausted retries as explicit stage
  failures.
- [ ] Handle truncation: inspect finish reasons, use size-aware structured
  output/chunking, and never slice serialized JSON at arbitrary character
  counts. Route triage to an adequately capable model with an appropriate
  token budget.
- [ ] Ensure `provider` routing metadata is honored and configuration errors
  are visible.

### Exit criteria

- [ ] Integration tests prove fuzz/auth signals reach detection and triage,
  including the relevant cross-reference hints.
- [ ] Skipping fuzz or auth stages does not crash recon or detection.
- [ ] Findings about headers, cookies, or TLS include observed evidence or
  are omitted.
- [ ] Truncated model responses are detected and retried, safely continued, or
  surfaced as errors; they are never silently parsed as complete.
- [ ] Model retry, timeout, provider-selection, fallback, and exhausted-error
  paths are covered with mocked clients.

## Stage 4: Repair API, frontend, and user-facing workflows (P1)

### Work

- [ ] Return proper HTTP status codes for missing sessions/reports and other
  not-found cases; do not encode errors in successful responses.
- [ ] Return JSON objects from `/results`, not JSON-encoded strings, and
  prevent result access before the session is complete (or return an explicit
  in-progress response).
- [ ] Configure CORS for explicit allowed frontend origins.
- [ ] Implement the history endpoint used by `frontend/src/lib/api.ts` or
  change the client to the supported route.
- [ ] Make the Next.js rewrite safe when `NEXT_PUBLIC_API_URL` is unset, with
  a documented local default or a clear build-time validation error.
- [ ] Wire example buttons and Monitor "Scan Now" to the actual input state
  using the UI framework's supported prefill mechanism.
- [ ] Handle a newly monitored site's null `last_scan` value in the Monitor
  page.
- [ ] Make Reports read report records from the configured S3/report store,
  using scan/session identity rather than URL so rescans do not overwrite
  each other.
- [ ] Ensure the auto-crawler retries rate-limited URLs, enforces same-origin
  scope, isolates state per user/session, and does not write
  `scan_history.json`.
- [ ] Move fuzzer logging before the terminal completion event so logs are
  available for completed scans.

### Exit criteria

- [ ] API contract tests cover not-found, in-progress, completed, and failed
  scan responses and validate response JSON shape.
- [ ] Frontend build succeeds with and without `NEXT_PUBLIC_API_URL`.
- [ ] UI smoke tests cover example URL prefill, a newly added monitored site,
  report retrieval for repeated scans of one URL, and auto-crawler scope.

## Stage 5: Reconcile documentation, schema, and maintainability (P3)

### Work

- [ ] Update README and `ARCHITECTURE.md` to match the actual directory
  structure, database, report store, queue/concurrency behavior, model
  routing, and run commands. Remove obsolete `python-app/`, SQLite/JSON,
  single-flight, and qwen claims where they do not match implementation.
- [ ] Standardize the project name and remove stale `scoutai` strings from
  probes, auth IDs, and user-facing text.
- [ ] Choose one schema source of truth and add versioned migrations. Remove
  duplicate schema definitions from `infra/schema.sql`, SQLAlchemy metadata,
  and inline DDL as appropriate. Use typed timestamp/JSON columns where
  supported.
- [ ] Add `.env.example` containing variable names and safe placeholders only.
  Load configuration through a testable settings layer; avoid mandatory
  `os.environ[...]` reads at module import.
- [ ] Defer heavyweight `sentence-transformers`/`torch` imports until the
  semantic-dedup feature is used, or replace that dependency with a justified
  lighter approach. Keep startup and container size within an agreed budget.
- [ ] Clarify the `report_md` data contract so it cannot ambiguously contain
  either an S3 key or inline Markdown.
- [ ] Add CI for formatting/linting, type checks where configured, unit tests,
  and the Stage 0 smoke test. Keep test defaults isolated from production
  services and external model providers.

### Exit criteria

- [ ] Setup, architecture, API, and deployment documentation match the
  tested repository behavior.
- [ ] A clean environment can configure and run the test suite without real
  credentials or network access.
- [ ] Schema changes are migration-backed and repeatable.
- [ ] CI runs the focused checks and smoke test on each change.

## Suggested implementation order

1. Stage 0: repair imports/startup and create a deterministic smoke-test seam.
2. Stage 1: enforce target, authorization, data-handling, and access-control
   gates before enabling active scanning for untrusted callers.
3. Stage 2: fix persistence and admission semantics so scan state is reliable.
4. Stage 3: wire evidence and make model behavior resilient and measurable.
5. Stage 4: align API/frontend workflows with the corrected contracts.
6. Stage 5: reconcile documentation and establish migration/CI hygiene.

Stages 2–4 may be developed in parallel only after Stage 0's package and
entry-point structure is stable. Stage 1 security gates remain prerequisites
for exposing affected capabilities, regardless of implementation order.
