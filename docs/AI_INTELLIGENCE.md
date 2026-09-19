# AI Intelligence

**Ownership:** Claude A (AI Intelligence). This document describes a new,
additive feature domain layered on top of the locked v2 architecture. It does
not change any existing endpoint, model, migration, or page owned by another
domain.

## What this is

For every finding and every completed scan, the API can generate plain-language
AI content:

| Content | Endpoint | Audience |
|---|---|---|
| Finding explanation (what it is / business impact / technical impact / how attackers exploit it / mitigation) | `GET /api/v1/ai/findings/{finding_id}/explanation` | Anyone viewing a finding |
| Executive summary | `GET /api/v1/ai/scans/{scan_id}/executive-summary` | Leadership |
| Technical summary | `GET /api/v1/ai/scans/{scan_id}/technical-summary` | Engineers |
| Risk summary (explains the existing risk score/band, does not recompute it) | `GET /api/v1/ai/scans/{scan_id}/risk-summary` | Anyone |
| Prioritized remediation plan | `GET /api/v1/ai/scans/{scan_id}/remediation-plan` | Whoever actions findings |
| Provider status | `GET /api/v1/ai/status` | Frontend (shows active mode/health) |

All routes are read-only `GET`s, authenticated the same way as every other
route (`Depends(get_current_user)`), and access-checked with the exact same
"own it, or hold `VIEW_ALL_SCANS`" rule `reports.py`/`scans.py` already use —
no new permission was invented.

## Response shape

```json
{
  "content": "What it is: ...\n\nBusiness impact: ...",
  "provider": "openai | local | offline",
  "model": "gpt-4o-mini | llama3 | null",
  "degraded": false
}
```

`degraded: true` means the text came from the deterministic offline fallback,
not a live model — either because `AI_PROVIDER=offline` is configured, or
because the configured provider failed and the system degraded automatically
(see below). The frontend surfaces this as a "Basic mode" badge; it never
hides it.

## Three provider modes (`AI_PROVIDER` setting)

1. **`openai`** — calls the real OpenAI Chat Completions API. Requires
   `OPENAI_API_KEY`. Model via `OPENAI_MODEL` (default `gpt-4o-mini`).
2. **`local`** — calls any self-hosted server that speaks the same
   `/v1/chat/completions` shape (Ollama's OpenAI-compat mode, LM Studio,
   vLLM, text-generation-webui's openai extension). Configure
   `LOCAL_LLM_BASE_URL` / `LOCAL_LLM_MODEL`. No API key required unless your
   local server enforces one (`LOCAL_LLM_API_KEY`, optional).
3. **`offline`** (default) — zero network, zero secret, fully deterministic
   template-based output built from the same structured facts (finding
   title/severity/CVEs, scan risk score/band, etc.) that would otherwise be
   sent to a model. This is what makes the feature "future-proof / offline
   mode" per the spec, and is also why a fresh checkout works immediately
   with no configuration.

**Automatic fallback:** regardless of which mode is configured, if the
configured provider raises (timeout, bad key, model down, malformed
response), the service transparently falls back to the offline provider for
that single request rather than returning a 500. An AI panel being briefly
unavailable should never block someone from seeing their scan results.

## Where the code lives

```
backend/app/services/ai_intelligence/
  provider.py            # LLMProvider protocol, CompletionResult, AIProviderError
  prompts.py              # AITask enum + prompt rendering (system/user prompt per task)
  factory.py              # Settings.AI_PROVIDER -> concrete provider instance
  service.py              # AIIntelligenceService: context building, caching, fallback
  providers/
    openai_provider.py    # OpenAI Chat Completions over httpx
    local_llm_provider.py # Any OpenAI-compatible local server over httpx
    offline_provider.py   # Deterministic, zero-network fallback

backend/app/api/v1/ai_intelligence.py   # Routes
backend/app/schemas/ai_intelligence.py  # AIContentResponse / AIStatusResponse
```

Frontend:

```
frontend/src/types/ai.ts               # AIContent / AIStatus, mirrors the schemas above
frontend/src/api/ai.api.ts             # Plain GET wrappers
frontend/src/hooks/useAiIntelligence.ts # TanStack Query hooks, one per endpoint
frontend/src/components/ai/
  AiTextPanel.tsx          # Shared "Generate with AI" -> loading -> content/error shell
  AiFindingExplanation.tsx # Per-finding panel (used in ScanDetailPage's findings list)
  AiScanInsights.tsx       # Scan-level tabbed card: executive/technical/risk/remediation
                           # (used in ReportDetailPage)
```

Nothing here was auto-fetched on page load: every panel starts collapsed
behind a "Generate with AI" button. Each generation is a real backend call
(cached server-side, but still real latency/cost on a cache miss), so opening
a scan with many findings does not silently fire dozens of model calls.

## Explicit non-goals (by design, not oversight)

- **Does not touch `report_generation/recommendations.py`.** That module is
  deliberately rule-based per ADR-0014 ("AI-generated remediation suggestions"
  are named there as excluded from that specific module). This feature's
  remediation plan is additive AI narrative surfaced through its own
  endpoint/card, never injected into the existing deterministic report path.
- **No new database table or migration.** Generated content is cached
  in-process only (a plain dict with a TTL in `service.py`), not persisted.
  A durable cache would need its own model/migration and is deliberately left
  as a follow-up requiring sign-off — see `TRANSFER_PACKAGE.md`.
- **Never invents CVE/finding/scan data.** Every prompt is built strictly
  from context assembled out of existing Finding/CVE/Scan rows (the scan-level
  context reuses `report_generation/data_assembler.assemble()` directly rather
  than re-deriving risk fields a second time). The offline provider only ever
  echoes back facts already in that context.
- **Never returns exploit code or attack steps.** The system prompt
  explicitly instructs "how attackers exploit it" sections to justify risk at
  a conceptual level only, consistent with this being a defensive tool.

## Manual testing

1. Fresh `.env` with no `AI_*` overrides → `AI_PROVIDER` defaults to
   `offline`. Every endpoint above should return `degraded: true` content
   immediately, with no network calls.
2. Set `AI_PROVIDER=openai` + a real `OPENAI_API_KEY` → same endpoints should
   return `degraded: false`, `provider: "openai"`.
3. Point `AI_PROVIDER=local` at a real Ollama instance (`ollama serve`, then
   `LOCAL_LLM_BASE_URL=http://localhost:11434/v1`, `LOCAL_LLM_MODEL=llama3`)
   → same, `provider: "local"`.
4. Set `AI_PROVIDER=openai` with an intentionally invalid key → confirm the
   response still succeeds (200) with `degraded: true` (fallback engaged),
   not a 500.
5. Confirm a Standard User gets `404` (not `403`) calling any `/ai/scans/...`
   route for a scan they don't own, matching `reports.py`'s existing
   ownership-probing protection.
6. Frontend: open a Scan Detail page with findings → each finding's "AI
   Explanation" panel starts collapsed; clicking "Generate with AI" fetches
   independently per finding. Open a Report Detail page → the "AI
   Intelligence" card's four tabs each generate independently on click.
