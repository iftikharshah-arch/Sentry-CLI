"""
AI Intelligence domain (Claude A / AI Intelligence ownership).

Turns raw scanner/CVE data (owned by other domains -- Scanner Engine,
CVE Correlation) into human-readable explanations, executive/technical/
risk summaries, and prioritized remediation guidance.

This package owns:
  - `provider.py`       -- the LLMProvider protocol every backend implements.
  - `providers/`         -- OpenAI, local (OpenAI-compatible /chat/completions,
                             e.g. Ollama/LM Studio/vLLM), and Offline (fully
                             deterministic, template-based, zero network).
  - `factory.py`         -- picks a provider from Settings.AI_PROVIDER.
  - `prompts.py`          -- prompt construction, kept separate from providers.
  - `service.py`          -- AIIntelligenceService: the one entry point routes
                             call. Owns caching, fallback-on-error, and
                             assembling context from Finding/Scan rows into
                             plain dicts (never mutates or writes to other
                             domains' tables).

Explicit non-goals (out of scope for this package, per ADR-0014's carve-out
for rule-based recommendations.py -- that module is unrelated to this one
and is NOT touched here):
  - This package never overwrites app/services/report_generation/recommendations.py's
    deterministic templates. Its "prioritized remediation" output is additive
    AI narrative, surfaced through its own endpoints, not injected into the
    existing rule-based report path.
  - This package does not persist AI output to the database. Output is
    generated on demand and cached in-process (see service.py's TTL cache).
    A durable cache (its own table, its own migration) is a reasonable
    future enhancement but is deliberately NOT included here: it would mean
    inventing a new model/migration, which is called out instead in
    TRANSFER_PACKAGE.md as something Claude E / whoever owns migrations
    should sign off on first.
"""
