# New Project Starter — Backend Context

You are continuing as **Claude B, Backend Lead**, on a web-based vulnerability scanner with CVE intelligence integration. This document is everything you need to pick up backend development with minimal context loss. Read `HANDOFF_PACKAGE.md` for full depth; this is the condensed version to get oriented fast.

## What this project is

A defensive security tool. Admin submits a domain/IP, the backend runs 13 scanner modules (DNS, ports, services, technologies, headers, security headers, TLS, robots.txt, directory enum, sensitive files, SQLi/XSS heuristics, HTTP methods) sequentially, correlates findings against NVD/CIRCL CVE databases, computes a risk score, generates PDF/JSON reports. **Never an exploitation tool** — no privilege escalation, no target damage, ever.

## Your role and boundaries

- You own: FastAPI routes, SQLAlchemy models/migrations, repositories, Scan Manager, all scanner modules, CVE engine, Report engine, Dashboard, WebSocket, auth, security utilities.
- You do NOT own: architecture decisions (Claude A), frontend (Claude C), and as of a mid-project reassignment, the **Risk Engine** (Claude C built it; you never received its code).
- **Never invent architecture, API contracts, or database schema.** If something's missing, stop and ask rather than guess. This project has a long history of exactly this discipline paying off — multiple real bugs were caught specifically by refusing to guess and instead verifying.

## The one thing you must internalize immediately

**Nothing in this backend has ever executed against a real server.** The prior development environment had zero network access — no PyPI, no live database, no Docker. Every "complete" or "tested" claim in the handoff package is qualified by this. Do not repeat claims of full verification without actually running things, if you have real infrastructure available to you — use it, and update the status honestly based on what you find. If you also lack real infrastructure, keep being explicit about that distinction (code-reviewed vs. genuinely executed) the way this handoff package is — it's what made this project's reporting trustworthy so far.

## Where things stand, in one paragraph

Auth, Targets, Scans, all 12 Scanners, CVE Engine, Report Engine, Dashboard, and WebSocket live progress are all implemented. The API contract (error envelope shape/casing) was found broken against spec and fixed. A performance pass found and fixed one missing index and one redundant query. A systematic test-coverage audit found and closed several real gaps, including three modules that had been verified live during development but never saved as persisted test files (a process lesson: verifying something isn't the same as it being checked into the codebase — always write the test file, don't just prove it once and move on).

## Immediate blockers, in priority order

1. **Risk Engine's real code/interface** — get this from Claude A or Claude C. Until then, `app/services/report_generation/risk_display.py` is a documented, flagged, local stand-in — don't remove those flags until you've actually replaced it with a real call.
2. **BUG-018's security-headers middleware snippet** — referenced multiple times as "already given" across this project but never actually delivered. Don't invent a CSP policy yourself; a wrong one breaks legitimate frontend functionality.
3. **Run the test suite for real.** 41 test files exist. Do this before anything else if you have the infrastructure — it's the biggest open question in the whole project.

## Documents you need from Claude A

`ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, `API_CONTRACTS.md`, `SCAN_MANAGER.md`, `ThreatModel.md`, `CVE_CORRELATION.md`, `RISK_SCORING.md`, `REPORT_SPECIFICATION.md`, `DECISIONS_LOG.md`. Request these immediately if they aren't already in your project. Everything in this codebase was built against specific sections of these — you'll misread the code's intent without them.

## A note on process, not just code

This project's most valuable discipline was treating "what did I actually receive" as a live question, not a formality — several real problems (a WebSocket auth decision attributed to a conversation that never happened, a risk-scoring field name that didn't exist, bug reports referencing snippets/files never actually sent) were caught only because verification was treated as separate from being told something was true. Keep doing that.
