"""
Built-in scan profile definitions -- isolated, declarative data only.

Six named, built-in profiles: safe, standard, web, network, ci, full.
Each one bundles the four things a scan run actually needs decided up
front -- which scanner modules to run, how long to let each one run,
how fast to hit the target, and how to size the port sweep -- plus a
human-readable safety description explaining what tier of risk/noise
that combination represents.

## Isolation (read this before importing anything else into this file)

This module is intentionally as dependency-free as `app/engine/runner.py`'s
own stated boundary (see that file's docstring): stdlib only (`dataclasses`),
zero imports from `app.db`, `app.api`, `app.models`, `app.repositories`,
`app.config`, `app.cli`, SQLAlchemy, FastAPI, or even
`app.engine.scanners.registry` itself. Module names below are plain
strings, not imported from registry.py, so that this file has no import-
time dependency on the scanner package at all and can be imported,
inspected, or unit-tested completely on its own.

This is pure data. No validation, no merging with request-supplied
overrides, and no runtime wiring into `ScanContext` / `run_scan()` /
the CLI happens here -- all three are explicitly out of scope for this
module, by request. In particular:

- Nothing here checks that a given profile's `modules` are actually
  registered in `app.engine.scanners.registry.REGISTRY` at import time
  or otherwise -- that cross-check belongs to whatever validation layer
  gets built on top of this. (They were verified by hand against
  registry.py's current 23-module `MODULE_EXECUTION_ORDER` at the time
  this file was written -- see the module list in that file's own
  docstring for the authoritative count. If a module is ever
  added/removed there, these profiles are NOT automatically kept in
  sync; same "keep in sync by hand" situation `app/models/scan_profile.py`
  already documents for its own `_VALID_MODULE_KEYS`.)
- Nothing here constructs a `RateLimiter` (`app/cli/throttle.py`) or a
  `ScanContext` -- `requests_per_second` is expressed in exactly the
  same units `RateLimiter.__init__` and the CLI's `--rate-limit` option
  already use, so that whoever wires this up can pass it straight
  through, but no such object is built in this file.
- Nothing here reads or writes `settings.SCAN_MODULE_TIMEOUT_SECONDS`
  -- `module_timeout_seconds` is this profile's suggested value for
  that same parameter, expressed in the same units `run_scan(context,
  timeout=...)` already expects, not a live settings override.
- `port_scan_mode` uses exactly the three literal values
  `port_scanner.py`'s own `run()` already checks
  (`context.scan_options["port_scan_mode"]` against `"fast"` /
  `"standard"` / `"thorough"`, falling back to `"standard""` otherwise)
  -- not an invented vocabulary. It is `None` for any profile that
  doesn't include `"port_scanner"` in its `modules` at all, since a
  port-scan mode is meaningless when port_scanner isn't going to run.

## Field meanings

- `name`: short slug, matches this profile's key in `BUILTIN_PROFILES`.
  Kept as its own field (not just relied on via the dict key) so a
  single `ScanProfileDefinition` remains self-describing if it's ever
  extracted or serialized on its own -- same reasoning every
  `ScannerModule` subclass already applies to its own `name` attribute.
- `display_name`: short human-readable label for UI/CLI display.
- `modules`: ordered tuple of scanner module key strings. Order here
  is for readability only -- whoever wires this up is expected to
  filter/reorder against the real `MODULE_EXECUTION_ORDER`, not treat
  this tuple's order as authoritative execution order.
- `module_timeout_seconds`: suggested per-module timeout, in seconds.
- `requests_per_second`: suggested request-rate ceiling. `None` means
  "no throttling", matching `RateLimiter`/`--rate-limit`'s own None
  semantics exactly (not zero, and not "unset/use some default").
- `port_scan_mode`: `"fast"` / `"standard"` / `"thorough"` / `None`
  (`None` only when `"port_scanner"` isn't in `modules`).
- `safety_description`: human-readable explanation of this profile's
  risk/noise tier and intended use -- for display to whoever is about
  to launch a scan with it, not machine-parsed.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfileDefinition:
    name: str
    display_name: str
    modules: tuple[str, ...]
    module_timeout_seconds: int
    requests_per_second: float | None
    port_scan_mode: str | None
    safety_description: str


# --- safe -------------------------------------------------------------
# Passive/read-only reconnaissance only: DNS, an intentionally narrow
# "fast" port sweep (a fixed list of ~20 well-known ports, not a full
# 1-65535 or even 1-1000 range), service/technology/header/TLS
# fingerprinting, and mail-security record checks. No directory/file
# brute forcing, no injection or exploit-style testing of any kind.
# Lowest request volume and longest gap between requests of any
# profile here.
_SAFE_MODULES: tuple[str, ...] = (
    "dns_scanner",
    "port_scanner",
    "service_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "email_security_scanner",
)

SAFE = ScanProfileDefinition(
    name="safe",
    display_name="Safe (passive recon only)",
    modules=_SAFE_MODULES,
    module_timeout_seconds=60,
    requests_per_second=5.0,
    port_scan_mode="fast",
    safety_description=(
        "Passive, read-only reconnaissance: DNS records, a narrow well-known-port sweep, "
        "service/technology/header/TLS fingerprinting, robots.txt, and mail-security (SPF/"
        "DKIM/DMARC) records. No directory or file brute forcing, no injection payloads, no "
        "exploit-style testing of any kind. The lowest-noise, lowest-risk profile here -- "
        "still requires authorization to scan the target, but has the smallest footprint if "
        "something goes wrong."
    ),
)


# --- standard -----------------------------------------------------------
# Everyday balanced scan: safe's recon set, plus directory/sensitive-file
# discovery, the two most common vulnerability classes (SQLi, XSS),
# HTTP method/CSRF/open-redirect/API-surface checks. Deliberately still
# excludes the heavier exploit-style categories (SSRF, IDOR, command
# injection, XXE, SSTI, insecure deserialization) reserved for `web`/`full`.
_STANDARD_MODULES: tuple[str, ...] = _SAFE_MODULES + (
    "crawler_scanner",
    "directory_scanner",
    "sensitive_file_scanner",
    "sqli_scanner",
    "xss_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "api_security_scanner",
    "csrf_scanner",
    "backup_exposure_scanner",
    "file_upload_scanner",
    "session_security_scanner",
    "graphql_scanner",
    "cve_correlation_scanner",
)

STANDARD = ScanProfileDefinition(
    name="standard",
    display_name="Standard (balanced default)",
    modules=_STANDARD_MODULES,
    module_timeout_seconds=60,
    requests_per_second=8.0,
    port_scan_mode="standard",
    safety_description=(
        "Balanced, general-purpose scan: everything in Safe, plus directory/sensitive-file "
        "discovery, the two most common web vulnerability classes (SQL injection, XSS), and "
        "HTTP method/CSRF/open-redirect/API-surface checks. Sends real probe requests and "
        "brute-forces common paths, so it's noisier than Safe and shows up in logs -- still "
        "excludes the heavier exploit-style categories (SSRF, IDOR, command injection, XXE, "
        "SSTI, insecure deserialization). A reasonable default for an authorized routine scan."
    ),
)


# --- web ------------------------------------------------------------
# Every application-layer module (all 23 registered modules minus the
# 3 that operate below the HTTP layer: dns_scanner, port_scanner,
# service_scanner). Includes every exploit-style/injection category.
# No network/infrastructure recon at all -- pair with `network` for
# full coverage of both layers.
_WEB_MODULES: tuple[str, ...] = (
    "crawler_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "directory_scanner",
    "sensitive_file_scanner",
    "sqli_scanner",
    "xss_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "email_security_scanner",
    "api_security_scanner",
    "csrf_scanner",
    "ssrf_scanner",
    "idor_scanner",
    "command_injection_scanner",
    "xxe_scanner",
    "ssti_scanner",
    "insecure_deserialization_scanner",
    "backup_exposure_scanner",
    "default_credential_scanner",
    "file_upload_scanner",
    "session_security_scanner",
    "graphql_scanner",
    "cve_correlation_scanner",
)

WEB = ScanProfileDefinition(
    name="web",
    display_name="Web (full application-layer testing)",
    modules=_WEB_MODULES,
    module_timeout_seconds=90,
    requests_per_second=8.0,
    port_scan_mode=None,  # port_scanner is not part of this profile
    safety_description=(
        "Comprehensive application-layer testing: every registered HTTP-facing module, "
        "including every exploit-style/injection category (SQLi, XSS, SSRF, IDOR, command "
        "injection, XXE, SSTI, insecure deserialization). No network/infrastructure recon "
        "(no DNS, no port sweep, no service fingerprinting) -- pair with the Network profile "
        "for full-stack coverage. Intended for an authorized web-application penetration "
        "test, not casual or production use without sign-off; exploit-style modules "
        "deliberately probe for real weaknesses, not just fingerprint the target."
    ),
)


# --- network ----------------------------------------------------------
# Infrastructure/network-layer recon only: DNS, a thorough port sweep,
# service banner-grabbing, TLS configuration, and mail-security
# records. No HTTP application testing, no brute forcing, no injection
# attempts -- pair with `web` for full coverage of both layers.
_NETWORK_MODULES: tuple[str, ...] = (
    "dns_scanner",
    "port_scanner",
    "service_scanner",
    "tls_scanner",
    "email_security_scanner",
    "dns_zone_transfer_scanner",
    "exposed_service_scanner",
    "smtp_relay_scanner",
    "ftp_scanner",
    "cve_correlation_scanner",
)

NETWORK = ScanProfileDefinition(
    name="network",
    display_name="Network (infrastructure-layer recon)",
    modules=_NETWORK_MODULES,
    module_timeout_seconds=120,
    requests_per_second=10.0,
    port_scan_mode="thorough",
    safety_description=(
        "Infrastructure/network-layer recon only: DNS records, a thorough port sweep "
        "(ports 1-10000 plus MongoDB's 27017, per port_scanner.py's own 'thorough' mode), "
        "service/banner fingerprinting, TLS configuration, and mail-security (SPF/DKIM/"
        "DMARC) records. No HTTP application testing, no directory/file brute forcing, no "
        "injection attempts. The thorough port sweep is slower and noisier at the TCP layer "
        "than Safe's narrow sweep -- pair with the Web profile for full-stack coverage."
    ),
)


# --- ci ----------------------------------------------------------------
# Fast, low-noise, deterministic checks sized for a CI/CD pipeline
# against staging/ephemeral targets: real fingerprinting/config checks
# that rarely flake, a narrow port sweep, a short per-module timeout
# to keep pipeline runtime predictable. Skips slow brute-force
# (directory/sensitive-file discovery) and every exploit-style/
# injection category, both for speed and because a CI run against a
# throwaway environment is a poor place for noisy exploit attempts.
_CI_MODULES: tuple[str, ...] = (
    "dns_scanner",
    "port_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "email_security_scanner",
    "csrf_scanner",
)

CI = ScanProfileDefinition(
    name="ci",
    display_name="CI (fast pipeline checks)",
    modules=_CI_MODULES,
    module_timeout_seconds=20,
    requests_per_second=20.0,
    port_scan_mode="fast",
    safety_description=(
        "Fast, low-noise, deterministic checks sized for a CI/CD pipeline step: "
        "fingerprinting and configuration checks (headers, TLS, HTTP methods, CSRF/redirect "
        "hygiene, mail-security records) that rarely produce flaky results, plus a narrow "
        "port sweep. Deliberately skips slow directory/sensitive-file brute forcing and every "
        "exploit-style/injection category -- both to keep pipeline runtime short and "
        "predictable, and because an automated pipeline run against a shared or ephemeral "
        "staging target is a poor place for noisy exploit attempts. Not a substitute for a "
        "Standard/Web/Full scan before a real release decision."
    ),
)


# --- full ---------------------------------------------------------------
# Every registered module (23/23), thorough port sweep, unthrottled by
# default (matching the CLI's own `--rate-limit` None-means-unthrottled
# semantics) -- the maximal-coverage, maximal-noise profile.
_FULL_MODULES: tuple[str, ...] = (
    "dns_scanner",
    "port_scanner",
    "service_scanner",
    "technology_scanner",
    "header_scanner",
    "security_header_scanner",
    "tls_scanner",
    "robots_scanner",
    "directory_scanner",
    "sensitive_file_scanner",
    "sqli_scanner",
    "xss_scanner",
    "http_method_scanner",
    "open_redirect_scanner",
    "email_security_scanner",
    "api_security_scanner",
    "csrf_scanner",
    "ssrf_scanner",
    "idor_scanner",
    "command_injection_scanner",
    "xxe_scanner",
    "ssti_scanner",
    "insecure_deserialization_scanner",
    "dns_zone_transfer_scanner",
    "exposed_service_scanner",
    "backup_exposure_scanner",
    "smtp_relay_scanner",
    "default_credential_scanner",
    "file_upload_scanner",
    "session_security_scanner",
    "ftp_scanner",
    "graphql_scanner",
    "cve_correlation_scanner",
    "crawler_scanner",
)

FULL = ScanProfileDefinition(
    name="full",
    display_name="Full (every module, maximal coverage)",
    modules=_FULL_MODULES,
    module_timeout_seconds=180,
    requests_per_second=None,
    port_scan_mode="thorough",
    safety_description=(
        "Every registered scanner module (network + application layer, including every "
        "exploit-style/injection category) with a thorough port sweep and no request-rate "
        "throttling by default -- the same 'None = unthrottled' behavior the CLI's own "
        "--rate-limit flag already defaults to. This is the most invasive, highest-noise "
        "profile defined here: only run it against a target you are explicitly authorized to "
        "test aggressively, and consider applying a rate limit via runtime configuration even "
        "though this profile's own default is unthrottled."
    ),
)


BUILTIN_PROFILES: dict[str, ScanProfileDefinition] = {
    "safe": SAFE,
    "standard": STANDARD,
    "web": WEB,
    "network": NETWORK,
    "ci": CI,
    "full": FULL,
}
