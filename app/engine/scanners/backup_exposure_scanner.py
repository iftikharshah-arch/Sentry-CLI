"""Backup-file and version-control-directory exposure checks.

A distinct, larger-scoped sibling to sensitive_file_scanner.py (not an
edit to it -- that file is owned by a different assignment). Covers
two related-but-separate exposure classes:

1. Version-control metadata directories left reachable over HTTP
   (.git/config, .git/HEAD, .svn/entries, .hg/hgrc) -- these can leak
   an application's entire source history, including past secrets,
   not just its current file tree.
2. Backup/temp files created by editors or ad-hoc deploy scripts next
   to a live config file (config.php.bak, wp-config.php~, .env.bak,
   web.config.old, settings.py.swp, ...) -- built combinatorially from
   a short list of sensitive base filenames x a short list of backup
   extensions, so the coverage is easy to extend later without a
   per-combination hardcode.

Same evidentiary standard as sensitive_file_scanner.py: an HTTP 200 is
only an accessibility signal. A finding requires the response to also
differ from the site's soft-404 template AND match a content signature
specific to what we're claiming was found, reproduced on a second
request. Response bodies are inspected in memory only, never
persisted -- raw_data stores metadata (path, status, matched signature,
whether a secret-looking pattern was seen) never the body itself.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from dataclasses import dataclass
from difflib import SequenceMatcher

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect

# --- Version-control paths -------------------------------------------------
# Each entry maps a path to the content-validator used to confirm it's
# genuinely VCS metadata and not a soft-404/custom-error page that
# happens to return 200. Kept to the well-known, high-signal entry
# point per system (the file most likely to exist and be structurally
# distinctive) rather than trying to enumerate every file under each
# VCS directory.
_VCS_PATHS = (".git/config", ".git/HEAD", ".svn/entries", ".hg/hgrc")

# --- Backup/temp file combinatorics -----------------------------------------
# Sensitive base filenames: config files whose *live* version already
# contains credentials/secrets, so a stray backup copy is meaningfully
# worse than a backup of arbitrary source.
_SENSITIVE_BASENAMES = (
    "config.php", "wp-config.php", ".env", "web.config", "settings.py",
    "database.php", "configuration.php", "config.inc.php", "appsettings.json",
    ".htpasswd", "config.yml", "config.yaml", "secrets.yml",
)

# Backup/temp extensions/suffixes editors and deploy scripts commonly
# leave behind. Applied as a straight suffix append to each basename
# above -- e.g. "config.php" + ".bak" -> "config.php.bak".
_BACKUP_SUFFIXES = (".bak", ".old", ".orig", ".save", "~", ".swp", ".copy", ".tmp")

_BACKUP_FILE_PATHS = tuple(f"{name}{suffix}" for name in _SENSITIVE_BASENAMES for suffix in _BACKUP_SUFFIXES)

_ALL_PATHS = _VCS_PATHS + _BACKUP_FILE_PATHS

_DYNAMIC_TOKEN_RE = re.compile(r"(?:[0-9a-f]{16,}|\b\d{10,}\b|vscan-missing-[a-z0-9-]+)", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<\s*(?:!doctype|html|head|body|title|script)\b", re.IGNORECASE)

# Deliberately narrow secret-shaped patterns for the backup-file
# content upgrade (MEDIUM -> HIGH). These are heuristics, not proof of
# a live, valid credential -- kept in raw_data as "secret_pattern_matched"
# rather than claimed as a confirmed working credential anywhere in
# finding text.
_SECRET_PATTERNS = (
    # Covers both plain assignment (DB_PASSWORD = 'x') and PHP-style
    # define('DB_PASSWORD', 'x') / array('db_password' => 'x') shapes --
    # the name may be immediately followed by a closing quote before
    # the separator, not just the separator directly.
    re.compile(r"(?:db_password|database_password)['\"]?\s*(?:=>|,|[:=])\s*['\"]?[^\s'\";]{3,}", re.IGNORECASE),
    re.compile(r"(?:api[_-]?key|secret[_-]?key|access[_-]?key)['\"]?\s*(?:=>|,|[:=])\s*['\"]?[A-Za-z0-9/+_-]{12,}", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key ID shape
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
    re.compile(r"mysqli?:\/\/[^\s'\"]+:[^\s'\"@]+@", re.IGNORECASE),  # DSN with embedded creds
)


@dataclass(frozen=True)
class _Validation:
    signature: str
    severity: str  # baseline severity before any secret-pattern upgrade


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _normalized_body(text: str) -> str:
    normalized = _DYNAMIC_TOKEN_RE.sub("<dynamic>", text.lower())
    return " ".join(normalized.split())[:32_768]


def _looks_like_soft_404(response: CappedResponse, baselines: list[CappedResponse]) -> bool:
    candidate = _normalized_body(response.text)
    for baseline in baselines:
        if not baseline.text:
            continue
        baseline_body = _normalized_body(baseline.text)
        same_type = _content_type(response) == _content_type(baseline)
        length_ratio = min(len(candidate), len(baseline_body)) / max(len(candidate), len(baseline_body), 1)
        similarity = SequenceMatcher(None, candidate, baseline_body, autojunk=False).ratio()
        if same_type and length_ratio >= 0.90 and similarity >= 0.90:
            return True
    return False


def _is_probably_html(response: CappedResponse) -> bool:
    return _content_type(response) in ("text/html", "application/xhtml+xml") or bool(
        _HTML_TAG_RE.search(response.text[:2_048])
    )


def validate_vcs_content(path: str, response: CappedResponse) -> _Validation | None:
    """Confirm a 200 for a VCS path actually looks like VCS internals."""
    text = response.text
    lower = text.lower()
    if not text or response.truncated or _is_probably_html(response):
        return None

    if path == ".git/config" and "[core]" in lower and "repositoryformatversion" in lower:
        return _Validation("Git configuration structure", "high")
    if path == ".git/HEAD" and re.search(r"^(?:ref:\s+refs/|[0-9a-f]{40}\s*$)", text.strip(), re.I):
        return _Validation("Git HEAD reference", "high")
    if path == ".svn/entries" and (text.strip().isdigit() or "dir\n" in lower):
        return _Validation("Subversion metadata structure", "high")
    if path == ".hg/hgrc" and re.search(r"^\[(?:paths|ui|extensions)\]", text, re.M | re.I):
        return _Validation("Mercurial configuration structure", "high")
    return None


def validate_backup_content(path: str, response: CappedResponse) -> _Validation | None:
    """
    Confirm a 200 for a backup-filename candidate actually looks like
    real config/source content rather than a generic app page. Any
    ordinary HTML response is rejected outright -- a backup file
    should not render as the site's normal template.
    """
    text = response.text
    lower = text.lower()
    if not text or response.truncated:
        return None
    if _is_probably_html(response):
        return None

    # Broad "this is config-shaped content" signals, deliberately loose
    # since backup filenames span many stacks (PHP/.NET/Python/YAML/
    # JSON/htpasswd) -- the base severity stays MEDIUM regardless of
    # which signal matched; only a detected secret pattern escalates it.
    looks_like_config = any(
        marker in lower
        for marker in (
            "<?php", "<configuration", "password", "secret", "define(",
            "$db_", "$config", "connectionstring", "api_key", "apikey",
        )
    ) or bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*\S+", text, re.M)) or bool(
        re.search(r"^[^:\s]+:(?:\$2[aby]\$|\$apr1\$|\{SHA\})", text, re.M)  # htpasswd hash line
    )
    if not looks_like_config:
        return None
    return _Validation(f"config/source-like content in {path}", "medium")


def _matched_secret_pattern(text: str) -> str | None:
    for pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            return pattern.pattern
    return None


class BackupExposureScanner(ScannerModule):
    name = "backup_exposure_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        findings: list[FindingCandidate] = []
        checked: list[dict] = []
        rejected_soft_404 = 0
        rejected_unverified = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            baselines: list[CappedResponse] = []
            for _ in range(2):
                token = secrets.token_hex(12)
                response = await safe_get(client, f"{base_url}/vscan-missing-{token}", follow_redirects=False, context=context)
                if response is not None:
                    baselines.append(response)

            semaphore = asyncio.Semaphore(settings.DIRECTORY_SCANNER_CONCURRENCY)

            async def check(path: str) -> dict:
                is_vcs = path in _VCS_PATHS
                async with semaphore:
                    await asyncio.sleep(settings.DIRECTORY_SCANNER_DELAY_SECONDS)
                    url = f"{base_url}/{path}"
                    response = await safe_get(client, url, follow_redirects=False, context=context)
                    if response is None or response.status_code != 200:
                        return {"path": path, "outcome": "not_accessible"}
                    if _looks_like_soft_404(response, baselines):
                        return {"path": path, "outcome": "soft_404"}

                    validator = validate_vcs_content if is_vcs else validate_backup_content
                    validation = validator(path, response)
                    if validation is None:
                        return {"path": path, "outcome": "content_unverified"}

                    repeated = await safe_get(client, url, follow_redirects=False, context=context)
                    if repeated is None or repeated.status_code != 200:
                        return {"path": path, "outcome": "not_reproducible"}
                    repeated_validation = validator(path, repeated)
                    if repeated_validation is None or repeated_validation.signature != validation.signature:
                        return {"path": path, "outcome": "not_reproducible"}

                    secret_pattern = None if is_vcs else _matched_secret_pattern(response.text)
                    severity = validation.severity
                    if secret_pattern is not None:
                        severity = "high"

                    if context.report_detail:
                        await context.report_detail(
                            f"{'Version-control' if is_vcs else 'Backup file'} exposure confirmed: "
                            f"/{path} ({validation.signature})"
                        )
                    return {
                        "path": path,
                        "outcome": "confirmed",
                        "kind": "vcs" if is_vcs else "backup_file",
                        "validation_signature": validation.signature,
                        "secret_pattern_matched": secret_pattern is not None,
                        "severity": severity,
                        "url": url,
                    }

            results = await asyncio.gather(*(check(path) for path in _ALL_PATHS))

            for result in results:
                outcome = result["outcome"]
                if outcome == "soft_404":
                    rejected_soft_404 += 1
                    continue
                if outcome in {"content_unverified", "not_reproducible"}:
                    rejected_unverified += 1
                    continue
                if outcome == "not_accessible":
                    continue

                checked.append(
                    {
                        "path": result["path"],
                        "kind": result["kind"],
                        "status_code": 200,
                        "validation_signature": result["validation_signature"],
                        "secret_pattern_matched": result["secret_pattern_matched"],
                        "severity": result["severity"],
                        "verification_status": "confirmed",
                    }
                )

                is_vcs = result["kind"] == "vcs"
                if is_vcs:
                    title = f"Version-control metadata exposed: /{result['path']}"
                    description = (
                        f"'/{result['path']}' returned HTTP 200 twice, differed from the site's not-found "
                        f"response, and matched the expected {result['validation_signature']}. This confirms "
                        "the version-control directory is reachable, which can allow reconstruction of the "
                        "application's full source history, including files or secrets no longer in the live "
                        "site. Response content was inspected in memory but was not stored."
                    )
                    confidence = "high"
                    detection_method = "content_signature_match_reproduced"
                else:
                    if result["secret_pattern_matched"]:
                        title = f"Backup file exposed with likely embedded secret: /{result['path']}"
                        description = (
                            f"'/{result['path']}' returned HTTP 200 twice, differed from the site's not-found "
                            f"response, and its content matched config/source-file structure ("
                            f"{result['validation_signature']}). The response body additionally matched a "
                            "credential/secret-shaped pattern (e.g. a password/API-key assignment or a private-"
                            "key header). This confirms the backup file is reachable and appears to contain "
                            "sensitive material; it does not confirm the credential is still valid. Response "
                            "content was inspected in memory but was not stored."
                        )
                        confidence = "high"
                    else:
                        title = f"Backup file exposed: /{result['path']}"
                        description = (
                            f"'/{result['path']}' returned HTTP 200 twice, differed from the site's not-found "
                            f"response, and its content matched config/source-file structure ("
                            f"{result['validation_signature']}). No obvious credential/secret pattern was "
                            "detected in the response, but a stray backup of a config/source file is itself a "
                            "disclosure risk. Response content was inspected in memory but was not stored."
                        )
                        confidence = "medium"
                    detection_method = "content_signature_match_reproduced"

                findings.append(
                    FindingCandidate(
                        category="version_control_exposure" if is_vcs else "backup_file_exposure",
                        title=title,
                        description=description,
                        severity=result["severity"],
                        evidence=f"GET {result['url']} -> 200 OK on two attempts; validated as {result['validation_signature']}",
                        confidence=confidence,
                        verification_status="confirmed",
                        finding_type="confirmed_exposure",
                        detection_method=detection_method,
                        affected_url=result["url"],
                    )
                )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "checked": checked,
                "checked_count": len(_ALL_PATHS),
                "vcs_paths_checked": len(_VCS_PATHS),
                "backup_paths_checked": len(_BACKUP_FILE_PATHS),
                "soft_404_baselines_collected": len(baselines),
                "rejected_soft_404_count": rejected_soft_404,
                "rejected_unverified_count": rejected_unverified,
            },
            summary=(
                f"{len(checked)} backup/version-control exposure(s) content-validated "
                f"({len(_ALL_PATHS)} paths checked); {rejected_soft_404} soft-404 response(s) and "
                f"{rejected_unverified} unverified response(s) suppressed."
            ),
            findings=findings,
        )
