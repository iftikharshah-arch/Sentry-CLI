"""Sensitive-file exposure checks with soft-404 and content validation.

An HTTP 200 response is only an accessibility signal.  A finding is emitted
only when the response differs from the site's not-found template, matches a
file-specific signature, and produces the same signature on a second request.
Response bodies are inspected in memory but never persisted.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from dataclasses import dataclass
from difflib import SequenceMatcher

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.scanners.wordlists import SENSITIVE_FILES
from app.engine.security.target_validation import revalidate_before_connect


_HTML_CONTENT_TYPES = ("text/html", "application/xhtml+xml")
_DYNAMIC_TOKEN_RE = re.compile(
    r"(?:[0-9a-f]{16,}|\b\d{10,}\b|vscan-missing-[a-z0-9-]+)", re.IGNORECASE
)
_HTML_TAG_RE = re.compile(r"<\s*(?:!doctype|html|head|body|title|script)\b", re.IGNORECASE)


@dataclass(frozen=True)
class _Validation:
    signature: str
    severity: str


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _normalized_body(text: str) -> str:
    """Normalize common per-request tokens before soft-404 comparison."""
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
    return _content_type(response) in _HTML_CONTENT_TYPES or bool(_HTML_TAG_RE.search(response.text[:2_048]))


def _validate_content(path: str, response: CappedResponse) -> _Validation | None:
    """Return a safe signature label only for content consistent with ``path``."""
    text = response.text
    lower = text.lower()
    prefix = text[:32]

    if not text or response.truncated:
        return None

    if path.endswith((".zip",)):
        return _Validation("ZIP file signature", "high") if prefix.startswith("PK") else None
    if path.endswith((".tar.gz", ".gz")):
        # CappedResponse decodes bytes, so accept either preserved or replacement-decoded gzip magic.
        return _Validation("gzip file signature", "high") if prefix.startswith(("\x1f\x8b", "\x1f�")) else None
    if path.endswith(".tar"):
        return _Validation("TAR archive header", "high") if len(text) > 262 and text[257:262] == "ustar" else None
    if path == ".DS_Store":
        return _Validation("DS_Store binary signature", "medium") if "Bud1" in prefix else None
    if path == ".git/index":
        # Gatekeeper Phase 3 (HANDOFF_claude5_recon_fingerprinting.md
        # section 2): this wordlist entry existed with no validator --
        # a genuinely exposed .git/index could never become a confirmed
        # finding, only "content_unverified", regardless of what the
        # target returned. Git's index file format is well-documented
        # and starts with a fixed 4-byte "DIRC" signature (the rest is
        # a binary version number + entry count + per-entry binary
        # records -- not worth parsing further here; the magic bytes
        # alone are a strong, low-false-positive signature no ordinary
        # web response would produce by coincidence). Same
        # replacement-decoded-bytes handling as the gzip check above,
        # since "DIRC" is pure ASCII and survives any single-byte-safe
        # decode unchanged regardless of the true encoding.
        return _Validation("Git index binary signature", "high") if prefix.startswith("DIRC") else None

    # Textual signatures must not accept an ordinary HTML fallback page.
    if _is_probably_html(response):
        return None

    if path.startswith(".git/"):
        if path == ".git/config" and "[core]" in lower and "repositoryformatversion" in lower:
            return _Validation("Git configuration structure", "high")
        if path == ".git/HEAD" and re.search(r"^(?:ref:\s+refs/|[0-9a-f]{40}\s*$)", text.strip(), re.I):
            return _Validation("Git HEAD reference", "high")
        if path == ".git/logs/HEAD" and re.search(r"^[0-9a-f]{40}\s+[0-9a-f]{40}\s+.+>\s+\d+\s+[+-]\d{4}\t", text, re.M):
            return _Validation("Git reflog structure", "high")
        return None

    if path == ".svn/entries" and (text.strip().isdigit() or "dir\n" in lower):
        return _Validation("Subversion metadata structure", "medium")
    if path == ".hg/hgrc" and re.search(r"^\[(?:paths|ui|extensions)\]", text, re.M | re.I):
        return _Validation("Mercurial configuration structure", "medium")
    if path == ".htpasswd" and re.search(r"^[^:\s]+:(?:\$2[aby]\$|\$apr1\$|\{SHA\})", text, re.M):
        return _Validation("password-hash file structure", "critical")
    if path == ".htaccess" and re.search(r"^(?:RewriteEngine|RewriteRule|AuthType|Options|<IfModule)\b", text, re.M | re.I):
        return _Validation("Apache configuration directives", "medium")
    if path == "web.config" and "<configuration" in lower:
        return _Validation("web.config XML structure", "high")

    if path.endswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")):
        if re.search(r"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----", text):
            return _Validation("private-key PEM/OpenSSH header", "critical")
        return None
    if path.endswith(".pub") and re.search(r"^(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-)\S*\s+[A-Za-z0-9+/=]+", text, re.M):
        return _Validation("SSH public-key structure", "medium")

    if path == ".aws/credentials":
        has_profile = bool(re.search(r"^\[[^]]+\]", text, re.M))
        has_access_key = bool(re.search(r"^aws_access_key_id\s*=\s*\S+", text, re.M | re.I))
        has_secret = bool(re.search(r"^aws_secret_access_key\s*=\s*\S+", text, re.M | re.I))
        return _Validation("AWS credentials structure", "critical") if has_profile and has_access_key and has_secret else None

    if ".env" in path:
        assignments = re.findall(r"^[A-Z_][A-Z0-9_]*\s*=\s*[^\r\n]*$", text, re.M | re.I)
        sensitive = re.search(r"^(?:DB_.*|DATABASE_URL|SECRET_KEY|API_KEY|.*PASSWORD.*)\s*=\s*\S+", text, re.M | re.I)
        if len(assignments) >= 2 or sensitive:
            severity = "high" if sensitive and not path.endswith(".example") else "medium"
            return _Validation("environment-assignment structure", severity)
        return None

    if path.endswith(".sql"):
        sql_markers = sum(marker in lower for marker in ("create table", "insert into", "-- mysql dump", "postgresql database dump"))
        return _Validation("SQL dump structure", "high") if sql_markers >= 2 else None
    if "docker-compose" in path:
        if re.search(r"^services\s*:\s*$", text, re.M) and re.search(r"^\s{2,}[\w.-]+\s*:\s*$", text, re.M):
            return _Validation("Docker Compose structure", "medium")
        return None
    if path.startswith("wp-config.php") or path.startswith("config.php") or path.endswith(".php.bak") or path.endswith(".php.old"):
        if "<?php" in lower and ("define(" in lower or "$db_" in lower or "$config" in lower):
            return _Validation("PHP configuration/source structure", "high")
        return None
    if path.endswith((".py.bak", ".py.old")):
        if re.search(r"^(?:from\s+\S+\s+import|import\s+\S+|[A-Z_]+\s*=)", text, re.M):
            return _Validation("Python source/configuration structure", "medium")

    # Generic .bak/.old/~ files and .gitignore cannot be authenticated by
    # filename alone. Leave them unreported unless a stronger validator is added.
    return None


def _body_fingerprint(response: CappedResponse) -> str:
    return hashlib.sha256(response.text.encode("utf-8", errors="replace")).hexdigest()


class SensitiveFileScanner(ScannerModule):
    name = "sensitive_file_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        findings: list[FindingCandidate] = []
        confirmed: list[dict] = []
        rejected_soft_404 = 0
        rejected_unverified = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            # Two independent baselines reduce the chance that a dynamic error
            # page happens to differ from one request and bypasses detection.
            baselines = []
            for _ in range(2):
                token = secrets.token_hex(12)
                response = await safe_get(client, f"{base_url}/vscan-missing-{token}", follow_redirects=False, context=context)
                if response is not None:
                    baselines.append(response)

            semaphore = asyncio.Semaphore(settings.DIRECTORY_SCANNER_CONCURRENCY)

            async def check(path: str) -> tuple[str, str, _Validation | None, CappedResponse | None]:
                async with semaphore:
                    await asyncio.sleep(settings.DIRECTORY_SCANNER_DELAY_SECONDS)
                    url = f"{base_url}/{path}"
                    response = await safe_get(client, url, follow_redirects=False, context=context)
                    if response is None or response.status_code != 200:
                        return path, "not_accessible", None, response
                    if _looks_like_soft_404(response, baselines):
                        return path, "soft_404", None, response
                    validation = _validate_content(path, response)
                    if validation is None:
                        return path, "content_unverified", None, response

                    # Reproduce the result. Matching the validator and body hash
                    # prevents transient challenge/error pages from becoming findings.
                    repeated = await safe_get(client, url, follow_redirects=False, context=context)
                    if repeated is None or repeated.status_code != 200:
                        return path, "not_reproducible", None, repeated
                    repeated_validation = _validate_content(path, repeated)
                    if repeated_validation != validation or _body_fingerprint(repeated) != _body_fingerprint(response):
                        return path, "not_reproducible", None, repeated
                    if context.report_detail:
                        await context.report_detail(f"Sensitive file exposed: /{path} ({validation.signature})")
                    return path, "confirmed", validation, response

            results = await asyncio.gather(*(check(path) for path in SENSITIVE_FILES))

            for path, status, validation, response in results:
                if status == "soft_404":
                    rejected_soft_404 += 1
                    continue
                if status in {"content_unverified", "not_reproducible"}:
                    rejected_unverified += 1
                    continue
                if status != "confirmed" or validation is None or response is None:
                    continue

                # Persist metadata only; never persist response content.
                entry = {
                    "path": path,
                    "status_code": 200,
                    "content_type": _content_type(response),
                    "content_length": len(response.text),
                    "content_sha256": _body_fingerprint(response),
                    "validation_signature": validation.signature,
                    "verification_status": "confirmed",
                }
                confirmed.append(entry)
                findings.append(
                    FindingCandidate(
                        category="exposed_sensitive_file",
                        title=f"Sensitive file exposure confirmed: {path}",
                        description=(
                            f"'{path}' returned HTTP 200 twice, differed from the site's not-found "
                            f"response, and matched the expected {validation.signature}. Response "
                            "content was inspected in memory but was not stored."
                        ),
                        severity=validation.severity,
                        evidence=(
                            f"GET {base_url}/{path} -> 200 OK on two attempts; "
                            f"validated as {validation.signature}; SHA-256 {_body_fingerprint(response)}"
                        ),
                    )
                )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "found": confirmed,
                "checked_count": len(SENSITIVE_FILES),
                "soft_404_baselines_collected": len(baselines),
                "rejected_soft_404_count": rejected_soft_404,
                "rejected_unverified_count": rejected_unverified,
            },
            summary=(
                f"{len(confirmed)} sensitive file exposure(s) content-validated; "
                f"{rejected_soft_404} soft-404 response(s) and "
                f"{rejected_unverified} unverified response(s) suppressed."
            ),
            findings=findings,
        )
