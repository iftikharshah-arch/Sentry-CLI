"""Conservative directory discovery and directory-listing validation.

Responding is not the same as existing: custom 200 pages, blanket 403s, and
catch-all redirects are compared with randomized missing-path baselines. Only a
reproducible, structurally valid auto-index page creates a vulnerability finding.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from difflib import SequenceMatcher

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.scanners.wordlists import COMMON_DIRECTORIES
from app.engine.security.target_validation import revalidate_before_connect


_INDEX_HEADING_RE = re.compile(r"<(?:title|h1)[^>]*>\s*Index of /", re.I)
_PARENT_LINK_RE = re.compile(r"<a[^>]+href=[\"'][^\"']*(?:\.\./|%2e%2e)[^\"']*[\"'][^>]*>\s*(?:Parent Directory|\.\.)", re.I)
_ENTRY_LINK_RE = re.compile(r"<a[^>]+href=[\"'](?![?#/]|\.\./)([^\"']+)[\"']", re.I)
_LISTING_METADATA_RE = re.compile(r"\b\d{1,2}[-/]\w{3}[-/]\d{2,4}\b|\b\d+(?:\.\d+)?\s*(?:KB|MB|GB)\b", re.I)
_DYNAMIC_RE = re.compile(r"(?:[0-9a-f]{16,}|\b\d{10,}\b|vscan-missing-[a-z0-9-]+)", re.I)


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _normalized(text: str) -> str:
    return " ".join(_DYNAMIC_RE.sub("<dynamic>", text.lower()).split())[:32_768]


def _matches_missing_baseline(response: CappedResponse, baselines: list[CappedResponse]) -> bool:
    candidate = _normalized(response.text)
    candidate_location = response.headers.get("location")
    for baseline in baselines:
        if response.status_code != baseline.status_code:
            continue
        if response.status_code in {301, 302, 303, 307, 308}:
            if candidate_location and candidate_location == baseline.headers.get("location"):
                return True
        missing = _normalized(baseline.text)
        if not candidate or not missing:
            continue
        length_ratio = min(len(candidate), len(missing)) / max(len(candidate), len(missing), 1)
        similarity = SequenceMatcher(None, candidate, missing, autojunk=False).ratio()
        if _content_type(response) == _content_type(baseline) and length_ratio >= 0.90 and similarity >= 0.90:
            return True
    return False


def _directory_listing_evidence(response: CappedResponse) -> dict | None:
    if response.status_code != 200 or response.truncated:
        return None
    content_type = _content_type(response)
    if content_type and content_type not in {"text/html", "application/xhtml+xml"}:
        return None
    body = response.text
    heading = bool(_INDEX_HEADING_RE.search(body))
    parent_link = bool(_PARENT_LINK_RE.search(body))
    entry_count = len(set(_ENTRY_LINK_RE.findall(body)))
    metadata = bool(_LISTING_METADATA_RE.search(body))
    # A heading alone is easy to reproduce accidentally in documentation or
    # application content. Require directory-like link structure as well.
    if heading and (parent_link or entry_count >= 2) and (parent_link or metadata):
        return {
            "index_heading": heading,
            "parent_directory_link": parent_link,
            "entry_link_count": entry_count,
            "listing_metadata": metadata,
        }
    return None


class DirectoryScanner(ScannerModule):
    name = "directory_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        found: list[dict] = []
        findings: list[FindingCandidate] = []
        listings: list[dict] = []
        suppressed_baseline = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            baselines: list[CappedResponse] = []
            for _ in range(2):
                token = secrets.token_hex(12)
                response = await safe_get(client, f"{base_url}/vscan-missing-{token}", follow_redirects=False, context=context)
                if response is not None:
                    baselines.append(response)

            semaphore = asyncio.Semaphore(settings.DIRECTORY_SCANNER_CONCURRENCY)

            async def check(path: str):
                async with semaphore:
                    await asyncio.sleep(settings.DIRECTORY_SCANNER_DELAY_SECONDS)
                    url = f"{base_url}/{path}"
                    response = await safe_get(client, url, follow_redirects=False, context=context)
                    if response is None or response.status_code not in {200, 301, 302, 401, 403}:
                        return path, "not_observed", response, None
                    if _matches_missing_baseline(response, baselines):
                        return path, "baseline_match", response, None

                    listing_evidence = _directory_listing_evidence(response)
                    if listing_evidence is None:
                        if context.report_detail:
                            await context.report_detail(f"/{path} -> {response.status_code}")
                        return path, "observed", response, None

                    repeated = await safe_get(client, url, follow_redirects=False, context=context)
                    repeated_evidence = _directory_listing_evidence(repeated) if repeated is not None else None
                    if repeated_evidence is None:
                        if context.report_detail:
                            await context.report_detail(f"/{path} -> {response.status_code}")
                        return path, "observed", response, None
                    if context.report_detail:
                        await context.report_detail(f"/{path} -> directory listing confirmed (200, reproduced)")
                    return path, "listing_confirmed", response, repeated_evidence

            results = await asyncio.gather(*(check(path) for path in COMMON_DIRECTORIES))

            for path, status, response, listing_evidence in results:
                if status == "baseline_match":
                    suppressed_baseline += 1
                    continue
                if status == "not_observed" or response is None:
                    continue

                classification = {
                    200: "accessible",
                    301: "redirected",
                    302: "redirected",
                    401: "authentication_required",
                    403: "access_forbidden",
                }[response.status_code]
                found.append({
                    "path": path,
                    "status_code": response.status_code,
                    "classification": classification,
                    "verification_status": "distinct_from_missing_baseline",
                })

                if status != "listing_confirmed" or listing_evidence is None:
                    continue
                listing = {"path": path, **listing_evidence, "verification_status": "reproduced"}
                listings.append(listing)
                findings.append(
                    FindingCandidate(
                        category="directory_listing_enabled",
                        title=f"Directory listing confirmed: /{path}",
                        description=(
                            f"'/{path}' returned a structured auto-index page on two requests. "
                            "The response contained an index heading and directory-entry structure, "
                            "indicating that filenames are publicly enumerable."
                        ),
                        severity="medium",
                        evidence=(
                            f"GET {base_url}/{path} -> 200 twice; index heading=true; "
                            f"parent link={str(listing_evidence['parent_directory_link']).lower()}; "
                            f"entry links={listing_evidence['entry_link_count']}"
                        ),
                    )
                )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "found": found,
                "checked_count": len(COMMON_DIRECTORIES),
                "missing_baselines_collected": len(baselines),
                "suppressed_baseline_matches": suppressed_baseline,
                "directory_listings": listings,
            },
            summary=(
                f"{len(found)} path(s) produced responses distinct from missing-path baselines; "
                f"{len(listings)} reproducible directory listing(s); "
                f"{suppressed_baseline} catch-all response(s) suppressed."
            ),
            findings=findings,
        )
