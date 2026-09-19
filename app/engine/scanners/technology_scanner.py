"""Technology fingerprinting with signal provenance and confidence.

A single cookie name or body substring is a candidate signal, not a product
fact. Signals are aggregated per technology; independent agreement raises
confidence. CVE correlation is allowed only for high-confidence fingerprints
that include a version.
"""

from __future__ import annotations

import re
from collections import defaultdict

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_GENERATOR_META_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I
)
_JQUERY_RE = re.compile(r"(?:src|href)=[\"'][^\"']*jquery[.-](\d+(?:\.\d+)+)(?:\.min)?\.js", re.I)

# Exact cookie name -> product/category. Generic CSRF cookies are deliberately
# excluded because names such as csrftoken are widely reused outside Django.
_COOKIE_SIGNATURES = {
    "phpsessid": ("PHP", "backend_framework"),
    "jsessionid": ("Java Servlet", "backend_framework"),
    "asp.net_sessionid": ("ASP.NET", "backend_framework"),
    ".aspxauth": ("ASP.NET", "backend_framework"),
    "laravel_session": ("Laravel", "backend_framework"),
    "django_language": ("Django", "backend_framework"),
}

_BODY_SIGNATURES = [
    ("wp-content/", "WordPress", "cms"),
    ("wp-includes/", "WordPress", "cms"),
    ("drupal.settings", "Drupal", "cms"),
    ("/sites/default/files/", "Drupal", "cms"),
    ("content=\"joomla!", "Joomla", "cms"),
    ("/media/system/js/", "Joomla", "cms"),
    ("data-reactroot", "React", "frontend_framework"),
    ("__next_data__", "Next.js", "frontend_framework"),
    ("ng-version=", "Angular", "frontend_framework"),
    ("data-v-app", "Vue.js", "frontend_framework"),
    ("bootstrap.min.css", "Bootstrap", "frontend_framework"),
]


def _parse_product_version(value: str) -> tuple[str, str | None] | None:
    # Read only the first token: proxy-added comments and multiple products in
    # Server must not be accidentally treated as one clean fingerprint.
    token = value.strip().split()[0] if value.strip() else ""
    match = re.fullmatch(r"([A-Za-z][\w.-]*)(?:/([0-9]+(?:\.[0-9A-Za-z-]+)+))?", token)
    if not match:
        return None
    return match.group(1), match.group(2)


def _cookie_names(set_cookie_header: str) -> set[str]:
    # CappedResponse currently collapses repeated Set-Cookie headers. Parse the
    # first name and names following a comma only when they look like a new
    # cookie assignment; never substring-match the full header.
    names = set()
    for segment in re.split(r",(?=\s*[^;,=]+\s*=)", set_cookie_header):
        first = segment.split(";", 1)[0]
        if "=" in first:
            names.add(first.split("=", 1)[0].strip().lower())
    return names


def _signal(name: str, version: str | None, category: str, source: str, matched: str) -> dict:
    return {
        "name": name,
        "version": version,
        "category": category,
        "source": source,
        "matched_value": matched[:160],
    }


def _aggregate(signals: list[dict]) -> list[dict]:
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for signal in signals:
        grouped[(signal["name"].lower(), signal["category"])].append(signal)

    technologies = []
    for (_normalized_name, category), entries in grouped.items():
        sources = sorted({entry["source"] for entry in entries})
        versions = [entry["version"] for entry in entries if entry["version"]]
        version = versions[0] if versions and all(item == versions[0] for item in versions) else None
        conflicting_versions = len(set(versions)) > 1

        # Two independent source types are high confidence. Two markers from the
        # same body source are still useful for distinctive CMS fingerprints.
        body_markers = {entry["matched_value"] for entry in entries if entry["source"] == "html_body_marker"}
        if len(sources) >= 2 or len(body_markers) >= 2:
            confidence = "high"
        elif sources[0] in {"server_header", "x_powered_by", "generator_meta", "script_asset"}:
            confidence = "medium"
        else:
            confidence = "low"

        technologies.append({
            "name": entries[0]["name"],
            "version": version,
            "category": category,
            "confidence": confidence,
            "sources": sources,
            "signals": [{"source": e["source"], "matched_value": e["matched_value"]} for e in entries],
            "conflicting_versions": conflicting_versions,
            "cve_eligible": bool(version and confidence == "high" and not conflicting_versions),
            # A medium-confidence fingerprint is reviewable evidence, not a
            # confirmed vulnerable component. The correlator preserves this
            # distinction when it surfaces candidate matches.
            "cve_candidate_eligible": bool(version and confidence == "medium" and not conflicting_versions),
        })
    return sorted(technologies, key=lambda item: (item["name"].lower(), item["category"]))


class TechnologyScanner(ScannerModule):
    name = "technology_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        signals: list[dict] = []

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            response = await safe_get(client, base_url + "/", context=context)
            if response is None:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={"base_url": base_url, "technologies": [], "signals": []},
                    summary="No HTTP service reachable; no technologies detected.",
                )

            server = response.headers.get("server")
            parsed = _parse_product_version(server) if server else None
            if parsed:
                signals.append(_signal(parsed[0], parsed[1], "web_server", "server_header", server))

            powered_by = response.headers.get("x-powered-by")
            parsed = _parse_product_version(powered_by) if powered_by else None
            if parsed:
                signals.append(_signal(parsed[0], parsed[1], "backend_framework", "x_powered_by", powered_by))

            generator = _GENERATOR_META_RE.search(response.text)
            parsed = _parse_product_version(generator.group(1)) if generator else None
            if parsed:
                signals.append(_signal(parsed[0], parsed[1], "cms", "generator_meta", generator.group(1)))

            jquery = _JQUERY_RE.search(response.text)
            if jquery:
                signals.append(_signal("jQuery", jquery.group(1), "javascript_library", "script_asset", jquery.group(0)))

            cookie_names = {
                str(item.get("name")).lower()
                for item in (response.cookie_metadata or []) if item.get("name")
            }
            # Compatibility for direct CappedResponse fixtures. Normal HTTP
            # responses keep Set-Cookie values redacted and use metadata.
            if not cookie_names:
                cookie_names = _cookie_names(response.headers.get("set-cookie", ""))
            for cookie_name in cookie_names:
                mapped = _COOKIE_SIGNATURES.get(cookie_name)
                if mapped:
                    signals.append(_signal(mapped[0], None, mapped[1], "cookie_name", cookie_name))

            lowered_body = response.text.lower()
            for marker, name, category in _BODY_SIGNATURES:
                if marker in lowered_body:
                    signals.append(_signal(name, None, category, "html_body_marker", marker))

            technologies = _aggregate(signals)
            if context.report_detail:
                for tech in technologies:
                    version_label = f" {tech['version']}" if tech["version"] else ""
                    await context.report_detail(
                        f"Technology detected: {tech['name']}{version_label} "
                        f"({tech['category']}, {tech['confidence']} confidence)"
                    )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={"base_url": base_url, "technologies": technologies, "signal_count": len(signals)},
            summary=(
                f"Detected {len(technologies)} technology candidate(s): "
                f"{sum(t['confidence'] == 'high' for t in technologies)} high-confidence, "
                f"{sum(t['cve_eligible'] for t in technologies)} eligible for CVE correlation."
            ),
        )
