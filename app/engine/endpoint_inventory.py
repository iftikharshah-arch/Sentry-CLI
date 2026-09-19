"""Conservative access to crawler-discovered GET endpoints."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.engine.scanners.base import ModuleStatus, ScanContext


def preferred_query_endpoint(context: ScanContext, parameter: str, fallback_base_url: str) -> str:
    """Choose one same-run crawler endpoint containing ``parameter``.

    One endpoint per scanner is deliberate: adopting discovery must not silently
    multiply an injection scanner's request budget. The crawler already enforces
    same-origin filtering; malformed or unavailable inventory degrades to root.
    """
    result = context.prior_results.get("crawler_scanner")
    if result is None or result.status != ModuleStatus.SUCCESS:
        return fallback_base_url
    endpoints = result.raw_data.get("endpoints", [])
    fallback = urlsplit(fallback_base_url)
    candidates = [
        item for item in endpoints
        if isinstance(item, dict)
        and str(item.get("method", "GET")).upper() == "GET"
        and parameter in item.get("parameters", [])
        and isinstance(item.get("url"), str)
        and urlsplit(item["url"]).scheme == fallback.scheme
        and urlsplit(item["url"]).netloc.lower() == fallback.netloc.lower()
    ]
    if not candidates:
        return fallback_base_url
    candidates.sort(key=lambda item: (int(item.get("depth", 999)), item["url"]))
    return candidates[0]["url"]


def query_probe_url(endpoint_url: str, parameter: str, value: str) -> str:
    """Replace one query parameter while preserving path and other parameters."""
    parsed = urlsplit(endpoint_url)
    pairs = [(key, existing) for key, existing in parse_qsl(parsed.query, keep_blank_values=True) if key != parameter]
    pairs.append((parameter, value))
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme, parsed.netloc, path, urlencode(pairs), ""))


def crawler_paths(context: ScanContext, max_count: int) -> list[str]:
    """Return bounded unique crawler paths for legacy path consumers."""
    result = context.prior_results.get("crawler_scanner")
    if result is None or result.status != ModuleStatus.SUCCESS:
        return []
    paths: list[str] = []
    for item in result.raw_data.get("endpoints", []):
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        path = urlsplit(item["url"]).path.lstrip("/")
        if path and path not in paths:
            paths.append(path)
        if len(paths) >= max_count:
            break
    return paths
