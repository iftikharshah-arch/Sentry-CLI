"""Bounded same-origin crawler producing a shared endpoint inventory."""

from __future__ import annotations

from collections import deque
from urllib.parse import parse_qs, urljoin, urlsplit

from app.engine.crawler.html_parser import parse_html
from app.engine.crawler.js_route_parser import extract_route_candidates
from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect

MAX_PAGES = 20
MAX_DEPTH = 2
MAX_SCRIPTS = 10
MAX_ENDPOINTS = 100


class CrawlerScanner(ScannerModule):
    name = "crawler_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        pages: list[dict] = []
        endpoints: list[dict] = []
        visited: set[str] = set()

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            queue = deque([(base_url + "/", 0)])
            while queue and len(visited) < MAX_PAGES:
                url, depth = queue.popleft()
                if url in visited or depth > MAX_DEPTH:
                    continue
                visited.add(url)
                response = await safe_get(client, url, context=context)
                if response is None:
                    continue
                parsed = parse_html(response.text, url)
                pages.append({"url": url, "depth": depth, "status_code": response.status_code})
                for form in parsed.forms:
                    endpoints.append({
                        "url": form.action, "method": form.method.upper(),
                        "parameters": [item.name for item in form.inputs if item.name],
                        "source_url": url, "source": "html_form", "depth": depth,
                    })
                for link in parsed.links:
                    endpoints.append({
                        "url": link, "method": "GET",
                        "parameters": sorted(parse_qs(urlsplit(link).query)),
                        "source_url": url, "source": "html_link", "depth": depth,
                    })
                    if depth < MAX_DEPTH and link not in visited:
                        queue.append((link, depth + 1))

                # Parse inline JavaScript conservatively. External script fetching is
                # intentionally deferred; it would expand the crawler's request surface.
                routes = extract_route_candidates(response.text, max_results=50)
                for candidate in routes.candidates:
                    route_url = urljoin(base_url + "/", candidate.route)
                    endpoints.append({
                        "url": route_url, "method": "GET", "parameters": [],
                        "source_url": url, "source": "javascript_route", "depth": depth,
                        "confidence": candidate.confidence,
                    })

        unique: dict[tuple, dict] = {}
        for endpoint in endpoints:
            key = (endpoint["method"], endpoint["url"], tuple(endpoint["parameters"]))
            unique.setdefault(key, endpoint)
        all_inventory = list(unique.values())
        inventory = all_inventory[:MAX_ENDPOINTS]
        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "base_url": base_url, "pages": pages, "endpoints": inventory,
                "inventory_truncated": len(all_inventory) > MAX_ENDPOINTS,
                "limits": {"max_pages": MAX_PAGES, "max_depth": MAX_DEPTH, "max_scripts": MAX_SCRIPTS,
                           "max_endpoints": MAX_ENDPOINTS},
            },
            summary=f"Crawled {len(pages)} page(s); inventoried {len(inventory)} endpoint(s).",
        )
