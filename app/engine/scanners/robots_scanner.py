"""Parse robots.txt as inventory data, never vulnerability evidence."""

from __future__ import annotations

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_INTERESTING_KEYWORDS = (
    "admin", "config", "backup", ".git", ".env", "private", "internal",
    "secret", "wp-admin", "phpmyadmin", "credentials", ".aws", "database",
)


def _parse_directives(body: str) -> dict[str, list[str]]:
    directives = {"user_agents": [], "disallowed_paths": [], "allowed_paths": [], "sitemaps": []}
    for raw_line in body.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        name, value = name.strip().lower(), value.strip()
        if name == "user-agent" and value:
            directives["user_agents"].append(value)
        elif name == "disallow" and value:
            directives["disallowed_paths"].append(value)
        elif name == "allow" and value:
            directives["allowed_paths"].append(value)
        elif name == "sitemap" and value:
            directives["sitemaps"].append(value)
    return directives


def _looks_like_html(body: str, content_type: str) -> bool:
    prefix = body[:2_048].lower()
    return "text/html" in content_type.lower() or any(marker in prefix for marker in ("<!doctype html", "<html", "<body"))


class RobotsScanner(ScannerModule):
    name = "robots_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            response = await safe_get(client, base_url + "/robots.txt", follow_redirects=False, context=context)

        if response is None or response.status_code != 200:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"found": False, "status_code": response.status_code if response else None},
                summary="robots.txt not found or not reachable.",
            )

        content_type = response.headers.get("content-type", "")
        directives = _parse_directives(response.text)
        valid = bool(directives["user_agents"]) and not _looks_like_html(response.text, content_type)
        if not valid:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={
                    "found": False,
                    "status_code": 200,
                    "rejected_reason": "response_not_valid_robots_text",
                    "content_type": content_type,
                },
                summary="robots.txt path returned HTTP 200 but did not contain a valid robots policy.",
            )

        interesting_paths = [
            path for path in directives["disallowed_paths"]
            if any(keyword in path.lower() for keyword in _INTERESTING_KEYWORDS)
        ]
        if context.report_detail:
            await context.report_detail(
                f"robots.txt found: {len(directives['disallowed_paths'])} Disallow rule(s), "
                f"{len(directives['sitemaps'])} sitemap(s)"
            )
            for path in interesting_paths:
                await context.report_detail(f"Interesting disallowed path listed: {path}")
        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "found": True,
                **directives,
                "interesting_paths": interesting_paths,
                "interesting_paths_classification": "informational_inventory_only",
                "raw_length": len(response.text),
                "content_type": content_type,
            },
            summary=(
                f"robots.txt parsed with {len(directives['disallowed_paths'])} Disallow directive(s); "
                f"{len(interesting_paths)} interesting-looking path name(s) retained as informational inventory only."
            ),
            findings=[],
        )
