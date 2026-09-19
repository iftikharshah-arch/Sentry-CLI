"""Header Scanner -- SCAN_MANAGER.md section 6, module 5. General HTTP header capture (not the security-specific analysis, see security_header_scanner)."""

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


class HeaderScanner(ScannerModule):
    name = "header_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            response = await safe_get(client, base_url + "/", context=context)

        if response is None:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"headers": {}},
                summary="No HTTP service reachable; no headers captured.",
            )

        if context.report_detail:
            await context.report_detail(
                f"HTTP {response.status_code} from {base_url}/ -- {len(response.headers)} header(s) captured"
            )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={"headers": response.headers, "status_code": response.status_code},
            summary=f"Captured {len(response.headers)} response header(s).",
        )
