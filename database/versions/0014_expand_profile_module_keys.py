"""0014_expand_profile_module_keys

Updates databases that created the profile module CHECK constraint before
the open-redirect, email-security, and API-security scanners were added.

Revision ID: 0014_expand_profile_modules
Revises: 0013_finding_confidence_model
Create Date: 2026-08-08
"""

from collections.abc import Sequence

from alembic import op


revision: str = "0014_expand_profile_modules"
down_revision: str | None = "0013_finding_confidence_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ORIGINAL_KEYS = (
    "'dns_scanner', 'port_scanner', 'service_scanner', 'technology_scanner', "
    "'header_scanner', 'security_header_scanner', 'tls_scanner', 'robots_scanner', "
    "'directory_scanner', 'sensitive_file_scanner', 'sqli_scanner', 'xss_scanner', "
    "'http_method_scanner'"
)
_CURRENT_KEYS = (
    _ORIGINAL_KEYS
    + ", 'open_redirect_scanner', 'email_security_scanner', 'api_security_scanner'"
)


def _replace_constraint(keys: str) -> None:
    op.drop_constraint("ck_profile_modules_module_key", "profile_modules", type_="check")
    op.create_check_constraint(
        "ck_profile_modules_module_key",
        "profile_modules",
        f"module_key IN ({keys})",
    )


def upgrade() -> None:
    _replace_constraint(_CURRENT_KEYS)


def downgrade() -> None:
    # Downgrade is only safe when rows using the newer modules have first
    # been removed; PostgreSQL will reject the old constraint otherwise.
    _replace_constraint(_ORIGINAL_KEYS)
