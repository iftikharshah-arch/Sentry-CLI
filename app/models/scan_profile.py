"""
`scan_profiles`, `profile_modules`, `profile_settings` -- new tables
for the Scan Profile backend (Phase 2, Claude B ownership). Contract:
docs/SCAN_PROFILE_API_CONTRACT.md.

`module_key` is CHECK-constrained against the actual registered
scanner keys in app/scanners/registry.py -- not free text -- so a
profile can never reference a module that doesn't exist. If a new
scanner module is ever registered, this CHECK constraint (and the
matching one below) needs a migration to add it; deliberately strict
rather than silently accepting typos.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    TIMESTAMP,
    UUID,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

# Mirrors app/scanners/registry.py's registered keys exactly (verified
# against that file, not guessed) -- keep in sync by hand if a module
# is ever added/removed there; no shared-enum codegen step exists in
# this project (same situation noted in frontend lib/permissions.ts).
_VALID_MODULE_KEYS = (
    "'dns_scanner', 'port_scanner', 'service_scanner', 'technology_scanner', "
    "'header_scanner', 'security_header_scanner', 'tls_scanner', 'robots_scanner', "
    "'directory_scanner', 'sensitive_file_scanner', 'sqli_scanner', 'xss_scanner', "
    "'http_method_scanner', 'open_redirect_scanner', 'email_security_scanner', "
    "'api_security_scanner'"
)


class ScanProfile(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_profiles"
    __table_args__ = (UniqueConstraint("name", "owner_id", name="uq_scan_profiles_name_owner"),)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # NULL owner_id = built-in/system profile, matching AssetTag's per-owner
    # uniqueness reasoning but inverted: built-ins are the one case where
    # owner_id is intentionally absent rather than always populated.
    owner_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    is_builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"), onupdate=text("now()")
    )

    modules: Mapped[list["ProfileModule"]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    settings: Mapped["ProfileSettings | None"] = relationship(
        back_populates="profile", cascade="all, delete-orphan", uselist=False
    )


class ProfileModule(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "profile_modules"
    __table_args__ = (
        UniqueConstraint("profile_id", "module_key", name="uq_profile_modules_profile_module"),
        CheckConstraint(f"module_key IN ({_VALID_MODULE_KEYS})", name="ck_profile_modules_module_key"),
    )

    profile_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_profiles.id"), nullable=False)
    module_key: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))

    profile: Mapped["ScanProfile"] = relationship(back_populates="modules")


class ProfileSettings(Base):
    """1:1 with ScanProfile -- profile_id is both PK and FK, matching
    this codebase's existing 1:1 pattern (see ProfileSettings usage in
    docs/SCAN_PROFILE_API_CONTRACT.md; no other 1:1 model exists yet in
    this codebase to mirror, so this follows the standard SQLAlchemy
    shared-PK convention for 1:1 rather than an invented one)."""

    __tablename__ = "profile_settings"

    profile_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_profiles.id"), primary_key=True
    )
    port_scan_ports: Mapped[list[int] | None] = mapped_column(ARRAY(Integer), nullable=True)
    directory_wordlist: Mapped[str | None] = mapped_column(String(255), nullable=True)
    concurrency_override: Mapped[int | None] = mapped_column(Integer, nullable=True)

    profile: Mapped["ScanProfile"] = relationship(back_populates="settings")
