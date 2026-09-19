"""
Seed script -- creates the single Phase-1 admin user.

Per DATABASE_SCHEMA.md §5: "a separate seed script (not a migration)
creates the single Phase-1 admin user from environment variables
(ADMIN_USERNAME, ADMIN_PASSWORD) on first startup -- never a
hardcoded credential in a migration file."

Run manually or on container startup:
    python -m app.db.seed
"""

import asyncio
import os
import sys

from app.core.logging import configure_logging, get_logger
from app.db.session import AsyncSessionLocal
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.security.passwords import hash_password
from app.security.roles import Role

logger = get_logger("app.seed")


async def seed_admin_user() -> None:
    username = os.environ.get("ADMIN_USERNAME")
    password = os.environ.get("ADMIN_PASSWORD")
    email = os.environ.get("ADMIN_EMAIL", f"{username}@example.com" if username else None)

    if not username or not password:
        logger.error(
            "seed_admin_missing_env",
            extra={"detail": "ADMIN_USERNAME and ADMIN_PASSWORD must both be set."},
        )
        sys.exit(1)

    async with AsyncSessionLocal() as session:
        repo = UserRepository(session)

        existing = await repo.get_by_username(username)
        if existing is not None:
            logger.info("seed_admin_already_exists", extra={"username": username})
            return

        admin = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            # Integration fix (Claude B, found while checking seed
            # conventions for the Asset/Schedule/Profile work): was
            # role="admin" -- not a value `ck_users_role_valid`
            # (migration 0005_iam_rbac_and_audit.py) accepts. The very
            # first admin-user insert on a fresh deployment would fail
            # the CHECK constraint, meaning no fresh install could ever
            # get a working admin login. Uses the actual highest-
            # privilege role from app.security.roles.Role instead of a
            # hardcoded string, so this can't drift from that enum again.
            role=Role.SUPER_ADMIN.value,
        )
        await repo.add(admin)
        await session.commit()

        logger.info("seed_admin_created", extra={"username": username})


# Built-in profiles (Phase 2, Claude B ownership) -- module groupings
# per docs/SCAN_PROFILE_API_CONTRACT.md's own table, which flags these
# as "my own reasonable read of each name against the real module
# list, not a spec anyone handed me" -- same caveat applies here,
# unchanged, not upgraded to "confirmed" just by being seeded.
_BUILTIN_PROFILES: dict[str, tuple[str, list[str]]] = {
    "Quick Scan": ("Fast baseline check: open ports, response headers, detected tech.", ["port_scanner", "header_scanner", "technology_scanner"]),
    "Full Scan": (
        "Every registered scanner module.",
        [
            "dns_scanner", "port_scanner", "service_scanner", "technology_scanner", "header_scanner",
            "security_header_scanner", "tls_scanner", "robots_scanner", "directory_scanner",
            "sensitive_file_scanner", "sqli_scanner", "xss_scanner", "http_method_scanner",
            "open_redirect_scanner", "email_security_scanner", "api_security_scanner",
        ],
    ),
    "Web Scan": (
        "Web-application-focused checks.",
        [
            "header_scanner", "security_header_scanner", "directory_scanner", "sensitive_file_scanner",
            "sqli_scanner", "xss_scanner", "open_redirect_scanner", "technology_scanner",
        ],
    ),
    "API Scan": ("API-focused checks.", ["api_security_scanner", "header_scanner", "security_header_scanner", "http_method_scanner"]),
    "Infrastructure Scan": ("Network/infra-focused checks.", ["port_scanner", "service_scanner", "dns_scanner"]),
    "TLS Audit": ("TLS/certificate configuration only.", ["tls_scanner"]),
    "Technology Discovery": ("Identify running technologies only.", ["technology_scanner", "header_scanner"]),
}


async def seed_builtin_profiles() -> None:
    """
    Idempotent seeding of the built-in scan profiles.
    """
    from app.models.scan_profile import ProfileModule, ScanProfile
    from app.repositories.scan_profile_repository import ScanProfileRepository

    async with AsyncSessionLocal() as session:
        repo = ScanProfileRepository(session)

        for name, (description, module_keys) in _BUILTIN_PROFILES.items():
            existing = await repo.get_by_name_and_owner(name, None)

            if existing is not None:
                logger.info(
                    "seed_builtin_profile_already_exists",
                    extra={"profile_name": name},
                )
                continue

            profile = ScanProfile(
                name=name,
                description=description,
                owner_id=None,
                is_builtin=True,
            )

            session.add(profile)
            await session.flush()

            for key in module_keys:
                session.add(
                    ProfileModule(
                        profile_id=profile.id,
                        module_key=key,
                        enabled=True,
                    )
                )

            logger.info(
                "seed_builtin_profile_created",
                extra={
                    "profile_name": name,
                    "module_count": len(module_keys),
                },
            )

        await session.commit()


async def main() -> None:
    await seed_admin_user()
    await seed_builtin_profiles()

    # Explicitly dispose the shared async engine before the event loop closes.
    from app.db.session import engine

    await engine.dispose()


if __name__ == "__main__":
    configure_logging()
    asyncio.run(main())


if __name__ == "__main__":
    configure_logging()

    async def main() -> None:
        await seed_admin_user()
        await seed_builtin_profiles()

        from app.db.session import engine
        await engine.dispose()

    asyncio.run(main())
