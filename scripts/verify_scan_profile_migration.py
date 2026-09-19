#!/usr/bin/env python3
"""
Item 3 ("Scan Profile Database Error") verification helper.

FINAL_POLISH_REVIEW.md's hypothesis: scan_profiles/profile_modules/
profile_settings are structurally sound at every code layer (route,
repository, model) and in the migration itself -- the most likely
cause of the reported "Database Error" is that migration 0007 was
simply never applied to the real running Postgres instance.

This script does the part that's checkable WITHOUT a live database
(migration-chain integrity: no gaps, no branches, unique revision
IDs) and prints the exact commands to run against your real Postgres
to confirm or rule out the "never applied" hypothesis. It cannot run
those commands itself -- this sandbox has no Postgres and no network
access, so the live half of this check has never actually been
executed, same standing limitation every migration file in this
project already documents.

Usage:
    python scripts/verify_scan_profile_migration.py database/versions
"""

import ast
import sys
from pathlib import Path


def _extract_str_assign(tree: ast.Module, name: str) -> str | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                return node.value.value
        # `down_revision: str | None = "..."` is an AnnAssign, not Assign
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                return node.value.value
            if node.value is None:
                return None
    return None


def check_chain(versions_dir: Path) -> int:
    revisions: dict[str, str | None] = {}  # revision -> down_revision
    by_file: dict[str, str] = {}

    for f in sorted(versions_dir.glob("*.py")):
        if f.name == "__init__.py":
            continue
        tree = ast.parse(f.read_text())
        revision = _extract_str_assign(tree, "revision")
        down_revision = _extract_str_assign(tree, "down_revision")
        if revision is None:
            print(f"SKIP (no `revision` found): {f.name}")
            continue
        if revision in revisions:
            print(f"FAIL: duplicate revision id '{revision}' in {f.name} and {by_file[revision]}")
            return 1
        revisions[revision] = down_revision
        by_file[revision] = f.name

    # Find the head: a revision nothing else points to as down_revision.
    all_down = set(revisions.values())
    heads = [r for r in revisions if r not in all_down]
    roots = [r for r, d in revisions.items() if d is None]

    print(f"Found {len(revisions)} migration(s) in {versions_dir}")
    print(f"Root(s) (down_revision=None): {roots}")
    print(f"Head(s) (nothing points to them): {heads}")

    if len(roots) != 1:
        print("FAIL: expected exactly one root migration (down_revision=None).")
        return 1
    if len(heads) != 1:
        print("FAIL: expected exactly one head -- multiple heads means a branch, `alembic upgrade head` "
              "would be ambiguous.")
        return 1

    # Walk root -> head, confirm every revision is visited exactly once
    # (no gap, no cycle).
    down_to_rev = {d: r for r, d in revisions.items()}
    visited = []
    current = None
    while True:
        nxt = down_to_rev.get(current)
        if nxt is None:
            break
        visited.append(nxt)
        current = nxt

    if len(visited) != len(revisions):
        missing = set(revisions) - set(visited)
        print(f"FAIL: chain walk only reached {len(visited)}/{len(revisions)} revisions. "
              f"Not reachable from root: {missing}")
        return 1

    print(f"PASS: unbroken chain, {' -> '.join(visited)}")
    print()
    print("Static check passed. This does NOT confirm the migration has been")
    print("applied to your real database -- that requires a live Postgres")
    print("instance, which this sandbox does not have. Run these against your")
    print("actual deployment to finish the diagnosis from FINAL_POLISH_REVIEW.md item 3:")
    print()
    print("  cd backend")
    print("  alembic -c database/alembic.ini current")
    print("  alembic -c database/alembic.ini heads")
    print(f"    # heads should read: {heads[0]}")
    print("  # if `current` is behind `heads`:")
    print("  alembic -c database/alembic.ini upgrade head")
    print("  # then re-test scan profile creation (POST /api/v1/profiles)")
    print()
    print("  # if `current` already equals `heads` and profile creation STILL")
    print("  # fails: capture the real Postgres error text (not the generic")
    print("  # 500) -- that points at something more specific than a missing")
    print("  # table (e.g. a constraint violation), and the fix would be")
    print("  # scoped to whatever that error actually says.")
    return 0


if __name__ == "__main__":
    versions_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("database/versions")
    sys.exit(check_chain(versions_dir))
