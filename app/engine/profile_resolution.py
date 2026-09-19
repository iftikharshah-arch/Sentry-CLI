"""Validation and precedence helpers for built-in scan profiles."""

from dataclasses import dataclass

from app.engine.scan_profiles import BUILTIN_PROFILES, ScanProfileDefinition


class ProfileError(ValueError):
    pass


def get_profile(name: str, registered_modules: list[str]) -> ScanProfileDefinition:
    profile = BUILTIN_PROFILES.get(name.lower())
    if profile is None:
        raise ProfileError(f"Unknown profile '{name}'. Available: {', '.join(BUILTIN_PROFILES)}")
    unknown = [module for module in profile.modules if module not in registered_modules]
    if unknown:
        raise ProfileError(f"Profile '{name}' references unregistered module(s): {', '.join(unknown)}")
    return profile


def ordered_profile_modules(profile: ScanProfileDefinition, registered_modules: list[str]) -> list[str]:
    selected = set(profile.modules)
    return [module for module in registered_modules if module in selected]
