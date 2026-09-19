"""
Import every model here so `Base.metadata` is fully populated wherever
`app.models` is imported -- required for Alembic autogenerate to see
all tables, and for relationship() string references to resolve.
"""

from app.models.account_token import AccountToken
from app.models.asset import Asset, AssetGroup, AssetGroupMember, AssetTag, AssetTagLink
from app.models.asset_history import AssetHistory
from app.models.asset_note import AssetNote
from app.models.audit_log import AuditLog
from app.models.cve import CVE, CVEBookmark, CVESearchQuery, CVEViewHistory, FindingCVE
from app.models.finding import Finding
from app.models.notification import Notification
from app.models.notification_preference import NotificationPreference
from app.models.password_history import PasswordHistory
from app.models.refresh_token import RefreshToken
from app.models.report import Report
from app.models.report_job import ReportJob
from app.models.scan import Scan
from app.models.scan_event import ScanEvent
from app.models.scan_module import ScanModule
from app.models.scan_profile import ProfileModule, ProfileSettings, ScanProfile
from app.models.schedule import Schedule
from app.models.target import Target
from app.models.user import User

__all__ = [
    "User",
    "RefreshToken",
    "Target",
    "Scan",
    "ScanEvent",
    "ScanModule",
    "Finding",
    "CVE",
    "FindingCVE",
    "Report",
    "ReportJob",
    "Asset",
    "AssetGroup",
    "AssetTag",
    "AssetGroupMember",
    "AssetTagLink",
    "AssetNote",
    "AssetHistory",
    "AuditLog",
    "Schedule",
    "ScanProfile",
    "ProfileModule",
    "ProfileSettings",
    "CVEBookmark",
    "CVEViewHistory",
    "CVESearchQuery",
    "AccountToken",
    "PasswordHistory",
    "Notification",
    "NotificationPreference",
]
