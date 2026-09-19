"""
Notification event types -- the fixed vocabulary of things that can
write a row via NotificationService.notify(). Referenced by:
- app/models/notification.py (the `event_type` column is a plain
  String, not a DB CHECK-constrained enum, deliberately -- see that
  model's docstring for why)
- app/repositories/notification_preference_repository.py /
  app/schemas/notification.py's NotificationPreferencesResponse
  (`available_event_types` is derived from this enum, not hard-coded
  separately, so a new value added here automatically appears in the
  Settings > Notification Settings toggle list)
- Every trigger call site: app/services/scan_manager/orchestrator.py,
  app/services/scheduler/loop.py, app/services/report_generation/
  service.py, app/services/user_management_service.py

Adding a new event type is a one-line addition here -- no migration
needed (see the model/preferences docstrings for why).
"""

from enum import StrEnum


class NotificationEventType(StrEnum):
    SCAN_COMPLETED = "scan_completed"
    CRITICAL_FINDING_DETECTED = "critical_finding_detected"
    SCHEDULED_SCAN_STARTED = "scheduled_scan_started"
    REPORT_GENERATED = "report_generated"
    ACCOUNT_CREATED = "account_created"
    # Backward-compatible enum name retained for older integrations.
    USER_ACCOUNT_CREATED = "account_created"
