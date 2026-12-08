"""Domain enumerations persisted as native PostgreSQL enums."""

from __future__ import annotations

from enum import StrEnum


class AdminRole(StrEnum):
    """Per-project admin roles. SUPER_ADMIN is a flag on the user, not a project role."""

    PROJECT_ADMIN = "PROJECT_ADMIN"
    REVIEWER = "REVIEWER"
    AUDITOR = "AUDITOR"


class AccessKeyStatus(StrEnum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class KeyRevokeReason(StrEnum):
    REPLACED = "REPLACED"
    EXPIRED = "EXPIRED"
    ADMIN = "ADMIN"
    LOCKOUT = "LOCKOUT"


class PrincipalType(StrEnum):
    ADMIN = "ADMIN"
    ASSIGNEE = "ASSIGNEE"


class PackSource(StrEnum):
    BUILTIN = "BUILTIN"
    IMPORTED = "IMPORTED"
    CUSTOM = "CUSTOM"


class FrameworkVersionStatus(StrEnum):
    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"


class CrosswalkRelationship(StrEnum):
    EQUIVALENT = "EQUIVALENT"
    SUBSET = "SUBSET"
    SUPERSET = "SUPERSET"
    RELATED = "RELATED"


class ProjectStatus(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    IN_REVIEW = "IN_REVIEW"
    COMPLETED = "COMPLETED"
    ARCHIVED = "ARCHIVED"


# Allowed forward transitions; ARCHIVED is terminal (read-only).
PROJECT_TRANSITIONS: dict[ProjectStatus, frozenset[ProjectStatus]] = {
    ProjectStatus.DRAFT: frozenset({ProjectStatus.ACTIVE, ProjectStatus.ARCHIVED}),
    ProjectStatus.ACTIVE: frozenset({ProjectStatus.IN_REVIEW, ProjectStatus.ARCHIVED}),
    ProjectStatus.IN_REVIEW: frozenset(
        {ProjectStatus.ACTIVE, ProjectStatus.COMPLETED, ProjectStatus.ARCHIVED}
    ),
    ProjectStatus.COMPLETED: frozenset({ProjectStatus.ARCHIVED}),
    ProjectStatus.ARCHIVED: frozenset(),
}


class ProviderType(StrEnum):
    AZURE = "azure"
    AWS = "aws"
    GCP = "gcp"
    DIGITALOCEAN = "digitalocean"
    OCI = "oci"
    KUBERNETES = "kubernetes"
    WAZUH = "wazuh"
    GITHUB = "github"


class ControlEvaluationMode(StrEnum):
    AUTOMATED = "automated"
    MANUAL = "manual"
    HYBRID = "hybrid"


class Applicability(StrEnum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class CheckAggregation(StrEnum):
    ALL = "all"
    ANY = "any"


class GroupMode(StrEnum):
    SHARED = "SHARED"
    INDIVIDUAL = "INDIVIDUAL"


class QuestionType(StrEnum):
    TEXT = "text"
    LONG_TEXT = "long_text"
    YES_NO = "yes_no"
    SINGLE_CHOICE = "single_choice"
    MULTI_CHOICE = "multi_choice"
    DATE = "date"


class ResponseSetStatus(StrEnum):
    OPEN = "OPEN"
    SUBMITTED = "SUBMITTED"
    ACCEPTED = "ACCEPTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"


class AssignmentStatus(StrEnum):
    NOT_STARTED = "NOT_STARTED"
    IN_PROGRESS = "IN_PROGRESS"
    SUBMITTED = "SUBMITTED"
    ACCEPTED = "ACCEPTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"
    CANCELLED = "CANCELLED"


class ScanStatus(StrEnum):
    PENDING = "PENDING"
    CLEAN = "CLEAN"
    INFECTED = "INFECTED"
    ERROR = "ERROR"


class ReviewDecision(StrEnum):
    ACCEPTED = "ACCEPTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"


class ReminderKind(StrEnum):
    START = "START"
    DUE = "DUE"
    ESCALATION = "ESCALATION"


class EmailStatus(StrEnum):
    QUEUED = "QUEUED"
    SENT = "SENT"
    FAILED = "FAILED"


class RunTrigger(StrEnum):
    MANUAL = "MANUAL"
    SCHEDULED = "SCHEDULED"
    CLI = "CLI"


class RunStatus(StrEnum):
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class EvidenceKind(StrEnum):
    AUTOMATED = "AUTOMATED"
    ANSWER = "ANSWER"
    FILE = "FILE"
    REUSED = "REUSED"


class EvidenceLinkType(StrEnum):
    CHECK = "CHECK"
    ANSWER = "ANSWER"
    FILE = "FILE"
    REUSE = "REUSE"


class CheckStatus(StrEnum):
    # status value, not a password
    PASS = "PASS"  # noqa: S105  # nosec B105
    FAIL = "FAIL"
    NO_DATA = "NO_DATA"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ControlStatus(StrEnum):
    # status value, not a password
    PASS = "PASS"  # noqa: S105  # nosec B105
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    MANUAL = "MANUAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ActorType(StrEnum):
    ADMIN = "ADMIN"
    ASSIGNEE = "ASSIGNEE"
    SYSTEM = "SYSTEM"
    CLI = "CLI"
    ANONYMOUS = "ANONYMOUS"


class AuditOutcome(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"
