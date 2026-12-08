"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from grc_engine.db.models.audit import AuditLogEntry
from grc_engine.db.models.evidence import (
    CheckResultRecord,
    CollectionErrorRecord,
    CollectionRun,
    ControlEvaluation,
    EvaluationRun,
    EvidenceControlLink,
    EvidenceItem,
    EvidenceReuseLog,
)
from grc_engine.db.models.frameworks import (
    CrosswalkMapping,
    Framework,
    FrameworkControl,
    FrameworkVersion,
)
from grc_engine.db.models.identity import (
    AccessKey,
    AdminPasswordHistory,
    AdminPasswordResetToken,
    AdminRecoveryCode,
    AdminUser,
    Assignee,
    EmailOtpChallenge,
    ProjectOwner,
    ProjectRoleAssignment,
    SessionRecord,
)
from grc_engine.db.models.mail import OutboundEmail
from grc_engine.db.models.projects import (
    Project,
    ProjectControl,
    ProjectControlCheck,
    ProjectScope,
)
from grc_engine.db.models.questionnaire import (
    Answer,
    Assignment,
    EvidenceRequest,
    EvidenceRequestControlLink,
    Question,
    QuestionControlLink,
    QuestionGroup,
    Reminder,
    ResponseSet,
    Review,
    UploadedFile,
)

APPEND_ONLY_TABLES = ("audit_log", "evidence_items", "evidence_control_links")
"""Tables where UPDATE/DELETE/TRUNCATE are forbidden (trigger + privileges)."""

__all__ = [
    "APPEND_ONLY_TABLES",
    "AccessKey",
    "AdminPasswordHistory",
    "AdminPasswordResetToken",
    "AdminRecoveryCode",
    "AdminUser",
    "Answer",
    "Assignee",
    "Assignment",
    "AuditLogEntry",
    "CheckResultRecord",
    "CollectionErrorRecord",
    "CollectionRun",
    "ControlEvaluation",
    "CrosswalkMapping",
    "EmailOtpChallenge",
    "EvaluationRun",
    "EvidenceControlLink",
    "EvidenceItem",
    "EvidenceRequest",
    "EvidenceRequestControlLink",
    "EvidenceReuseLog",
    "Framework",
    "FrameworkControl",
    "FrameworkVersion",
    "OutboundEmail",
    "Project",
    "ProjectControl",
    "ProjectControlCheck",
    "ProjectOwner",
    "ProjectRoleAssignment",
    "ProjectScope",
    "Question",
    "QuestionControlLink",
    "QuestionGroup",
    "Reminder",
    "ResponseSet",
    "Review",
    "SessionRecord",
    "UploadedFile",
]
