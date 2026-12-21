from dataclasses import dataclass

from app.models import ArtifactApprovalStatus, AuthorshipType, RiskClass


@dataclass(frozen=True)
class RiskAssessment:
    risk_class: RiskClass
    approval_status: ArtifactApprovalStatus


class RiskAssessmentService:
    def assess(self, authorship_type: AuthorshipType) -> RiskAssessment:
        if authorship_type is AuthorshipType.HUMAN_ONLY:
            return RiskAssessment(RiskClass.LOW, ArtifactApprovalStatus.NOT_REQUIRED)
        if authorship_type is AuthorshipType.AI_ASSISTED:
            return RiskAssessment(RiskClass.MEDIUM, ArtifactApprovalStatus.PENDING)
        if authorship_type is AuthorshipType.INCONCLUSIVE:
            return RiskAssessment(RiskClass.MEDIUM, ArtifactApprovalStatus.PENDING)
        return RiskAssessment(RiskClass.HIGH, ArtifactApprovalStatus.PENDING)
