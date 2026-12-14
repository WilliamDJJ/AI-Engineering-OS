"""Immutable values exchanged by the narrowly scoped provider consumer."""
from dataclasses import dataclass

@dataclass(frozen=True)
class IssueRecord:
    id: str
    identifier: str
    title: str
    workspace_id: str
    project_id: str
    status: str
    status_category: str
    assignee_id: str | None
    assignee_type: str | None
    description: str
    creator_id: str | None = None
    creator_type: str | None = None

@dataclass(frozen=True)
class CommentRecord:
    id: str
    issue_id: str
    author_id: str
    author_type: str
    content: str
    created_at: str

@dataclass(frozen=True)
class CompleteCommentInventory:
    records: tuple[CommentRecord, ...]
    complete: bool
    completeness_evidence: str
