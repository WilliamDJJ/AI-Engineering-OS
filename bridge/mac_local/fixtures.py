"""Small synthetic fixture shared by the demo and offline tests. Not engineering evidence."""
import json
import uuid
from .protocol.records import CommentRecord, CompleteCommentInventory

def discussion():
    return {
        "title": "Offline reading list",
        "goal": "Describe a local reading list that preserves Unicode titles.",
        "constraints": ["No network access.", "No credentials or external services.", "No automatic publication or execution."],
        "acceptance_criteria": ["A saved draft retains the goal and all three constraints.", "A mock publication remains Backlog with zero runs."],
        "non_goals": ["Do not implement the reading-list product.", "Do not create a real business issue."],
        "decisions": ["Use UTF-8 text, including 中文."], "open_questions": []
    }

def comments(issue, *, deployment):
    review_id, handoff_id, comment_id = (str(uuid.uuid4()) for _ in range(3))
    marker = {"schema_version": 1, "issue_id": issue.id, "handoff_id": handoff_id,
              "version": 1, "review_pass_comment_id": review_id, "review_result": "REVIEW_PASS",
              "final_state": "READY_FOR_HUMAN_REVIEW", "created_at": "2026-09-27T12:01:00Z"}
    body = "<!-- AIEB-HANDOFF-V1 " + json.dumps(marker, ensure_ascii=False, separators=(",", ":")) + " -->\n"
    for title, value in [
        ("Summary", "Synthetic fixture only; no engineering run occurred."),
        ("Changes", "An offline draft and mock record."),
        ("Validation", "Mock assertions; no live service assertion."),
        ("Deliverables", "UTF-8 fixture bytes in an owned temporary directory."),
        ("Risks", "Live provider and state adoption remain unavailable."),
        ("Human Review", "Inspect the local evidence. Done remains a human decision.")
    ]:
        body += "\n## " + title + "\n\n" + value + "\n"
    return CompleteCommentInventory((
        CommentRecord(review_id, issue.id, deployment.binding("reviewer"), "agent", "REVIEW_PASS\nSynthetic review fixture; not a real review.", "2026-09-27T12:00:00Z"),
        CommentRecord(comment_id, issue.id, deployment.binding("lead"), "agent", body, "2026-09-27T12:01:00Z"),
    ), True, "Complete in-memory fixture; no remote pagination")

