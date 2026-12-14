"""Small local producer; no inbox scan, network, subprocess, SQLite or runner."""
from __future__ import annotations

import datetime as dt
import errno
import fcntl
import json
import os
import re
import stat
import sys
import unicodedata
import uuid
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path, PosixPath

from .protocol.rendering import canonical_json_bytes, content_sha256

MAX_BYTES = 1_048_576
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$")
TRIGGER = "进入待规划"


class Rejected(ValueError):
    pass


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_uuid(value):
    if not isinstance(value, str) or not UUID.fullmatch(value):
        raise Rejected("Canonical UUID required")
    return value


def text(value, maximum=8000):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or "\r" in value or "\x00" in value:
        raise Rejected("Expected bounded nonempty LF text")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise Rejected("Invalid UTF-8 text") from exc
    return value


def fields(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= set(value) or set(value) - set(required) - set(optional):
        raise Rejected("Unexpected or missing fields")


def strings(value):
    if not isinstance(value, list) or len(value) > 40:
        raise Rejected("Expected at most 40 text entries")
    return [text(item, 1000) for item in value]


def strict_json(data: bytes):
    return _decode_json(data, MAX_BYTES)


def _decode_json(data: bytes, limit: int):
    """Shared strict syntax; callers own their specific resource contract."""
    if len(data) > limit or data.startswith(b"\xef\xbb\xbf") or b"\r" in data:
        raise Rejected("Expected bounded UTF-8 JSON without BOM or CR")
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise Rejected("Duplicate JSON key")
        return result
    def constant(_):
        raise Rejected("Non-finite JSON number")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise Rejected("Invalid JSON") from exc


# The supported CPython 3.12 POSIX resolver walks once from the root, then
# Path.resolve(strict=False) stats its result to diagnose symlink loops. Keep
# that exact sequence. Cache only the spelling of each possible prefix.
@lru_cache(maxsize=512)
def _resolution_prefixes(path):
    names = path.parts[1:]
    base = '/'
    result = []
    for name in names:
        prefix = os.path.join(base, name)
        result.append(prefix)
        base = prefix
    return tuple(result)


def resolution_matches(path):
    # Other resolver implementations retain their ordinary public behavior.
    walk = getattr(os.path, '_joinrealpath', None)
    if (type(path) is not PosixPath or sys.implementation.name != 'cpython'
            or sys.version_info[:2] != (3, 12) or walk is None
            or path.anchor != '/' or '..' in path.parts):
        return path.resolve() == path
    prefixes = _resolution_prefixes(path)
    resolved = str(path)
    try:
        for index, prefix in enumerate(prefixes):
            try:
                mode = os.lstat(prefix).st_mode
            except OSError:
                continue
            if stat.S_ISLNK(mode):
                # Resume the same standard-library walk at the link just
                # observed, keeping its loop table and the unresolved suffix.
                seen = {prefix: None}
                base = prefixes[index-1] if index else '/'
                replacement, complete = walk(base, os.readlink(prefix), False, seen)
                rest = '/'.join(path.parts[index+2:])
                if complete:
                    seen[prefix] = replacement
                    resolved, _ = walk(replacement, rest, False, seen)
                else:
                    resolved = os.path.join(replacement, rest)
                resolved = os.path.abspath(resolved)
                break
        try:
            os.stat(resolved)
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise RuntimeError("Symlink loop from %r" % error.filename) from error
        raise
    return resolved == str(path)


def has_name_alias(names, spelling, folded):
    # Directory names come from this call's complete, fresh enumeration.
    # ASCII folding preserves length. Non-ASCII spellings can fold to ASCII.
    ascii_key = folded.encode('ascii') if isinstance(spelling, bytes) else folded
    width = len(ascii_key)
    for name in names:
        if name.isascii():
            if len(name) == width and name != spelling and name.lower() == ascii_key:
                return True
        elif name != spelling and unicodedata.normalize('NFC', os.fsdecode(name)).casefold() == folded:
            return True
    return False


def _relative_parts(relative):
    if relative == ".":
        parts = ()
    else:
        if not isinstance(relative, str) or "\\" in relative or relative.startswith("/"):
            raise Rejected("Relative POSIX path required")
        parts = tuple(relative.split("/"))
        if any(p in ("", ".", "..") for p in parts):
            raise Rejected("Empty/dot/traversal component")
    return parts


def _child_paths(root, parts):
    for part in parts:
        root = root / part
        yield root


@lru_cache(maxsize=256)
def _relative_children(root, relative):
    """Cache only lexical prefixes for ordinary immutable inputs."""
    return tuple(_child_paths(root, _relative_parts(relative)))


class Tree:
    """Private, cooperative single-user files, not a hostile-process sandbox."""
    def __init__(self, root: Path):
        self.root = Path(root).absolute()
        if not self.root.is_dir() or not resolution_matches(self.root):
            raise Rejected("Root must exist and have no symlink aliases")
        self.identity = (self.root.stat().st_dev, self.root.stat().st_ino)
        self.path(".")

    def path(self, relative: str) -> Path:
        if (type(relative) is str and type(self.root) is PosixPath
                and len(relative) <= 1024 and relative.count("/") <= 32):
            current = self.root
            children = _relative_children(current, relative)
        else:
            parts = _relative_parts(relative)
            current = self.root
            children = _child_paths(current, parts)
        root_stat = current.lstat()
        if stat.S_ISLNK(root_stat.st_mode) or (root_stat.st_dev, root_stat.st_ino) != self.identity:
            raise Rejected("Root identity changed")
        for current in children:
            try:
                st = current.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
                raise Rejected("Symlink or foreign owner rejected")
        return current

    def mkdir(self, relative):
        if relative == '.':
            # The tree already owns this exact root. Observe its type and identity
            # around a full current pathname check without attempting creation.
            before = self.root.lstat()
            path = self.path(relative)
            after = path.lstat()
            if (not stat.S_ISDIR(before.st_mode) or not stat.S_ISDIR(after.st_mode)
                    or (before.st_dev, before.st_ino) != self.identity
                    or (after.st_dev, after.st_ino) != self.identity or before.st_uid != after.st_uid):
                raise Rejected('Owned directory root changed')
            return path
        path = self.path(relative)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path(relative)
        if not path.is_dir():
            raise Rejected("Directory required")
        return path

    def read(self, relative):
        path = self.path(relative)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_size > MAX_BYTES:
                raise Rejected("Private ordinary bounded file required")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise Rejected("File grew beyond limit")
            return data
        finally:
            os.close(fd)

    @staticmethod
    def sync_dir(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def write(self, relative, data: bytes, *, replace=False):
        if not isinstance(data, bytes) or len(data) > MAX_BYTES:
            raise Rejected("Bounded bytes required")
        path = self.path(relative)
        self.mkdir(str(path.parent.relative_to(self.root)))
        if path.exists():
            old = self.read(relative)
            if old == data:
                return
            if not replace:
                raise Rejected("Existing artifact differs; never overwrite")
        temp = path.parent / ("." + path.name + "." + uuid.uuid4().hex + ".tmp")
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            self.path(relative)
            if replace:
                os.replace(temp, path)
            else:
                # Atomic no-replace publication; no check-then-rename overwrite.
                os.link(temp, path, follow_symlinks=False)
                temp.unlink()
            self.sync_dir(path.parent)
            if self.read(relative) != data:
                raise Rejected("Write readback differs")
        finally:
            if temp.exists():
                temp.unlink()

    @contextmanager
    def lock(self, relative, *, existing=False):
        path = self.path(relative)
        flags = os.O_RDWR | os.O_NOFOLLOW
        if not existing:
            self.mkdir(str(path.parent.relative_to(self.root)))
            flags |= os.O_CREAT
        try:
            fd = os.open(path, flags, 0o600)
        except FileNotFoundError as exc:
            if existing:
                raise Rejected("Required existing lock is missing") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                raise Rejected("Unsafe lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Rejected("Another local operation holds the lock") from exc
            if existing and not os.path.samestat(st, self.path(relative).lstat()):
                raise Rejected("Existing lock identity changed")
            yield
        finally:
            os.close(fd)


def validate_discussion(value):
    fields(value, {"title", "goal", "constraints", "acceptance_criteria", "non_goals", "decisions", "open_questions"})
    text(value["title"], 200)
    text(value["goal"])
    for name in ("constraints", "acceptance_criteria", "non_goals", "decisions", "open_questions"):
        strings(value[name])
    if not value["acceptance_criteria"]:
        raise Rejected("At least one observable acceptance criterion required")


def render_spec(value):
    sections = [f"# {value['title']}", "## Goal\n\n" + value["goal"]]
    for name, title in [("constraints", "Constraints"), ("acceptance_criteria", "Acceptance criteria"),
                        ("non_goals", "Non-goals"), ("decisions", "Decisions"), ("open_questions", "Open questions")]:
        sections.append("## " + title + "\n\n" + ("\n".join("- " + x for x in value[name]) or "None recorded."))
    return ("\n\n".join(sections) + "\n").encode("utf-8")


def draft_values(discussion,request_id,created_at):
    validate_discussion(discussion)
    data,spec=canonical_json_bytes(discussion),render_spec(discussion)
    receipt={"schema_version":1,"request_id":request_id,"created_at":created_at,
        "status":"DRAFT_NOT_PUBLISHED","publication_approved":False,"execution_approved":False,
        "source":"Codex Local file input; no ordinary Chat transfer claim",
        "discussion_sha256":content_sha256(data),"spec_sha256":content_sha256(spec)}
    return data,spec,receipt

def save_draft(root: Path, discussion: dict, *, request_id=None) -> dict:
    validate_discussion(discussion)
    tree = Tree(root)
    data, spec = canonical_json_bytes(discussion), render_spec(discussion)
    request_id = canonical_uuid(request_id) if request_id else str(uuid.uuid4())
    rel = ".ai/drafts/" + request_id
    with tree.lock(".ai/drafts/.draft.lock"):
        intent=rel+'/producer-intent.json'
        sha=content_sha256(canonical_json_bytes(discussion))
        if tree.path(intent).exists():
            saved=strict_json(tree.read(intent))
            if saved['discussion_sha256']!=sha:raise Rejected('Same-ID draft content changed')
        else:
            if tree.path(rel).exists():raise Rejected('Unknown partial draft; reconcile without overwriting')
            saved={'discussion_sha256':sha,'created_at':now()}
            tree.write(intent,canonical_json_bytes(saved))
        data,spec,receipt=draft_values(discussion,request_id,saved['created_at'])
        tree.write(rel + "/discussion.json", data)
        tree.write(rel + "/spec.md", spec)
        tree.write(rel + "/draft.json", canonical_json_bytes(receipt))
    return receipt


def validate_packet(packet, expected_project_id):
    fields(packet, {"schema_version", "request_id", "action", "human_trigger", "created_at",
                    "project", "issue", "spec_relative_path"})
    if type(packet["schema_version"]) is not int or packet["schema_version"] != 1:
        raise Rejected("schema_version must be integer 1")
    canonical_uuid(packet["request_id"])
    if packet["action"] != "publish_to_planning" or packet["human_trigger"] != TRIGGER:
        raise Rejected("Only explicit planning publication supported")
    ts = packet["created_at"]
    if not isinstance(ts, str) or len(ts) > 40 or not TIME.fullmatch(ts):
        raise Rejected("RFC3339 timestamp required")
    try:
        dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Rejected("Invalid date") from exc
    fields(packet["project"], {"multica_project_id"}, {"display_name"})
    if canonical_uuid(packet["project"]["multica_project_id"]) != canonical_uuid(expected_project_id):
        raise Rejected("Project binding mismatch")
    if "display_name" in packet["project"]:
        text(packet["project"]["display_name"], 200)
    fields(packet["issue"], {"title", "planning_summary"}, {"acceptance_criteria", "non_goals"})
    text(packet["issue"]["title"], 200)
    text(packet["issue"]["planning_summary"])
    for name in ("acceptance_criteria", "non_goals"):
        strings(packet["issue"].get(name, []))
    rel = packet["spec_relative_path"]
    if not isinstance(rel, str) or not 14 <= len(rel) <= 240 or not re.fullmatch(r"\.ai/specs/[A-Za-z0-9][A-Za-z0-9._/-]*\.md", rel):
        raise Rejected("Invalid spec path")
    if any(x in ("", ".", "..") for x in rel.split("/")):
        raise Rejected("Spec traversal/dot component rejected")


def prepare_preview(root: Path, request_id: str, project_id: str, *, human_trigger: str, approval_ref: str):
    """Create an inert packet preview only. No operational spec/inbox is written."""
    canonical_uuid(request_id)
    canonical_uuid(project_id)
    if human_trigger != TRIGGER:
        raise Rejected("Exact human planning trigger required")
    text(approval_ref, 500)
    tree = Tree(root)
    rel = ".ai/drafts/" + request_id
    with tree.lock(".ai/drafts/.draft.lock"):
        receipt = strict_json(tree.read(rel + "/draft.json"))
        discussion_bytes, spec = tree.read(rel + "/discussion.json"), tree.read(rel + "/spec.md")
        value = strict_json(discussion_bytes)
        validate_discussion(value)
        if receipt.get("request_id") != request_id or receipt.get("status") != "DRAFT_NOT_PUBLISHED":
            raise Rejected("Draft identity/status mismatch")
        if content_sha256(discussion_bytes) != receipt.get("discussion_sha256") or content_sha256(spec) != receipt.get("spec_sha256") or render_spec(value) != spec:
            raise Rejected("Draft content changed; create a new draft revision")
        if value["open_questions"]:
            raise Rejected("Resolve open questions before preparing a planning packet")
        summary = value["goal"] + "\n\nConstraints:\n" + "\n".join("- " + x for x in value["constraints"])
        packet = {
            "schema_version": 1, "request_id": request_id, "created_at": receipt["created_at"],
            "action": "publish_to_planning", "human_trigger": TRIGGER,
            "project": {"multica_project_id": project_id},
            "issue": {"title": value["title"], "planning_summary": summary,
                      "acceptance_criteria": value["acceptance_criteria"], "non_goals": value["non_goals"]},
            "spec_relative_path": ".ai/specs/" + request_id + ".md",
        }
        validate_packet(packet, project_id)
        result = {
            "mode": "LOCAL_PREVIEW_ONLY", "status": "NOT_PUBLISHED", "execution_approved": False,
            "planning_approval_ref": approval_ref, "packet": packet,
            "packet_sha256": content_sha256(canonical_json_bytes(packet)),
            "spec_utf8": spec.decode("utf-8"), "spec_sha256": content_sha256(spec),
        }
        tree.write(rel + "/planning-preview.json", canonical_json_bytes(result))
    return result
