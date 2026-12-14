"""Check the active release instructions and the README shipped in package metadata."""
from email import policy
from email.parser import BytesParser
import hashlib
from pathlib import Path
import re
import tomllib


QUICK_STARTS = {
    "README.md": ("Offline mock quick start", "**Version:**"),
    "README.zh-CN.md": ("离线 mock 快速开始", "**版本：**"),
    "docs/PLATFORMS.md": ("Portable Linux mock", None),
}
MAINTENANCE = ("docs/UPGRADES.md", "docs/RECOVERY.md", "docs/LOCAL-MAINTENANCE.md")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
ARTIFACT = re.compile(r"\bai_engineering_os-[\w.+-]+(?:\.whl|\.tar\.gz)\b")
BANNER_VERSION = re.compile(
    r"\b(?:version|(?:engineering|release|current) candidate|current release)"
    r"\s*[:=]?\s*v?(" + VERSION + r")\b", re.IGNORECASE
)


def section(text, heading):
    """Read a named peer section, including its subordinate headings."""
    lines = text.splitlines()
    marker = "## " + heading
    if lines.count(marker) != 1:
        raise ValueError(f"Missing or ambiguous quick start heading {heading}")
    start = lines.index(marker) + 1
    end = next((i for i in range(start, len(lines)) if re.match(r"^#{1,2} ", lines[i])), len(lines))
    return "\n".join(lines[start:end])


def check_release_docs(source, version):
    project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if (project["version"] != version or project["name"] != "ai-engineering-os"
            or project["readme"] != "README.md" or not project.get("requires-python")):
        raise ValueError("Release documentation disagrees with project metadata")
    wheel = f"ai_engineering_os-{version}-py3-none-any.whl"
    sdist = f"ai_engineering_os-{version}.tar.gz"
    first_commands = None
    for path, (heading, label) in QUICK_STARTS.items():
        text = (source / path).read_text(encoding="utf-8")
        if label:
            introduction = text.split("\n## ", 1)[0]
            declarations = re.findall(r"^" + re.escape(label) + r"[ \t]+(\S+)", introduction, re.MULTILINE)
            if declarations != [version]:
                raise ValueError(f"Wrong or missing release declaration in {path}")
        quick_start = section(text, heading)
        if set(ARTIFACT.findall(quick_start)) != {wheel, sdist}:
            raise ValueError(f"Wrong or missing distribution filename in {path}")
        blocks = re.findall(r"^```sh\n(.*?)^```$", quick_start, re.MULTILINE | re.DOTALL)
        if len(blocks) != 1 or wheel not in blocks[0]:
            raise ValueError(f"Expected one wheel quick start in {path}")
        if first_commands is None:
            first_commands = blocks[0]
        elif first_commands != blocks[0]:
            raise ValueError(f"Quick start commands differ in {path}")
    install = (source / "docs/INSTALL.md").read_text(encoding="utf-8")
    opening = install.split("\n# ", 1)[0]
    if set(ARTIFACT.findall(opening)) != {sdist}:
        raise ValueError("Wrong or missing sdist in installation quick start")
    notes = (source / "docs/RELEASE-NOTES.md").read_text(encoding="utf-8").splitlines()
    if not notes or not re.match(r"^# " + re.escape(version) + r"(?:\s|$)", notes[0]):
        raise ValueError("First release-note heading must identify the current package")
    # These three lead paragraphs describe current availability. Later sections
    # describe specific earlier protocols and must retain those version numbers.
    for path in MAINTENANCE:
        text = (source / path).read_text(encoding="utf-8").strip()
        paragraphs = re.split(r"\n[ \t]*\n", text, maxsplit=2)
        if re.fullmatch(r"#[ \t]+[^\n]+", paragraphs[0]):
            paragraphs = paragraphs[1:]
        lines = paragraphs[0].splitlines() if paragraphs else []
        if not lines or any(not line.startswith(">") for line in lines):
            raise ValueError(f"Missing maintenance status in {path}")
        status = " ".join(line[1:].strip() for line in lines).strip()
        if not status:
            raise ValueError(f"Empty maintenance status in {path}")
        for found in BANNER_VERSION.findall(status):
            if found != version:
                raise ValueError(f"Stale current-version reference in {path}")
    return project


def check_core_metadata(path, project, readme_sha256):
    message = BytesParser(policy=policy.compat32).parsebytes(Path(path).read_bytes())
    if message.defects:
        raise ValueError("Malformed package metadata")
    expected = {"Name": project["name"], "Version": project["version"],
                "Description-Content-Type": "text/markdown", "Requires-Python": project["requires-python"]}
    for key, value in expected.items():
        values = message.get_all(key, [])
        if key == "Requires-Python" and len(values) == 1:
            values = [sorted(part.strip() for part in str(values[0]).split(","))]
            value = sorted(part.strip() for part in value.split(","))
        if values != [value]:
            raise ValueError(f"Package metadata disagrees with the source field {key}")
    payload = message.get_payload(decode=True)
    if not isinstance(payload, bytes) or hashlib.sha256(payload).hexdigest() != readme_sha256:
        raise ValueError("Packaged project description differs from the release README")
