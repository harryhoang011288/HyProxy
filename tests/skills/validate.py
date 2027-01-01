"""Check repository skill discovery and links without a local Codex installation."""
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[2]
SKILLS = ROOT / ".agents" / "skills"
SKILL_REFERENCE = re.compile(r"\$(hyproxy-[a-z0-9-]+)")


def check_references(path, source, known):
    unknown = set(SKILL_REFERENCE.findall(source)) - known
    if unknown:
        raise ValueError(f"Unknown skill references in {path}: {sorted(unknown)}")


def prose(source):
    """Skip fenced code blocks, especially PowerShell comments starting with #."""
    fence = None
    for line in source.splitlines():
        if fence:
            if re.fullmatch(r" {0,3}" + fence + r"+\s*", line):
                fence = None
        elif match := re.match(r" {0,3}(`{3,}|~{3,})", line):
            fence = match.group(1)
        else:
            yield line


def heading_ids(source):
    """GitHub-style fragments for the ATX headings used in this repository."""
    ids = set()
    for line in prose(source):
        if match := re.match(r" {0,3}#{1,6}\s+(.+)", line):
            title = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", match.group(1))
            title = re.sub(r"\s+#+\s*$", "", title)
            base = re.sub(r"[^\w -]", "", title.strip().lower()).replace(" ", "-")
            slug = base
            i = 0
            while slug in ids:
                i += 1
                slug = f"{base}-{i}"
            ids.add(slug)
    return ids


def check_links(path, source):
    headings = {}
    for target in re.findall(r"\]\(([^)]+)\)", "\n".join(prose(source))):
        link = urlsplit(target)
        if link.scheme or link.netloc:
            continue
        dest = path.parent / unquote(link.path) if link.path else path
        if not dest.exists():
            raise ValueError(f"Missing link target in {path} -> {target}")
        if link.fragment and dest.suffix.lower() == ".md":
            if dest not in headings:
                headings[dest] = heading_ids(dest.read_text(encoding="utf-8"))
            if unquote(link.fragment) not in headings[dest]:
                raise ValueError(f"Missing heading in {path} -> {target}")


def validate(folder, known):
    path = folder / "SKILL.md"
    source = path.read_text(encoding="utf-8")
    check_references(path, source, known)
    header = re.match(r"^---\n(.*?)\n---\n", source, re.DOTALL)
    if not header or not source[header.end():].strip():
        raise ValueError(f"{path} needs frontmatter and instructions")
    fields = yaml.safe_load(header.group(1))
    if fields.get("name") != folder.name or not re.fullmatch(r"hyproxy-[a-z0-9]+(-[a-z0-9]+)*", folder.name):
        raise ValueError(f"Skill name must match {folder.name}")
    if not isinstance(fields.get("description"), str) or not fields["description"].strip():
        raise ValueError(f"Missing description in {path}")

    metadata = folder / "agents/openai.yaml"
    interface = yaml.safe_load(metadata.read_text(encoding="utf-8"))["interface"]
    check_references(metadata, interface["default_prompt"], known)
    if not interface["display_name"].strip() or not 25 <= len(interface["short_description"]) <= 64:
        raise ValueError(f"Check display name and short description for {folder.name}")
    if f"${folder.name}" not in interface["default_prompt"].split():
        raise ValueError(f"Default prompt must invoke {folder.name}")

    check_links(path, source)
    print(f"Validated {folder.name}")


if __name__ == "__main__":
    index = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    listed = set(SKILL_REFERENCE.findall(index))
    actual = {folder.name for folder in SKILLS.iterdir() if folder.is_dir() and folder.name.startswith("hyproxy-")}
    if not actual or actual != listed:
        raise ValueError(f"Skills and AGENTS.md disagree on {sorted(actual ^ listed)}")
    for doc in ("AGENTS.md", "README.md", "docs/architecture.md"):
        path = ROOT / doc
        source = path.read_text(encoding="utf-8")
        check_references(path, source, actual)
        check_links(path, source)
    for skill in sorted(actual):
        validate(SKILLS / skill, actual)
