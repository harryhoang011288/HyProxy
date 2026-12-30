"""Check repository skill discovery and links without a local Codex installation."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SKILLS = ROOT / ".agents" / "skills"
SKILL_REFERENCE = re.compile(r"\$(hyproxy-[a-z0-9-]+)")


def check_references(path, source, known):
    unknown = set(SKILL_REFERENCE.findall(source)) - known
    if unknown:
        raise ValueError(f"Unknown skill references in {path}: {sorted(unknown)}")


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

    for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", source):
        if "://" not in target and not (folder / target).exists():
            raise ValueError(f"Missing link target in {path} -> {target}")
    print(f"Validated {folder.name}")


if __name__ == "__main__":
    index = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    listed = set(SKILL_REFERENCE.findall(index))
    actual = {folder.name for folder in SKILLS.iterdir() if folder.is_dir() and folder.name.startswith("hyproxy-")}
    if not actual or actual != listed:
        raise ValueError(f"Skills and AGENTS.md disagree on {sorted(actual ^ listed)}")
    readme = ROOT / "README.md"
    check_references(readme, readme.read_text(encoding="utf-8"), actual)
    for skill in sorted(actual):
        validate(SKILLS / skill, actual)
