# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6"]
# ///
"""Check that the front matter of SKILL.md is valid YAML with a name and a description.

Run: uv run scripts/check-frontmatter.py [SKILL.md]
"""

import re
import sys
from pathlib import Path

import yaml


def check(path: Path) -> list[str]:
    """Return fixed messages for the problems in the file. No message holds text from the file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ["cannot read the file as UTF-8 text"]

    match = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    if match is None:
        return ["no front matter between '---' lines"]
    try:
        data = yaml.safe_load(match.group(1))
    except yaml.YAMLError as error:
        # Give the position only. The parser's own message quotes the line.
        mark = getattr(error, "problem_mark", None)
        if mark is None:
            return ["the front matter is not valid YAML"]
        # The front matter starts on line 2 of the file.
        return [
            f"line {mark.line + 2}, column {mark.column + 1}: the front matter is not valid YAML"
        ]
    except Exception:  # noqa: BLE001 - every failure must give a fixed message
        # For example, a tagged scalar that the parser cannot convert.
        return ["the front matter has a value that the YAML parser cannot convert"]

    if not isinstance(data, dict):
        return ["the front matter is not a mapping"]
    problems = []
    name = data.get("name")
    description = data.get("description")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
        problems.append("'name' must be lowercase words joined by hyphens")
    elif len(name) > 64:
        problems.append("'name' is longer than 64 characters")
    if not isinstance(description, str) or not description.strip():
        problems.append("'description' must be a string that is not empty")
    elif len(description) > 1024:
        problems.append("'description' is longer than 1024 characters")
    return problems


def main() -> int:
    default = Path(__file__).resolve().parent.parent / "SKILL.md"
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    try:
        problems = check(path)
    except Exception:  # noqa: BLE001 - every failure must give a fixed message
        problems = ["the check failed in a way that it does not handle"]
    for problem in problems:
        print(f"{path}: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"{path}: the front matter is valid YAML with a name and a description")
    return 0


if __name__ == "__main__":
    sys.exit(main())
