"""Lightweight, dependency-free GitHub Actions workflow checks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re


@dataclass(frozen=True, order=True)
class Finding:
    """A security or hardening observation in a workflow file."""

    file: str
    line: int
    rule: str
    severity: str
    message: str


_ACTION_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.IGNORECASE)
_RUN_RE = re.compile(r"^\s*-?\s*run:\s*[|>]?-?\s*(.*)$", re.IGNORECASE)
_PERMISSIONS_RE = re.compile(r"^\s*permissions:\s*(.*)$", re.IGNORECASE)


def audit_text(text: str, file: str = "<memory>") -> list[Finding]:
    """Audit one workflow's YAML text using conservative line-based heuristics."""
    lines = text.splitlines()
    findings: list[Finding] = []
    has_permissions = any(_PERMISSIONS_RE.match(line) for line in lines)

    if not has_permissions:
        findings.append(Finding(file, 1, "WS001", "warning",
            "No explicit permissions block; set least-privilege GITHUB_TOKEN permissions."))

    for index, line in enumerate(lines):
        action_match = _ACTION_RE.match(line)
        if action_match:
            action = action_match.group(1).strip("'\"")
            if "@" in action and not action.startswith("./"):
                ref = action.rsplit("@", 1)[1]
                if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                    findings.append(Finding(file, index + 1, "WS002", "warning",
                        f"Action '{action}' is not pinned to a full 40-character commit SHA."))
            elif not action.startswith("./"):
                findings.append(Finding(file, index + 1, "WS002", "warning",
                    f"Action '{action}' does not use an immutable commit SHA."))

        if re.search(r"\bpull_request_target\s*:", line):
            findings.append(Finding(file, index + 1, "WS003", "error",
                "pull_request_target runs with elevated trust; review all checked-out and executed code."))

        if re.search(r"\bcontents\s*:\s*write\b", line):
            findings.append(Finding(file, index + 1, "WS004", "warning",
                "contents: write grants repository write access; verify that this job needs it."))

        run_match = _RUN_RE.match(line)
        if run_match:
            command = run_match.group(1)
            if re.search(r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request)\.(?:title|body)|github\.event\.comment\.body)", command):
                findings.append(Finding(file, index + 1, "WS005", "error",
                    "Untrusted event text is interpolated directly into a shell command; pass it through an environment variable."))

    return sorted(findings)


def discover_workflows(path: Path) -> list[Path]:
    """Return workflow YAML files below a repository or workflow directory."""
    if path.is_file():
        return [path] if path.suffix.lower() in {".yml", ".yaml"} else []
    candidates = path / ".github" / "workflows" if (path / ".github" / "workflows").is_dir() else path
    if not candidates.exists():
        return []
    return sorted(p for p in candidates.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"})


def audit_path(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for workflow in discover_workflows(path):
        try:
            content = workflow.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            findings.append(Finding(str(workflow), 1, "WS000", "error", f"Could not read workflow: {exc}"))
            continue
        findings.extend(audit_text(content, str(workflow)))
    return findings
