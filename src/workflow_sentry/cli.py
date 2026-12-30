from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .audit import audit_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Check GitHub Actions workflows for common security footguns.")
    parser.add_argument("path", nargs="?", default=".", help="repository, workflow directory, or YAML file (default: current directory)")
    parser.add_argument("--strict", action="store_true", help="exit non-zero for warnings as well as errors")
    args = parser.parse_args()

    findings = audit_path(Path(args.path))
    if not findings:
        print("No findings. (This is a heuristic check, not a security guarantee.)")
        return 0

    for item in findings:
        print(f"{item.file}:{item.line}: {item.severity.upper()} {item.rule} {item.message}")
    errors = any(item.severity == "error" for item in findings)
    return 1 if errors or args.strict else 0


if __name__ == "__main__":
    sys.exit(main())
