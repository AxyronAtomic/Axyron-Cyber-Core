#!/usr/bin/env python3
"""Build the standalone ``axyron`` remote CLI as a single zipapp.

The remote CLI (``core/server/cli.py``) is standard-library only by design:
the OS keyring integration is imported lazily with a file fallback, so the
resulting ``axyron.pyz`` runs on any host with a Python 3.12+ interpreter and
no installation step. Users download one file instead of the repository:

    curl -L <release-url>/axyron.pyz -o axyron && python3 axyron --help
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

CLI_SOURCE = Path(__file__).resolve().parents[2] / "core" / "server" / "cli.py"
SHEBANG = "/usr/bin/env python3"


def build(output: Path) -> Path:
    if not CLI_SOURCE.is_file():
        raise SystemExit(f"missing CLI source: {CLI_SOURCE}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        shutil.copyfile(CLI_SOURCE, staging / "__main__.py")
        zipapp.create_archive(
            staging, target=output, interpreter=SHEBANG, compressed=True)
    output.chmod(0o755)
    return output


def main(argv: list[str] | None = None) -> int:
    default = Path(__file__).resolve().parents[2] / "dist" / "axyron.pyz"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=default,
                        help=f"output path (default: {default})")
    args = parser.parse_args(argv)
    output = build(args.output)
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
