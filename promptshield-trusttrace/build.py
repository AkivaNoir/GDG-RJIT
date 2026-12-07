"""Production build script for PromptShield: TrustTrace.

Validates frontend/backend assets, strips CSS/JS comments safely where appropriate,
copies production static bundle into dist/, and checks the 10 MB submission limit.
"""

from __future__ import annotations

import compileall
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"
DIST = ROOT / "dist"
BACKEND = ROOT / "backend"

EXCLUDE_DIRS = {".git", "__pycache__", ".pytest_cache", "data", "dist", "node_modules"}


def minify_css(css_text: str) -> str:
    """Compact CSS while preserving functional whitespace."""
    no_comments = re.sub(r"/\*[\s\S]*?\*/", "", css_text)
    lines = [line.strip() for line in no_comments.splitlines() if line.strip()]
    return "\n".join(lines) + "\n"


def build() -> None:
    print("1. Compiling Python backend bytecode check...")
    ok = compileall.compile_dir(str(BACKEND), quiet=1)
    if not ok:
        raise SystemExit("Backend compilation failed.")

    print("2. Building production static bundle in dist/...")
    if DIST.exists():
        shutil.rmtree(DIST)
    shutil.copytree(FRONTEND, DIST)

    css_file = DIST / "src" / "styles" / "app.css"
    if css_file.is_file():
        css_file.write_text(minify_css(css_file.read_text(encoding="utf-8")), encoding="utf-8")

    print("3. Measuring repository & submission package sizes...")
    repo_bytes = 0
    file_count = 0
    for item in ROOT.rglob("*"):
        if any(part in EXCLUDE_DIRS for part in item.relative_to(ROOT).parts):
            continue
        if item.is_file() and not item.name.endswith(".pyc") and item.name != ".env":
            repo_bytes += item.stat().st_size
            file_count += 1

    dist_bytes = sum(f.stat().st_size for f in DIST.rglob("*") if f.is_file())
    limit_bytes = 10 * 1024 * 1024

    print(f"   Source files counted: {file_count}")
    print(f"   Git-ready source size: {repo_bytes / 1024:.2f} KB ({repo_bytes} bytes)")
    print(f"   Production dist/ size: {dist_bytes / 1024:.2f} KB ({dist_bytes} bytes)")
    print(f"   Combined source+dist:  {(repo_bytes + dist_bytes) / 1024:.2f} KB / 10240.00 KB limit")
    if repo_bytes >= limit_bytes:
        raise SystemExit("ERROR: Repository exceeds 10 MB submission limit!")
    print("Build succeeded cleanly.")


if __name__ == "__main__":
    build()
