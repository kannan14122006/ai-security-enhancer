"""Load a target codebase into memory and render it for the agents."""

from __future__ import annotations

from pathlib import Path

CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rb", ".php",
    ".cs", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".scala", ".sh", ".bash",
    ".sql", ".html", ".htm", ".vue", ".svelte", ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".conf", ".xml", ".tf", ".gradle",
}
CODE_NAMES = {"Dockerfile", "requirements.txt", "package.json", "Pipfile", "Gemfile", "go.mod", "pom.xml",
              "nginx.conf", "docker-compose.yml"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox",
             "target", "vendor", ".next", ".idea", ".vscode", ".mypy_cache", ".pytest_cache"}
# Never sent to the API: files expected to hold real secrets.
NEVER_SEND = {".env", ".pem", ".key", ".p12", ".pfx", ".jks"}
MAX_FILE_BYTES = 200_000


class TooLarge(Exception):
    pass


class Codebase:
    def __init__(self, root: Path, files: dict[str, str], skipped: list[str]):
        self.root = root
        self.original = dict(files)
        self.current = dict(files)  # patched in memory as fixes land
        self.skipped = skipped

    @classmethod
    def load(cls, root: Path, max_chars: int) -> "Codebase":
        root = root.resolve()
        paths = [root] if root.is_file() else sorted(root.rglob("*"))
        base = root.parent if root.is_file() else root
        files, skipped, total = {}, [], 0
        for p in paths:
            if not p.is_file():
                continue
            rel = p.relative_to(base).as_posix()
            parts = set(p.relative_to(base).parts[:-1])
            if parts & SKIP_DIRS or any(x.startswith("secenhancer-report") for x in parts):
                continue
            if p.suffix in NEVER_SEND or p.name.startswith(".env"):
                skipped.append(f"{rel} (secret-bearing file, never sent)")
                continue
            if p.suffix not in CODE_EXT and p.name not in CODE_NAMES:
                continue
            if p.stat().st_size > MAX_FILE_BYTES:
                skipped.append(f"{rel} (> {MAX_FILE_BYTES} bytes)")
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                skipped.append(f"{rel} (not UTF-8)")
                continue
            files[rel] = text
            total += len(text)
        if not files:
            raise FileNotFoundError(f"No scannable source files under {root}")
        if total > max_chars:
            raise TooLarge(
                f"{len(files)} files / {total:,} chars exceeds --max-chars {max_chars:,}. "
                "Point the scan at a narrower directory or raise --max-chars."
            )
        return cls(base, files, skipped)

    @classmethod
    def from_files(cls, uploads: dict[str, str], max_chars: int) -> "Codebase":
        """Build a codebase from uploaded/pasted files (hosted mode). Paths are sanitised; nothing touches disk."""
        files, skipped, total = {}, [], 0
        for raw, text in uploads.items():
            parts = [x for x in str(raw).replace("\\", "/").split("/") if x not in ("", ".", "..")]
            if not parts or not isinstance(text, str):
                continue
            rel = "/".join(parts)[:200]
            name = parts[-1]
            suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if set(parts[:-1]) & SKIP_DIRS:
                continue
            if suffix in NEVER_SEND or name.startswith(".env"):
                skipped.append(f"{rel} (secret-bearing file, never sent)")
                continue
            if suffix not in CODE_EXT and name not in CODE_NAMES:
                skipped.append(f"{rel} (not a recognised source file)")
                continue
            if len(text.encode()) > MAX_FILE_BYTES:
                skipped.append(f"{rel} (> {MAX_FILE_BYTES} bytes)")
                continue
            files[rel] = text
            total += len(text)
        if not files:
            raise FileNotFoundError("No scannable source files in the upload (e.g. .py, .js, .php, .java).")
        if total > max_chars:
            raise TooLarge(f"{len(files)} files / {total:,} chars is over the {max_chars:,}-char limit "
                           "for the free online version. Upload fewer files.")
        return cls(Path("upload"), files, skipped)

    @property
    def char_count(self) -> int:
        return sum(len(t) for t in self.current.values())

    def render(self, which: str = "current") -> str:
        src = self.current if which == "current" else self.original
        out = ["<codebase>"]
        for path, text in src.items():
            lines = text.splitlines()
            width = len(str(len(lines))) or 1
            body = "\n".join(f"{i:>{width}} | {line}" for i, line in enumerate(lines, 1))
            out.append(f'<file path="{path}">\n{body}\n</file>')
        out.append("</codebase>")
        return "\n".join(out)
