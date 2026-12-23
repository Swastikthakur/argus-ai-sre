"""Scan tracked source files for common credential formats and private keys."""

import pathlib, re, sys

patterns = [
    r"gsk_[A-Za-z0-9]{40,}",
    r"sk-[A-Za-z0-9_-]{32,}",
    r"gh[pousr]_[A-Za-z0-9]{30,}",
    r"AKIA[A-Z0-9]{16}",
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
]
root = pathlib.Path(".")
excluded = {".git", "node_modules", ".next", ".venv", "__pycache__", ".pytest_cache"}
hits = []
for p in root.rglob("*"):
    if not p.is_file() or any(x in excluded for x in p.parts) or p.name == "secret_scan.py":
        continue
    try:
        s = p.read_text()
    except (UnicodeDecodeError, OSError):
        continue
    if any(re.search(pattern, s) for pattern in patterns):
        hits.append(str(p))
if hits:
    print("Potential credentials in", hits)
    sys.exit(1)
print("Credential pattern scan passed")
