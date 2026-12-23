"""Offline administrator command; prints the workspace ID, never a bearer token."""

from __future__ import annotations
import sys
from argus import db


def main():
    if len(sys.argv) != 2 or not sys.argv[1].strip():
        raise SystemExit("Usage: python -m argus.provision 'Workspace name'")
    import secrets
    import hashlib

    db.init_db()
    with db.Session() as session:
        row = db.Workspace(name=sys.argv[1][:120], token_hash=hashlib.sha256(secrets.token_bytes(48)).hexdigest())
        session.add(row)
        session.flush()
        db.record_audit(session, row.id, "workspace.provisioned")
        session.commit()
        print(row.id)


if __name__ == "__main__":
    main()
