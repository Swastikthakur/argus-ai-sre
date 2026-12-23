"""Generate a private local-only TLS CA and leaf certificate, without installing trust."""

from pathlib import Path
import argparse
import os
import subprocess


def create(root: Path, openssl="openssl"):
    root = root.resolve()
    repo = Path(__file__).resolve().parents[1]
    if root.is_relative_to(repo):
        raise ValueError("Select a new directory outside the checkout")
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(root, 0o700)
    old_umask = os.umask(0o077)

    def run(*args):
        subprocess.run([openssl, *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        run(
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-sha256",
            "-days",
            "180",
            "-subj",
            "/CN=ARGUS Local Private CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
        )
        run(
            "req",
            "-new",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=id.argus.test",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        )
        (root / "leaf.conf").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:id.argus.test,DNS:app.argus.test\n"
        )
        run(
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "30",
            "-sha256",
            "-extfile",
            "leaf.conf",
            "-out",
            "server.crt",
        )
        for hostname in ("id.argus.test", "app.argus.test"):
            run("verify", "-CAfile", "ca.crt", "-verify_hostname", hostname, "server.crt")
        # Leaf and root certificates are public trust material. Keys stay private.
        for name in ("ca.crt", "server.crt"):
            (root / name).chmod(0o644)
        for name in ("ca.key", "server.key"):
            (root / name).chmod(0o600)
        (root / "server.csr").unlink()
        (root / "leaf.conf").unlink()
    finally:
        os.umask(old_umask)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--openssl", default="openssl", help="Path to an approved OpenSSL 3.x binary")
    args = parser.parse_args()
    try:
        create(args.directory, args.openssl)
    except (ValueError, OSError, subprocess.CalledProcessError):
        parser.exit(
            1, "Private TLS material generation failed. Inspect the chosen directory locally; no trust was installed.\n"
        )
    print(
        "Local TLS certificates generated and hostname-verified. No certificate trust or network configuration was changed."
    )


if __name__ == "__main__":
    main()
