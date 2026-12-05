#!/usr/bin/env python3
"""Finalize a per-user AXYRON Cyber Core installation after PKG deployment."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def require_regular(path: Path, field: str) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{field} must be a regular non-symlink file: {path}")


def require_directory_chain(path: Path, field: str) -> None:
    home = Path.home().resolve(strict=True)
    try:
        relative = path.relative_to(home)
    except ValueError as exc:
        raise ValueError(f"{field} must remain beneath the current user's home directory") from exc
    current = home
    for component in relative.parts:
        current = current / component
        if current.exists() or current.is_symlink():
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"{field} contains a symlink or non-directory component: {current}")
        else:
            current.mkdir(mode=0o700)


def atomic_json(path: Path, payload: dict[str, object]) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".service.json.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def relocate_text_entrypoints(prefix: Path) -> None:
    marker = b"@AXYRON_CORE_PREFIX@"
    replacement = str(prefix).encode("utf-8")
    entrypoint_dir = prefix / "venv" / "bin"
    for candidate in entrypoint_dir.rglob("*"):
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        content = candidate.read_bytes()
        if marker not in content or b"\x00" in content:
            continue
        updated = content.replace(marker, replacement)
        fd, temporary = tempfile.mkstemp(prefix=".relocate.", dir=candidate.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(updated)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, stat.S_IMODE(info.st_mode))
            os.replace(temporary, candidate)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def configure(prefix: Path) -> None:
    home = Path.home().resolve(strict=True)
    if not prefix.is_absolute() or prefix.parent != home / "Library" / "Application Support":
        raise ValueError("PKG installation prefix is not the managed per-user Application Support directory")
    require_directory_chain(prefix, "installation prefix")

    venv_python = prefix / "venv" / "bin" / "python"
    site_packages = prefix / "venv" / "lib" / "python3.12" / "site-packages"
    config_dir = prefix / "config"
    trust_dir = prefix / "trust"
    state_dir = prefix / "state"
    logs_dir = prefix / "logs"
    installer_dir = prefix / "share" / "axyron-core" / "installer"
    for directory, label in (
        (config_dir, "config directory"),
        (trust_dir, "trust directory"),
        (state_dir, "state directory"),
        (logs_dir, "logs directory"),
        (installer_dir, "installer helper directory"),
    ):
        require_directory_chain(directory, label)

    if not venv_python.is_file() or not os.access(venv_python, os.X_OK):
        raise ValueError("managed Python executable is missing or not executable")
    resolved_python = venv_python.resolve(strict=True)
    if not resolved_python.is_relative_to(prefix.resolve(strict=True)) or not resolved_python.is_file():
        raise ValueError("managed Python executable resolves outside the protected installation prefix")
    if not site_packages.is_dir() or site_packages.is_symlink():
        raise ValueError("managed Python site-packages directory is missing or unsafe")

    relocate_text_entrypoints(prefix)

    manifest = trust_dir / "integrity-manifest.json"
    integrity_key = trust_dir / "integrity-public.pem"
    release_key = trust_dir / "axyron-release-ed25519.pub"
    release_key_template = installer_dir / "axyron-release-ed25519.pub"
    for path, label in (
        (manifest, "Integrity Guardian manifest"),
        (integrity_key, "Integrity Guardian public key"),
        (release_key_template, "packaged AXYRON release public key"),
    ):
        require_regular(path, label)

    from core.integrity.guardian import IntegrityManifest, verify_integrity

    signed_manifest = IntegrityManifest.read(manifest)
    report = verify_integrity(
        signed_manifest,
        installation_root=site_packages,
        trusted_public_key=integrity_key.read_bytes(),
    )
    if not report.clean:
        details = "; ".join(f"{finding.path}: {finding.reason}" for finding in report.findings)
        raise ValueError(f"installed macOS application failed Integrity Guardian verification: {details}")

    if release_key.exists() or release_key.is_symlink():
        require_regular(release_key, "existing AXYRON release public key")
    else:
        fd, temporary = tempfile.mkstemp(prefix=".release-key.", dir=trust_dir)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(release_key_template.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, release_key)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    config_path = config_dir / "service.json"
    if config_path.exists() or config_path.is_symlink():
        require_regular(config_path, "existing CORE service configuration")
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("existing CORE service configuration is invalid JSON") from exc
        if not isinstance(config, dict):
            raise ValueError("existing CORE service configuration must be a JSON object")
    else:
        config = {"host": "127.0.0.1", "port": 8765}

    config.update({
        "license_required": True,
        "license_public_keys_path": str(trust_dir / "core-license-keys.json"),
        "integrity_manifest_path": str(manifest),
        "integrity_public_key_path": str(integrity_key),
        "integrity_installation_root": str(site_packages),
    })
    atomic_json(config_path, config)

    helper = installer_dir / "install_launchd_user.py"
    require_regular(helper, "launchd installer helper")
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(site_packages)
    subprocess.run(
        [str(venv_python), str(helper), "--prefix", str(prefix)],
        check=True,
        env=environment,
    )
    os.chmod(config_path, 0o600)
    os.chmod(config_dir, 0o700)
    os.chmod(trust_dir, 0o700)
    os.chmod(state_dir, 0o700)
    os.chmod(logs_dir, 0o700)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    args = parser.parse_args()
    configure(args.prefix)
    print("AXYRON macOS PKG post-install configuration and LaunchAgent provisioning: PASS")
    print("Existing customer config, license keyring, and state were preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
