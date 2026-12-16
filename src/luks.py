# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""LUKS2 on Ceph OSD disks, with keys passed to cryptsetup on stdin.

It uses the Python standard library only, because the storage unlock service
runs it at boot with the host's python3, outside the charm's virtualenv.

Each disk's mapper is named after its LUKS UUID, "crypt-<uuid>", so the name
survives device renames. The key is random, so the header uses a cheap
PBKDF: stretching a 128-byte random key adds nothing.
"""

import ctypes
import json
import os
import resource
import subprocess
from pathlib import Path

KEY_SIZE = 128
MAPPER_DIR = Path("/dev/mapper")
BY_UUID = Path("/dev/disk/by-uuid")

_MCL_CURRENT = 1
_MCL_FUTURE = 2


class LUKSError(Exception):
    """Raised when cryptsetup fails."""


def mapper_name(uuid: str) -> str:
    """Return the device-mapper name for the LUKS volume ``uuid``."""
    return f"crypt-{uuid}"


def mapper_path(uuid: str) -> str:
    """Return the path of the opened LUKS volume ``uuid``."""
    return str(MAPPER_DIR / mapper_name(uuid))


def device_path(uuid: str) -> str:
    """Return the udev path of the device that holds the LUKS header ``uuid``."""
    return str(BY_UUID / uuid)


# The LUKS2 token that holds a key wrapped by the unit's Transit key.
TOKEN_TYPE = "microcloud-vault"


def _cryptsetup(*args: str, key: bytes | None = None) -> str:
    command = ["cryptsetup", *args]
    try:
        # input= writes the key and closes stdin, so cryptsetup reads exactly
        # these bytes and never waits on an open pipe.
        return subprocess.run(
            command,
            input=key if key is not None else b"",
            capture_output=True,
            check=True,
            timeout=300,
        ).stdout.decode()
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode(errors="replace").strip() or f"exit status {exc.returncode}"
        raise LUKSError(f"cryptsetup {args[0]}: {detail}") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise LUKSError(f"cryptsetup {args[0]}: {exc}") from exc


def _check_key(key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise LUKSError(f"LUKS key is {len(key)} bytes, not {KEY_SIZE}")


def luks_uuid(device: str) -> str | None:
    """Return the UUID of the LUKS header on ``device``, or None if it has none."""
    try:
        subprocess.run(
            ["cryptsetup", "isLuks", device], capture_output=True, check=True, timeout=60
        )
    except subprocess.CalledProcessError:
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        raise LUKSError(f"cryptsetup isLuks: {exc}") from exc
    return _cryptsetup("luksUUID", device).strip() or None


def is_open(uuid: str) -> bool:
    """Return whether the LUKS volume ``uuid`` is open."""
    return (MAPPER_DIR / mapper_name(uuid)).exists()


def format_device(device: str, uuid: str, key: bytes) -> None:
    """Write a LUKS2 header with ``uuid`` to ``device``, protected by ``key``."""
    _check_key(key)
    _cryptsetup(
        "luksFormat",
        "--batch-mode",
        "--type",
        "luks2",
        "--uuid",
        uuid,
        "--sector-size",
        "4096",
        "--pbkdf",
        "pbkdf2",
        "--pbkdf-force-iterations",
        "1000",
        "--key-file",
        "-",
        device,
        key=key,
    )


def open_device(device: str, uuid: str, key: bytes) -> None:
    """Open ``device`` as the mapper of ``uuid``, passing discards to the disk."""
    _check_key(key)
    _cryptsetup(
        "open",
        "--type",
        "luks2",
        "--allow-discards",
        "--perf-no_read_workqueue",
        "--perf-no_write_workqueue",
        "--key-file",
        "-",
        device,
        mapper_name(uuid),
        key=key,
    )


# cryptsetup's exit status when no keyslot takes the key.
_NO_KEY = 2


def key_opens(device: str, key: bytes) -> bool:
    """Return whether ``key`` opens a keyslot of the header on ``device``."""
    _check_key(key)
    try:
        subprocess.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", "-", device],
            input=key,
            capture_output=True,
            check=True,
            timeout=300,
        )
    except subprocess.CalledProcessError as exc:
        if exc.returncode == _NO_KEY:
            return False
        detail = exc.stderr.decode(errors="replace").strip() or f"exit status {exc.returncode}"
        raise LUKSError(f"cryptsetup open: {detail}") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise LUKSError(f"cryptsetup open: {exc}") from exc
    return True


def add_key(device: str, key: bytes, new_key: bytes) -> None:
    """Add a keyslot for ``new_key`` to the header on ``device``, unlocked with ``key``.

    ``key`` goes on stdin and ``new_key`` through a pipe, so neither is in
    argv or a file. The keyslot is as cheap as luksFormat's: the keys are
    random, so a slow KDF adds nothing.
    """
    _check_key(key)
    _check_key(new_key)
    read_end, write_end = os.pipe()
    try:
        # 128 bytes fit in the pipe's buffer, so this never blocks.
        os.write(write_end, new_key)
        os.close(write_end)
        write_end = -1
        command = [
            "cryptsetup",
            "luksAddKey",
            "--batch-mode",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--key-file",
            "-",
            device,
            f"/dev/fd/{read_end}",
        ]
        subprocess.run(
            command, input=key, pass_fds=(read_end,), capture_output=True, check=True, timeout=300
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode(errors="replace").strip() or f"exit status {exc.returncode}"
        raise LUKSError(f"cryptsetup luksAddKey: {detail}") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise LUKSError(f"cryptsetup luksAddKey: {exc}") from exc
    finally:
        os.close(read_end)
        if write_end != -1:
            os.close(write_end)


def remove_key(device: str, key: bytes) -> None:
    """Remove the keyslot that ``key`` opens from the header on ``device``."""
    _check_key(key)
    _cryptsetup("luksRemoveKey", "--batch-mode", "--key-file", "-", device, key=key)


def read_token(device: str) -> tuple[int, str] | None:
    """Return (token ID, wrapped key) of the header's microcloud-vault token, or None."""
    metadata = json.loads(_cryptsetup("luksDump", "--dump-json-metadata", device) or "{}")
    for token_id, token in sorted((metadata.get("tokens") or {}).items()):
        if isinstance(token, dict) and token.get("type") == TOKEN_TYPE:
            wrapped = token.get("wrapped_key")
            if isinstance(wrapped, str) and wrapped:
                return int(token_id), wrapped
    return None


def write_token(device: str, wrapped: str) -> None:
    """Store ``wrapped`` in the header's microcloud-vault token, replacing any earlier one.

    The token names no keyslot, so keyslot changes never touch it.
    """
    token = json.dumps({"type": TOKEN_TYPE, "keyslots": [], "wrapped_key": wrapped}).encode()
    existing = read_token(device)
    args = ["--token-id", str(existing[0]), "--token-replace"] if existing else []
    _cryptsetup("token", "import", "--json-file", "-", *args, device, key=token)


def erase(device: str) -> None:
    """Destroy the LUKS header and keyslots on ``device``, and its signatures."""
    _cryptsetup("erase", "--batch-mode", device)
    try:
        subprocess.run(["wipefs", "--all", device], capture_output=True, check=True, timeout=60)
    except subprocess.CalledProcessError as exc:
        raise LUKSError(f"wipefs {device}: {exc.stderr.decode(errors='replace').strip()}") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise LUKSError(f"wipefs {device}: {exc}") from exc


def protect_memory() -> None:
    """Keep keys out of core dumps and swap for the rest of this process."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mlockall(_MCL_CURRENT | _MCL_FUTURE) != 0:
        raise OSError(ctypes.get_errno(), "mlockall failed")
