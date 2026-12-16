# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Where a unit's disk keys are kept: wrapped by its Transit key, or in Vault KV.

Enrollment talks to an escrow, never to Vault directly. Both escrows answer
the same questions: does this header or pool have a key the unit can get
back, what is that key, and give a new key for a new header or pool.

- ``TransitEscrow`` wraps each key with the unit's Transit key and keeps the
  wrapped key on the disk: a LUKS2 token of type "microcloud-vault", or the
  pool's "com.canonical.microcloud:wrapped-key" property. Vault stores
  nothing per disk.
- ``KVEscrow`` stores each key in the unit's part of the KV mount, as the
  interim before Transit.

``move_luks`` and ``move_local`` move keys from KV to Transit.

A new LUKS key's wrapped form waits in a root-only file under PENDING_DIR
from before ``luksFormat`` until the token is written, so a hook that stops
in between leaves a header whose key the next pass gets back. The pool
needs no such file: ``zpool create`` sets its property in the same command.
"""

import os
import tempfile
from pathlib import Path

import luks
import vault_client
import zfs

PENDING_DIR = Path("/var/lib/microcloud/storage-unlock/pending")

# Transit answers 400 when a wrapped key was not made by this unit's key.
_NOT_OURS = 400


def luks_path(unit: str, uuid: str) -> str:
    """Return where the KV key of the LUKS volume ``uuid`` lives in the mount."""
    return f"{unit}/luks/{uuid}"


def local_path(unit: str) -> str:
    """Return where the KV key of the unit's local pool lives in the mount."""
    return f"{unit}/zfs/{zfs.POOL}"


class KVEscrow:
    """Keys stored in the unit's part of a Vault KV version 2 mount."""

    name = "kv"

    def __init__(self, client: vault_client.VaultClient, mount: str, unit: str):
        self._client = client
        self._mount = mount
        self._unit = unit

    def luks_keyed(self, device: str, uuid: str) -> bool:
        """Return whether the mount has a key for the header ``uuid``."""
        return self._client.kv_read(self._mount, luks_path(self._unit, uuid)) is not None

    def luks_key(self, device: str, uuid: str) -> bytes:
        """Return the key of the header ``uuid``."""
        return self._client.read_key(self._mount, luks_path(self._unit, uuid), luks.KEY_SIZE)

    def new_luks_key(self, device: str, uuid: str) -> bytes:
        """Return a new key for a header ``uuid`` about to be written, stored first."""
        return self._client.get_or_create_key(
            self._mount, luks_path(self._unit, uuid), luks.KEY_SIZE
        )

    def committed(self, device: str, uuid: str) -> None:
        """Finish a header written with ``new_luks_key``. The key is already stored."""

    def local_keyed(self) -> bool:
        """Return whether the mount has a key for the encrypted pool."""
        return self._client.kv_read(self._mount, local_path(self._unit)) is not None

    def local_key(self) -> bytes:
        """Return the pool's key."""
        return self._client.read_key(self._mount, local_path(self._unit), zfs.KEY_SIZE)

    def new_local_key(self) -> tuple[bytes, str | None]:
        """Return a new pool key, stored first, and no wrapped form."""
        key = self._client.get_or_create_key(self._mount, local_path(self._unit), zfs.KEY_SIZE)
        return key, None

    def destroy_luks(self, uuid: str) -> None:
        """Delete every version of the key of the header ``uuid``."""
        self._client.kv_destroy(self._mount, luks_path(self._unit, uuid))

    def destroy_local(self) -> None:
        """Delete every version of the pool's key."""
        self._client.kv_destroy(self._mount, local_path(self._unit))


class TransitEscrow:
    """Keys wrapped by the unit's Transit key, the wrapped key kept on the disk."""

    name = "transit"

    def __init__(
        self,
        client: vault_client.VaultClient,
        mount: str,
        key_name: str,
        pending_dir: Path = PENDING_DIR,
    ):
        self._client = client
        self._mount = mount
        self._key_name = key_name
        self._pending_dir = pending_dir

    def wrap_new(self, size: int) -> tuple[bytes, str]:
        """Return a new random key of ``size`` bytes and its wrapped form."""
        return self._client.wrap_new_key(self._mount, self._key_name, size)

    def unwrap(self, wrapped: str, size: int) -> bytes:
        """Return the key ``wrapped`` holds."""
        return self._client.transit_decrypt(self._mount, self._key_name, wrapped, size)

    def rewrap_stale(self, wrapped: list[str]) -> dict[str, str]:
        """Return each of ``wrapped`` that an older Transit key version made, wrapped again.

        Vault rewraps without returning the key, so the unit never sees it.
        """
        if not wrapped:
            return {}
        latest = self._client.transit_latest_version(self._mount, self._key_name)
        stale = [w for w in wrapped if vault_client.wrapped_version(w) < latest]
        return {w: self._client.transit_rewrap(self._mount, self._key_name, w) for w in stale}

    def ours(self, wrapped: str, size: int) -> bool:
        """Return whether this unit's Transit key unwraps ``wrapped``."""
        try:
            key = self.unwrap(wrapped, size)
        except vault_client.VaultError as exc:
            if exc.status == _NOT_OURS:
                return False
            raise
        del key
        return True

    def _pending_file(self, uuid: str) -> Path:
        return self._pending_dir / uuid

    def _pending(self, uuid: str) -> str | None:
        try:
            return self._pending_file(uuid).read_text().strip() or None
        except OSError:
            return None

    def _wrapped_luks(self, device: str, uuid: str) -> str | None:
        token = luks.read_token(device)
        return token[1] if token else self._pending(uuid)

    def luks_keyed(self, device: str, uuid: str) -> bool:
        """Return whether the header's token, or its pending key, unwraps with this unit's key."""
        wrapped = self._wrapped_luks(device, uuid)
        return wrapped is not None and self.ours(wrapped, luks.KEY_SIZE)

    def luks_key(self, device: str, uuid: str) -> bytes:
        """Return the key of the header ``uuid``, writing its token first if it is pending."""
        wrapped = self._wrapped_luks(device, uuid)
        if wrapped is None:
            raise vault_client.VaultError(f"No wrapped key for LUKS volume {uuid}", 404)
        key = self.unwrap(wrapped, luks.KEY_SIZE)
        if luks.read_token(device) is None:
            self.committed(device, uuid)
        return key

    def new_luks_key(self, device: str, uuid: str) -> bytes:
        """Return a new key for a header ``uuid``, its wrapped form kept until the token exists."""
        key, wrapped = self.wrap_new(luks.KEY_SIZE)
        _write_private(self._pending_file(uuid), wrapped)
        return key

    def committed(self, device: str, uuid: str) -> None:
        """Write the pending wrapped key of ``uuid`` to the header's token, then drop it."""
        wrapped = self._pending(uuid)
        if wrapped is None:
            return
        luks.write_token(device, wrapped)
        self._pending_file(uuid).unlink(missing_ok=True)

    def local_keyed(self) -> bool:
        """Return whether the pool's wrapped key unwraps with this unit's key."""
        wrapped = zfs.user_property(zfs.WRAPPED_KEY)
        return wrapped is not None and self.ours(wrapped, zfs.KEY_SIZE)

    def local_key(self) -> bytes:
        """Return the pool's key."""
        wrapped = zfs.user_property(zfs.WRAPPED_KEY)
        if wrapped is None:
            raise vault_client.VaultError(f"zpool {zfs.POOL} has no wrapped key", 404)
        return self.unwrap(wrapped, zfs.KEY_SIZE)

    def new_local_key(self) -> tuple[bytes, str | None]:
        """Return a new pool key and its wrapped form, once Vault has unwrapped it."""
        return self.wrap_new(zfs.KEY_SIZE)


def luks_in_kv(device: str) -> bool:
    """Return whether the header on ``device`` has no wrapped key yet."""
    return luks.read_token(device) is None


def local_in_kv() -> bool:
    """Return whether the pool has no wrapped key yet."""
    return zfs.user_property(zfs.WRAPPED_KEY) is None


def move_luks(transit: TransitEscrow, kv: KVEscrow, device: str, uuid: str) -> None:
    """Move the header ``uuid`` from its KV key to a new key wrapped by Transit.

    Each step is skipped when an earlier pass did it, so a hook that stops
    anywhere leaves a disk that the next pass, and the unlock service, open:
    1. Write the new key's wrapped form to the token. The token never holds
       a key that is in no keyslot for long, and the unlock service falls
       back to KV when it does not open the disk.
    2. Add a keyslot for the new key, unlocked with the KV key.
    3. Check that the new key opens the header.
    4. Remove the KV key's keyslot, then delete the KV key.
    """
    token = luks.read_token(device)
    if token is None:
        new_key, wrapped = transit.wrap_new(luks.KEY_SIZE)
        luks.write_token(device, wrapped)
    else:
        new_key = transit.unwrap(token[1], luks.KEY_SIZE)
    try:
        old_kept = kv.luks_keyed(device, uuid)
        if not luks.key_opens(device, new_key):
            old_key = kv.luks_key(device, uuid)
            luks.add_key(device, old_key, new_key)
            del old_key
            if not luks.key_opens(device, new_key):
                raise luks.LUKSError(f"the new key of {uuid} does not open it")
        if old_kept:
            old_key = kv.luks_key(device, uuid)
            if luks.key_opens(device, old_key):
                luks.remove_key(device, old_key)
            del old_key
            kv.destroy_luks(uuid)
    finally:
        del new_key


def move_local(transit: TransitEscrow, kv: KVEscrow) -> None:
    """Move the pool from its KV key to a new key wrapped by Transit.

    The new key's wrapped form is the "wrapped-key-next" property until
    "zfs change-key" has made it the pool's key; then the property is renamed
    to "wrapped-key", and the KV key deleted. A pass that finds the next
    property checks it against the pool before it changes the key again.
    """
    if zfs.user_property(zfs.WRAPPED_KEY) is None:
        pending = zfs.user_property(zfs.WRAPPED_KEY_NEXT)
        if pending is not None and transit.ours(pending, zfs.KEY_SIZE):
            new_key = transit.unwrap(pending, zfs.KEY_SIZE)
        else:
            new_key, pending = transit.wrap_new(zfs.KEY_SIZE)
            zfs.set_user_property(zfs.WRAPPED_KEY_NEXT, pending)
        try:
            if not zfs.key_matches(new_key):
                zfs.change_key(new_key)
        finally:
            del new_key
        zfs.set_user_property(zfs.WRAPPED_KEY, pending)
        zfs.clear_user_property(zfs.WRAPPED_KEY_NEXT)
    kv.destroy_local()


def rewrap(transit: TransitEscrow, luks_devices: list[str], local: bool) -> int:
    """Rewrap the wrapped keys on these disks that an older Transit key version made.

    The token or property is replaced in one command, so a pass that stops
    leaves each disk with its old or its new wrapped key, and both unwrap.
    Returns how many it rewrapped.
    """
    found: dict[str, str] = {}
    for device in luks_devices:
        token = luks.read_token(device)
        if token is not None:
            found[device] = token[1]
    pool = zfs.user_property(zfs.WRAPPED_KEY) if local else None
    rewrapped = transit.rewrap_stale([*found.values(), *([pool] if pool else [])])
    for device, wrapped in found.items():
        if wrapped in rewrapped:
            luks.write_token(device, rewrapped[wrapped])
    if pool in rewrapped:
        zfs.set_user_property(zfs.WRAPPED_KEY, rewrapped[pool])
    return len(rewrapped)


def _write_private(path: Path, content: str) -> None:
    """Replace ``path`` with ``content``, readable by root only."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
