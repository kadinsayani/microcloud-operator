# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Encrypt this unit's Ceph disks with LUKS2, with their keys in Vault.

The devices and Vault are the source of truth, not the charm's state: ops
discards state changes when a hook fails, and a failed hook can leave a disk
formatted and open. So every pass reads each disk's LUKS UUID and asks the
escrow (escrow.py) whether the unit can get its key back.

A pass checks every disk before it erases any. A header whose key the unit
gets back is its own: it is reopened, never reformatted, since that would
orphan the key. Any other header is foreign, and is only erased with
"storage-wipe".

Each key is kept by the escrow before it is used, so a failed hook can leave
an unused key but never a disk that no kept key opens.
"""

import uuid as uuidlib
from collections.abc import Callable
from dataclasses import dataclass

import devices
import escrow as escrows
import luks
import vault_client


@dataclass(frozen=True)
class _Disk:
    path: str
    uuid: str | None
    keyed: bool


def enroll(
    paths: list[str],
    escrow: escrows.KVEscrow | escrows.TransitEscrow,
    *,
    wipe: bool,
    formatting: Callable[[str], None] = lambda path: None,
) -> tuple[list[str], str | None]:
    """Encrypt and open each disk in ``paths``. Returns (LUKS UUIDs, problem).

    ``formatting`` is called with each path before it is formatted, which
    takes a while.
    """
    try:
        disks = []
        for path in paths:
            uuid = luks.luks_uuid(path)
            keyed = uuid is not None and escrow.luks_keyed(path, uuid)
            problem = devices.precheck_use(
                path, luks.mapper_name(uuid) if keyed and uuid else None
            )
            if problem:
                return [], problem
            if uuid and not keyed and not wipe:
                return [], (
                    f"Cannot encrypt {path}: LUKS header not managed by this unit's Vault keys; "
                    "set storage-wipe=true to erase it"
                )
            if not uuid and not wipe:
                found = devices.signatures(path)
                if found:
                    return [], (
                        f"Cannot encrypt {path}: device has a {found[0]} signature; "
                        "set storage-wipe=true to overwrite it"
                    )
            disks.append(_Disk(path, uuid, keyed))

        # Every disk passed: only now erase anything.
        for disk in disks:
            if disk.keyed:
                continue
            if disk.uuid:
                luks.erase(disk.path)
            if wipe:
                devices.zero_head_and_tail(disk.path)

        uuids = []
        for disk in disks:
            if disk.keyed and disk.uuid:
                uuid = disk.uuid
                # Also writes a token the last pass left pending.
                key = escrow.luks_key(disk.path, uuid)
                if not luks.is_open(uuid):
                    luks.open_device(disk.path, uuid, key)
                del key
            else:
                uuid = str(uuidlib.uuid4())
                key = escrow.new_luks_key(disk.path, uuid)
                formatting(disk.path)
                luks.format_device(disk.path, uuid, key)
                escrow.committed(disk.path, uuid)
                luks.open_device(disk.path, uuid, key)
                del key
            uuids.append(uuid)
    except vault_client.VaultError as exc:
        return [], f"Cannot reach Vault: {exc}"
    except (luks.LUKSError, devices.DeviceError, OSError, ValueError) as exc:
        return [], f"Cannot encrypt Ceph disks: {exc}"
    return uuids, None
