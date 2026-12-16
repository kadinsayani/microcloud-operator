# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""The Transit escrow against fake LUKS headers, a fake pool and a fake Vault."""

from unittest.mock import patch

import pytest

import escrow
import luks
import vault_client
import zfs

MOUNT, KEY_NAME = "charm-microcloud-transit", "microcloud-0"
DEV, UUID = "/dev/disk/by-id/wwn-b", "u1"


class Transit:
    """Wraps by hex-encoding; a wrapped key from another unit's key does not unwrap."""

    def __init__(self):
        self.down = False

    def wrap_new_key(self, mount, key_name, size):
        assert (mount, key_name) == (MOUNT, KEY_NAME)
        key = bytes([size % 251]) * size
        return key, f"vault:v1:{key.hex()}"

    def transit_decrypt(self, mount, key_name, wrapped, size):
        if self.down:
            raise vault_client.VaultError("connection refused")
        if not wrapped.startswith("vault:v1:"):
            raise vault_client.VaultError("cipher: message authentication failed", 400)
        key = bytes.fromhex(wrapped[len("vault:v1:") :])
        if len(key) != size:
            raise vault_client.VaultError("wrong size")
        return key


class Disk:
    def __init__(self):
        self.tokens: dict[str, str] = {}
        self.properties: dict[str, str] = {}


@pytest.fixture
def disk():
    state = Disk()
    with (
        patch.object(
            luks,
            "read_token",
            side_effect=lambda d: (0, state.tokens[d]) if d in state.tokens else None,
        ),
        patch.object(luks, "write_token", side_effect=state.tokens.__setitem__),
        patch.object(zfs, "user_property", side_effect=state.properties.get),
    ):
        yield state


@pytest.fixture
def transit():
    return Transit()


@pytest.fixture
def keys(transit, tmp_path):
    return escrow.TransitEscrow(transit, MOUNT, KEY_NAME, pending_dir=tmp_path / "pending")


def test_a_new_key_waits_in_a_root_only_file_until_the_token_is_written(keys, disk, tmp_path):
    key = keys.new_luks_key(DEV, UUID)
    pending = tmp_path / "pending" / UUID
    assert pending.read_text() == f"vault:v1:{key.hex()}"
    assert oct(pending.stat().st_mode & 0o777) == "0o600"
    assert disk.tokens == {}

    keys.committed(DEV, UUID)
    assert disk.tokens == {DEV: f"vault:v1:{key.hex()}"}
    assert not pending.exists()
    assert keys.luks_keyed(DEV, UUID)
    assert keys.luks_key(DEV, UUID) == key


def test_a_header_left_without_its_token_is_keyed_and_gets_it(keys, disk):
    """The hook stopped between luksFormat and the token import."""
    key = keys.new_luks_key(DEV, UUID)
    assert keys.luks_keyed(DEV, UUID)
    assert disk.tokens == {}
    assert keys.luks_key(DEV, UUID) == key
    assert disk.tokens == {DEV: f"vault:v1:{key.hex()}"}


def test_a_header_with_no_token_and_nothing_pending_is_foreign(keys, disk):
    assert not keys.luks_keyed(DEV, UUID)
    with pytest.raises(vault_client.VaultError, match="No wrapped key"):
        keys.luks_key(DEV, UUID)


def test_a_token_another_key_wrapped_is_foreign(keys, disk):
    disk.tokens[DEV] = "not-ours"
    assert not keys.luks_keyed(DEV, UUID)


def test_an_unreachable_vault_is_not_mistaken_for_a_foreign_header(keys, disk, transit):
    disk.tokens[DEV] = "vault:v1:" + (b"k" * 128).hex()
    transit.down = True
    with pytest.raises(vault_client.VaultError, match="connection refused"):
        keys.luks_keyed(DEV, UUID)


def test_the_pool_key_comes_from_its_property(keys, disk):
    key, wrapped = keys.new_local_key()
    assert len(key) == 32 and wrapped == f"vault:v1:{key.hex()}"
    assert not keys.local_keyed()
    disk.properties[zfs.WRAPPED_KEY] = wrapped
    assert keys.local_keyed()
    assert keys.local_key() == key


def test_kv_escrow_keys_live_at_the_units_paths():
    class KV:
        def __init__(self):
            self.paths = []

        def kv_read(self, mount, path):
            self.paths.append(path)
            return None

        def get_or_create_key(self, mount, path, size):
            self.paths.append(path)
            return b"k" * size

    kv = KV()
    keys = escrow.KVEscrow(kv, "charm-microcloud-storage", "microcloud-0")
    assert not keys.luks_keyed(DEV, UUID)
    assert keys.new_local_key() == (b"k" * 32, None)
    assert kv.paths == ["microcloud-0/luks/u1", "microcloud-0/zfs/local"]
