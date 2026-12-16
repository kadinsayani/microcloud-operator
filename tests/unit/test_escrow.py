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


OLD = b"o" * 128


class KV:
    def __init__(self, keys):
        self.keys = dict(keys)

    def kv_read(self, mount, path):
        return {"key": "x"} if path in self.keys else None

    def read_key(self, mount, path, size):
        if path not in self.keys:
            raise vault_client.VaultError(f"No key at {mount}/{path}", 404)
        return self.keys[path]

    def kv_destroy(self, mount, path):
        self.keys.pop(path, None)


class Header:
    """The keyslots of one LUKS header, patched into luks."""

    def __init__(self, slots):
        self.slots = list(slots)
        self.added = []

    def key_opens(self, device, key):
        return key in self.slots

    def add_key(self, device, key, new_key):
        assert key in self.slots
        self.added.append(new_key)
        self.slots.append(new_key)

    def remove_key(self, device, key):
        self.slots.remove(key)


@pytest.fixture
def header(disk):
    state = Header([OLD])
    with (
        patch.object(luks, "key_opens", side_effect=state.key_opens),
        patch.object(luks, "add_key", side_effect=state.add_key),
        patch.object(luks, "remove_key", side_effect=state.remove_key),
    ):
        yield state


def _kv(path="microcloud-0/luks/u1", key=OLD):
    client = KV({path: key})
    return client, escrow.KVEscrow(client, "charm-microcloud-storage", "microcloud-0")


def test_a_disk_moves_from_its_kv_key_to_a_wrapped_one(keys, disk, header):
    client, kv = _kv()
    assert escrow.luks_in_kv(DEV)
    escrow.move_luks(keys, kv, DEV, UUID)

    new = bytes.fromhex(disk.tokens[DEV][len("vault:v1:") :])
    assert header.slots == [new]
    assert client.keys == {}
    assert not escrow.luks_in_kv(DEV)


@pytest.mark.parametrize("stop_after", ["token", "add_key", "remove_key"])
def test_a_move_that_stopped_part_way_finishes_on_the_next_pass(keys, disk, header, stop_after):
    client, kv = _kv()
    stop = RuntimeError("hook killed")
    if stop_after == "token":
        disk_write = luks.write_token.side_effect

        def write_then_stop(device, wrapped):
            disk_write(device, wrapped)
            raise stop

        luks.write_token.side_effect = write_then_stop
    elif stop_after == "add_key":
        luks.add_key.side_effect = lambda *a: (header.add_key(*a), (_ for _ in ()).throw(stop))
    else:
        luks.remove_key.side_effect = lambda *a: (
            header.remove_key(*a),
            (_ for _ in ()).throw(stop),
        )
    with pytest.raises(RuntimeError):
        escrow.move_luks(keys, kv, DEV, UUID)

    luks.write_token.side_effect = disk.tokens.__setitem__
    luks.add_key.side_effect = header.add_key
    luks.remove_key.side_effect = header.remove_key
    escrow.move_luks(keys, kv, DEV, UUID)

    new = bytes.fromhex(disk.tokens[DEV][len("vault:v1:") :])
    assert header.slots == [new]
    assert header.added == [new]
    assert client.keys == {}


class Pool:
    def __init__(self, properties, key):
        self.properties = properties
        self.key = key

    def key_matches(self, key):
        return key == self.key

    def change_key(self, key):
        self.key = key

    def set_user_property(self, name, value):
        self.properties[name] = value

    def clear_user_property(self, name):
        self.properties.pop(name, None)


@pytest.fixture
def pool(disk):
    state = Pool(disk.properties, b"o" * 32)
    with (
        patch.object(zfs, "key_matches", side_effect=state.key_matches),
        patch.object(zfs, "change_key", side_effect=state.change_key),
        patch.object(zfs, "set_user_property", side_effect=state.set_user_property),
        patch.object(zfs, "clear_user_property", side_effect=state.clear_user_property),
    ):
        yield state


def test_the_pool_moves_to_a_wrapped_key(keys, pool):
    client, kv = _kv("microcloud-0/zfs/local", b"o" * 32)
    assert escrow.local_in_kv()
    escrow.move_local(keys, kv)
    wrapped = pool.properties[zfs.WRAPPED_KEY]
    assert pool.key == bytes.fromhex(wrapped[len("vault:v1:") :])
    assert zfs.WRAPPED_KEY_NEXT not in pool.properties
    assert client.keys == {}


def test_a_changed_key_is_not_changed_again(keys, pool):
    """The pass stopped after change-key, before the rename."""
    client, kv = _kv("microcloud-0/zfs/local", b"o" * 32)
    new = b"n" * 32
    pool.properties[zfs.WRAPPED_KEY_NEXT] = f"vault:v1:{new.hex()}"
    pool.key = new
    zfs.change_key.side_effect = AssertionError("must not change the key")
    escrow.move_local(keys, kv)
    assert pool.properties == {zfs.WRAPPED_KEY: f"vault:v1:{new.hex()}"}
    assert client.keys == {}


def test_a_next_key_that_never_reached_the_pool_is_applied(keys, pool):
    """The pass stopped after it set wrapped-key-next, before change-key."""
    _, kv = _kv("microcloud-0/zfs/local", b"o" * 32)
    new = b"n" * 32
    pool.properties[zfs.WRAPPED_KEY_NEXT] = f"vault:v1:{new.hex()}"
    escrow.move_local(keys, kv)
    assert pool.key == new
    assert pool.properties == {zfs.WRAPPED_KEY: f"vault:v1:{new.hex()}"}


class Rotating(Transit):
    def __init__(self, latest):
        super().__init__()
        self.latest = latest
        self.rewrapped = []

    def transit_latest_version(self, mount, key_name):
        return self.latest

    def transit_rewrap(self, mount, key_name, wrapped):
        self.rewrapped.append(wrapped)
        return wrapped.replace("vault:v1:", f"vault:v{self.latest}:")


def test_rewrap_replaces_only_stale_wrapped_keys(disk, tmp_path):
    transit = Rotating(latest=2)
    keys = escrow.TransitEscrow(transit, MOUNT, KEY_NAME, pending_dir=tmp_path)
    disk.tokens = {"/dev/a": "vault:v1:aa", "/dev/b": "vault:v2:bb"}
    luks.read_token.side_effect = lambda d: (0, disk.tokens[d]) if d in disk.tokens else None
    luks.write_token.side_effect = disk.tokens.__setitem__
    disk.properties[zfs.WRAPPED_KEY] = "vault:v1:cc"
    with patch.object(zfs, "set_user_property", side_effect=disk.properties.__setitem__):
        assert escrow.rewrap(keys, ["/dev/a", "/dev/b", "/dev/c"], local=True) == 2
    assert disk.tokens == {"/dev/a": "vault:v2:aa", "/dev/b": "vault:v2:bb"}
    assert disk.properties[zfs.WRAPPED_KEY] == "vault:v2:cc"


def test_rewrap_asks_vault_nothing_without_wrapped_keys(disk, tmp_path):
    transit = Rotating(latest=2)
    transit.transit_latest_version = None  # must not be called
    keys = escrow.TransitEscrow(transit, MOUNT, KEY_NAME, pending_dir=tmp_path)
    assert escrow.rewrap(keys, ["/dev/a"], local=False) == 0
