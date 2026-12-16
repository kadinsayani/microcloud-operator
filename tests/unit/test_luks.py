# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

import ast
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import luks

KEY = bytes(range(128))
UUID = "0b8c5e5e-7d0e-4f39-9a51-3c1d2c3f4a5b"


def _done(stdout=b""):
    return subprocess.CompletedProcess([], 0, stdout, b"")


def test_format_passes_exactly_the_key_on_stdin():
    with patch("luks.subprocess.run", return_value=_done()) as run:
        luks.format_device("/dev/disk/by-id/wwn-1", UUID, KEY)
    command = run.call_args.args[0]
    assert command[:2] == ["cryptsetup", "luksFormat"]
    assert command[-3:] == ["--key-file", "-", "/dev/disk/by-id/wwn-1"]
    for option in ("--batch-mode", "--uuid", UUID, "--sector-size", "4096", "--pbkdf", "pbkdf2"):
        assert option in command
    assert run.call_args.kwargs["input"] == KEY


def test_open_names_the_mapper_after_the_uuid():
    with patch("luks.subprocess.run", return_value=_done()) as run:
        luks.open_device("/dev/disk/by-id/wwn-1", UUID, KEY)
    command = run.call_args.args[0]
    assert command[:2] == ["cryptsetup", "open"]
    assert "--allow-discards" in command
    assert command[-2:] == ["/dev/disk/by-id/wwn-1", f"crypt-{UUID}"]
    assert run.call_args.kwargs["input"] == KEY


@pytest.mark.parametrize("key", [KEY + b"\n", KEY[:64], b""])
def test_a_key_of_the_wrong_size_never_reaches_cryptsetup(key):
    with patch("luks.subprocess.run") as run:
        with pytest.raises(luks.LUKSError, match="not 128"):
            luks.format_device("/dev/sdb", UUID, key)
        with pytest.raises(luks.LUKSError, match="not 128"):
            luks.open_device("/dev/sdb", UUID, key)
    run.assert_not_called()


def test_a_cryptsetup_failure_reports_its_error():
    error = subprocess.CalledProcessError(2, [], b"", b"No key available with this passphrase.")
    with patch("luks.subprocess.run", side_effect=error):
        with pytest.raises(luks.LUKSError, match="cryptsetup open: No key available"):
            luks.open_device("/dev/sdb", UUID, KEY)


def test_luks_uuid():
    with patch("luks.subprocess.run", side_effect=[_done(), _done(f"{UUID}\n".encode())]) as run:
        assert luks.luks_uuid("/dev/sdb") == UUID
    assert run.call_args_list[0].args[0] == ["cryptsetup", "isLuks", "/dev/sdb"]
    assert run.call_args_list[1].args[0] == ["cryptsetup", "luksUUID", "/dev/sdb"]


def test_no_uuid_without_a_luks_header():
    error = subprocess.CalledProcessError(1, [], b"", b"")
    with patch("luks.subprocess.run", side_effect=error):
        assert luks.luks_uuid("/dev/sdb") is None


def test_is_open(tmp_path):
    (tmp_path / f"crypt-{UUID}").write_text("")
    with patch.object(luks, "MAPPER_DIR", tmp_path):
        assert luks.is_open(UUID)
        assert not luks.is_open("other")
        assert luks.mapper_path(UUID) == str(tmp_path / f"crypt-{UUID}")


def test_erase_destroys_the_header_and_signatures():
    with patch("luks.subprocess.run", return_value=_done()) as run:
        luks.erase("/dev/sdb")
    assert [c.args[0][:2] for c in run.call_args_list] == [
        ["cryptsetup", "erase"],
        ["wipefs", "--all"],
    ]


def test_module_uses_the_standard_library_only():
    tree = ast.parse(Path(luks.__file__).read_text())
    modules = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        node.module.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert modules <= sys.stdlib_module_names


def _dump(tokens):
    import json

    return _done(json.dumps({"keyslots": {}, "tokens": tokens}).encode())


def test_read_token_finds_the_microcloud_token_among_others():
    tokens = {
        "0": {"type": "systemd-tpm2", "keyslots": ["0"]},
        "3": {"type": "microcloud-vault", "keyslots": [], "wrapped_key": "vault:v2:abc"},
    }
    with patch("luks.subprocess.run", return_value=_dump(tokens)) as run:
        assert luks.read_token("/dev/sdb") == (3, "vault:v2:abc")
    assert run.call_args.args[0] == ["cryptsetup", "luksDump", "--dump-json-metadata", "/dev/sdb"]


def test_read_token_without_one():
    with patch("luks.subprocess.run", return_value=_dump({})):
        assert luks.read_token("/dev/sdb") is None


def test_write_token_imports_a_new_token_on_stdin():
    import json

    with patch("luks.subprocess.run", side_effect=[_dump({}), _done()]) as run:
        luks.write_token("/dev/sdb", "vault:v1:abc")
    command = run.call_args.args[0]
    assert command == ["cryptsetup", "token", "import", "--json-file", "-", "/dev/sdb"]
    assert json.loads(run.call_args.kwargs["input"]) == {
        "type": "microcloud-vault",
        "keyslots": [],
        "wrapped_key": "vault:v1:abc",
    }


def test_write_token_replaces_the_earlier_one():
    old = {"1": {"type": "microcloud-vault", "keyslots": [], "wrapped_key": "vault:v1:abc"}}
    with patch("luks.subprocess.run", side_effect=[_dump(old), _done()]) as run:
        luks.write_token("/dev/sdb", "vault:v2:def")
    assert run.call_args.args[0][-4:] == ["--token-id", "1", "--token-replace", "/dev/sdb"]


def test_key_opens_tells_a_wrong_key_from_a_failure():
    wrong = subprocess.CalledProcessError(2, [], b"", b"No key available")
    with patch("luks.subprocess.run", side_effect=wrong):
        assert not luks.key_opens("/dev/sdb", KEY)
    broken = subprocess.CalledProcessError(4, [], b"", b"Device /dev/sdb does not exist")
    with patch("luks.subprocess.run", side_effect=broken), pytest.raises(luks.LUKSError):
        luks.key_opens("/dev/sdb", KEY)


def test_add_key_passes_the_new_key_through_a_pipe():
    import os

    new = bytes(reversed(range(128)))
    seen = {}

    def run(command, **kwargs):
        (fd,) = kwargs["pass_fds"]
        assert command[-1] == f"/dev/fd/{fd}"
        seen["new"] = os.read(fd, 256)
        seen["stdin"] = kwargs["input"]
        seen["command"] = command
        return _done()

    with patch("luks.subprocess.run", side_effect=run):
        luks.add_key("/dev/sdb", KEY, new)
    assert seen["new"] == new and seen["stdin"] == KEY
    assert seen["command"][:2] == ["cryptsetup", "luksAddKey"]
    assert not any(new.hex() in part for part in seen["command"])
