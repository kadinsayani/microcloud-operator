# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Open this host's encrypted storage at boot with its keys from Vault.

It opens each encrypted Ceph disk, and loads the key of the local zpool once
LXD has imported it. A key wrapped by the unit's Transit key is read from the
device itself, a LUKS token or the pool's property, and unwrapped by Vault;
any other is read from Vault KV. The charm installs this script as
/usr/lib/microcloud-storage-unlock/unlock.py next to vault_client.py, luks.py
and zfs.py, and runs it from a systemd unit. It uses the Python standard
library only.

It reads its settings and the manifest of enrolled disks again on every
attempt, so a new secret ID, CA or Vault URL reaches a service that is
already retrying. It only ever reads keys: a new key could not open a disk
that already has a header or a pool. It retries with backoff until every
disk in the manifest is open and the pool's key is loaded, then exits.
Nothing waits for it, so a Vault outage never holds up the boot. MicroCeph
tries each OSD once when it starts and does not retry one whose disk is still
closed, so the service restarts the OSDs after it opens a disk. LXD mounts the
pool once its key is loaded.
"""

import json
import logging
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import luks
import vault_client
import zfs

logger = logging.getLogger("microcloud-storage-unlock")

CONFIG_DIR = Path("/var/lib/microcloud/storage-unlock")
BACKOFF_START = 5
BACKOFF_MAX = 300
OSD_SERVICE = "snap.microceph.osd.service"


def _backend(config: dict, name: str) -> dict | None:
    """Return the settings of backend ``name`` ("kv" or "transit"), or None.

    Charms before vault-transit wrote one flat KV section.
    """
    if "vault_url" in config:
        return {**config, "ca_file": "vault-ca.pem"} if name == "kv" else None
    section = config.get(name)
    return section if isinstance(section, dict) else None


class _Keys:
    """Gets the key of each locked device from the backend that keeps it.

    A device whose wrapped key is on it (a LUKS token, the pool's property)
    is unwrapped with the unit's Transit key; any other has its key in KV.
    Each backend logs in only once a device needs it.
    """

    def __init__(self, config: dict, factory: Callable[[str, str], vault_client.VaultClient]):
        self._config = config
        self._factory = factory
        self._clients: dict[str, vault_client.VaultClient] = {}

    def _client(self, name: str) -> tuple[vault_client.VaultClient, dict]:
        backend = _backend(self._config, name)
        if backend is None:
            raise vault_client.VaultError(f"no vault-{name} settings for the enrolled storage")
        if name not in self._clients:
            client = self._factory(
                backend["vault_url"], (CONFIG_DIR / backend["ca_file"]).read_text()
            )
            client.login(backend["role_id"], backend["secret_id"])
            self._clients[name] = client
        return self._clients[name], backend

    def unwrap(self, wrapped: str, size: int) -> bytes:
        client, transit = self._client("transit")
        return client.transit_decrypt(transit["mount"], transit["key_name"], wrapped, size)

    def kv(self, path: str, size: int) -> bytes:
        client, kv = self._client("kv")
        try:
            return client.read_key(kv["mount"], path, size)
        except vault_client.VaultError as exc:
            if exc.status == 404:
                raise vault_client.VaultError(
                    f"key {kv['mount']}/{path} missing from Vault", 404
                ) from exc
            raise

    def luks(self, uuid: str) -> bytes:
        token = luks.read_token(luks.device_path(uuid))
        if token is not None:
            return self.unwrap(token[1], luks.KEY_SIZE)
        return self.kv(f"{self._config['unit']}/luks/{uuid}", luks.KEY_SIZE)

    def local(self) -> bytes:
        wrapped = zfs.user_property(zfs.WRAPPED_KEY)
        if wrapped is not None:
            return self.unwrap(wrapped, zfs.KEY_SIZE)
        return self.kv(f"{self._config['unit']}/zfs/{zfs.POOL}", zfs.KEY_SIZE)


def unlock_once(
    client_factory: Callable[[str, str], vault_client.VaultClient] = vault_client.VaultClient,
    opened: list[str] | None = None,
) -> list[str]:
    """Open everything in the manifest that is still locked. Returns why each one still is.

    Adds the UUID of each disk it opens to ``opened``.
    """
    config = json.loads((CONFIG_DIR / "config.json").read_text())
    manifest = json.loads((CONFIG_DIR / "manifest.json").read_text())
    closed = [uuid for uuid in manifest.get("luks", []) if not luks.is_open(uuid)]
    failures = []
    local = False
    if manifest.get("local"):
        try:
            # LXD imports the pool when it starts; until then there is no key to load.
            if not zfs.pool_exists():
                failures.append(f"zpool {zfs.POOL} not imported yet")
            else:
                local = zfs.key_unavailable()
        except zfs.ZFSError as exc:
            failures.append(str(exc))
    if not closed and not local:
        return failures

    keys = _Keys(config, client_factory)
    for uuid in closed:
        try:
            key = keys.luks(uuid)
            try:
                luks.open_device(luks.device_path(uuid), uuid, key)
            finally:
                del key
        except vault_client.VaultError as exc:
            failures.append(str(exc))
        except luks.LUKSError as exc:
            failures.append(f"{uuid}: {exc}")
        else:
            logger.info("Opened %s", luks.mapper_name(uuid))
            if opened is not None:
                opened.append(uuid)

    if local:
        try:
            key = keys.local()
            try:
                zfs.load_key(key)
            finally:
                del key
        except vault_client.VaultError as exc:
            failures.append(str(exc))
        except zfs.ZFSError as exc:
            failures.append(f"{zfs.POOL}: {exc}")
        else:
            logger.info("Loaded the key of zpool %s", zfs.POOL)
    return failures


def _systemctl(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], check=check, capture_output=True, text=True)


def restart_osds() -> None:
    """Restart this host's OSDs if MicroCeph runs them, so they find their opened disks.

    The service has usually given up by now, hit its start limit or failed,
    so it is reset and restarted rather than only restarted when running.
    Hosts without MicroCeph OSDs have the service disabled or missing.
    """
    if _systemctl("is-enabled", "--quiet", OSD_SERVICE, check=False).returncode != 0:
        return
    _systemctl("reset-failed", OSD_SERVICE, check=False)
    _systemctl("restart", OSD_SERVICE)


def run(
    sleep: Callable[[float], None] = time.sleep,
    restart: Callable[[], None] = restart_osds,
) -> int:
    """Retry until every disk in the manifest is open and the OSDs have been restarted."""
    delay = BACKOFF_START
    restart_pending = False
    while True:
        opened: list[str] = []
        try:
            failures = unlock_once(opened=opened)
        except (OSError, ValueError, KeyError, vault_client.VaultError) as exc:
            failures = [f"{type(exc).__name__}: {exc}"]
        # The disks stay open, so a failed restart is retried on its own.
        restart_pending = restart_pending or bool(opened)
        if restart_pending:
            try:
                restart()
            except (OSError, subprocess.CalledProcessError) as exc:
                detail = getattr(exc, "stderr", None) or exc
                failures.append(f"restarting {OSD_SERVICE} failed: {detail}")
            else:
                restart_pending = False
                logger.info("Restarted %s", OSD_SERVICE)
        if not failures:
            logger.info("All encrypted storage is open")
            return 0
        for failure in failures:
            logger.warning("%s; retrying in %ss", failure, delay)
        sleep(delay)
        delay = min(delay * 2, BACKOFF_MAX)


def main() -> int:
    """Run the service."""
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        luks.protect_memory()
    except OSError as exc:
        logger.warning("Cannot lock memory: %s", exc)
    return run()


if __name__ == "__main__":
    sys.exit(main())
