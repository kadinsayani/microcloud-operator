# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""The requirer side of the "vault-transit" relation.

The vault charm gives each unit one Transit key, named in the credentials
secret as "key-name", and an AppRole whose policy allows only encrypt,
decrypt and rewrap with that key, and reading its metadata. The unit asks
for it as over "vault-kv": a nonce and the subnets its requests come from.

The interface is not published yet. Everything this charm assumes about its
relation data is in this class and vault.VaultKv, which it extends:

- the unit writes "egress_subnet" and "nonce";
- Vault writes "vault_url", "ca_certificate", "mount" (the Transit mount),
  and "credentials", a JSON map of nonce to Juju secret ID;
- the secret holds "role-id", "role-secret-id" and "key-name".
"""

import vault

RELATION = "vault-transit"
NONCE_LABEL = "vault-transit-nonce"


class VaultTransit(vault.VaultKv):
    """This unit's side of the "vault-transit" relation."""

    relation_name = RELATION
    backend = vault.BACKEND_TRANSIT
    nonce_label = NONCE_LABEL
    mount_suffix = None
    needs_key_name = True
