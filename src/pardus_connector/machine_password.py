"""The password of the machine's computer account, from Samba's database (todo.md 1.5, #108).

PEAP and TTLS need the password itself. Samba keeps it in ``secrets.tdb`` for a
PC that joined the domain with winbind. On an SSSD join there are normally only
Kerberos keys, in the keytab; Samba has a copy only if someone put it there, and
it stays right only if SSSD is told to update it.

Everything here works without the network: the login that needs the password may
be what gives the PC its network.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pardus_connector import utils
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.join import Database, entry, read_database, samba_setting, sssd_domain, stored_domain
from pardus_connector.enrollment.kerberos import Account, full_name, machine_account
from pardus_connector.enrollment.tools import Runner, run_tool
from pardus_connector.errors import (
    CommandFailed,
    MachinePasswordMissing,
    MachinePasswordNotKept,
    MachinePasswordNotShared,
    MachinePasswordOutdated,
    SambaSecretsUnreadable,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class MachinePassword:
    """The computer account's password, and the name the machine logs in with."""

    identity: str  # host/ and the machine's full name
    password: str = field(repr=False)


@dataclass(frozen=True)
class _Key:
    """A key of the computer account in the keytab."""

    version: int
    written: datetime
    kind: str  # such as aes256-cts-hmac-sha1-96
    value: bytes = field(repr=False)


def state() -> tuple[object, ...]:
    """Something that differs whenever ``machine_password`` may give another answer. Cheap, and never raises."""
    return tuple(_file_state(Path(path)) for path in (utils.SAMBA_SECRETS, enrollment_utils.KEYTAB, utils.SSSD_CONFIG))


def machine_password(
    run: Runner = run_tool, read: Callable[[Path], Database] = read_database
) -> MachinePassword:
    """The computer account's current password. Raises a ``PardusConnectorError`` that says what is wrong.

    On an SSSD join, Samba's copy must exist, be the password the keytab was
    made from, and be kept that way by SSSD. On any other join, Samba itself
    changes the password, so what it has is right.
    """
    path = Path(utils.SAMBA_SECRETS)
    sssd = sssd_domain()
    try:
        database = read(path)
    except FileNotFoundError:
        database = {}
    domain = stored_domain(database, run)
    if domain is None:
        raise (MachinePasswordNotShared if sssd is not None else MachinePasswordMissing)(path=str(path))
    raw = entry(database, utils.SECRETS_PASSWORD, domain).rstrip(b"\0")
    try:
        password = raw.decode()
    except UnicodeDecodeError:
        raise SambaSecretsUnreadable(path=str(path), reason="not UTF-8 text") from None

    if sssd is None:
        return MachinePassword(f"host/{full_name(Account('', samba_setting('realm', run)))}", password)
    account = machine_account(run)
    if _is_outdated(raw, _changed(database, domain), account, run):
        raise MachinePasswordOutdated(path=str(path), account=account.name)
    name, options = sssd
    if options.get(utils.SSSD_UPDATE_SAMBA, "").strip().lower() != "true":
        raise MachinePasswordNotKept(option=utils.SSSD_UPDATE_SAMBA, section=f"domain/{name}", path=str(utils.SSSD_CONFIG))
    return MachinePassword(f"host/{full_name(account)}", password)


def _changed(database: Database, domain: str) -> datetime | None:
    """When Samba's password was last changed."""
    value = entry(database, utils.SECRETS_CHANGED, domain)
    return datetime.fromtimestamp(int.from_bytes(value, "little"), UTC) if len(value) == 4 else None


# --- the keytab -----------------------------------------------------------------------------------------


def _is_outdated(password: bytes, changed: datetime | None, account: Account, run: Runner) -> bool:
    """Whether the computer account has had another password since Samba's copy was made.

    The keytab's keys are made from the password, so they are compared. When
    none fits, the keys may also be made in an unusual way, so then the copy
    counts as outdated only if it is also older than the newest key. The time
    alone says too little: adcli also writes a key anew when it adds a service
    name.
    """
    keys = _keytab_keys(account, run)
    if not keys:
        return False
    newest = max(key.version for key in keys)
    try:
        made = {kind: _make_key(kind, password, account) for kind in {key.kind for key in keys}}
    except ImportError:
        log.warning("can't tell whether Samba's copy of the machine's password is current: python3-impacket isn't installed")
        return False
    versions = {key.version for key in keys if made[key.kind] == key.value}
    if versions:
        return newest not in versions
    written = max(key.written for key in keys if key.version == newest)
    if changed is not None and written > changed + utils.PASSWORD_COPY_DELAY:
        return True
    log.warning("can't tell whether Samba's copy of the machine's password is current: it fits no key in the keytab")
    return False


def _keytab_keys(account: Account, run: Runner) -> list[_Key]:
    """The account's AES keys in the keytab."""
    try:
        output = run(["klist", "-k", "-t", "-e", "-K", str(enrollment_utils.KEYTAB)], {"TZ": "UTC"})
    except CommandFailed as error:
        log.warning("can't read the keys in %s: %s", enrollment_utils.KEYTAB, error)
        return []
    keys = []
    for entry in filter(None, map(utils.KEYTAB_KEY.fullmatch, output.splitlines())):
        if entry["principal"] == str(account) and entry["kind"] in utils.AES_KINDS:
            written = datetime.strptime(entry["written"], utils.KLIST_TIME).replace(tzinfo=UTC)
            keys.append(_Key(int(entry["version"]), written, entry["kind"], bytes.fromhex(entry["key"])))
    return keys


def _make_key(kind: str, password: bytes, account: Account) -> bytes:
    """The key that a computer account in Active Directory has with this password. Raises ``ImportError``."""
    from impacket.krb5.crypto import string_to_key

    host = f"{account.name.removesuffix('$')}.{account.realm}".lower()
    return string_to_key(utils.AES_KINDS[kind], password, f"{account.realm}host{host}".encode()).contents


def _file_state(path: Path) -> tuple[int, ...] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_ino, info.st_size, info.st_mtime_ns
