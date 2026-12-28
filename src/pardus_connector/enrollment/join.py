"""How this PC joined its domain: what SSSD's settings, Samba's settings and Samba's database say.

There are two ways (Q22): with SSSD, which keeps the machine's keys in the
keytab, or with Samba's winbind, which keeps the password in its database.
Everything here works without the network.
"""

import configparser
import logging
import os
from collections.abc import Mapping
from pathlib import Path

from pardus_connector import utils
from pardus_connector.enrollment.tools import Runner, run_tool
from pardus_connector.errors import CommandFailed, SambaSecretsUnreadable, TdbMissing

log = logging.getLogger(__name__)

Database = Mapping[bytes, bytes]


# --- Samba --------------------------------------------------------------------------------------------


def read_database(path: Path) -> dict[bytes, bytes]:
    """Every entry of a Samba database. Raises ``TdbMissing``, ``FileNotFoundError`` or ``SambaSecretsUnreadable``."""
    try:
        import tdb  # only for this, so everything else works without the package
    except ImportError as error:
        raise TdbMissing(reason=str(error)) from None
    if not path.exists():
        raise FileNotFoundError(path)
    try:
        database = tdb.open(str(path), flags=os.O_RDONLY)
        try:
            return {key: database[key] for key in database.keys()}
        finally:
            database.close()
    except (OSError, RuntimeError, KeyError) as error:
        raise SambaSecretsUnreadable(path=str(path), reason=type(error).__name__) from None


def write_database(path: Path, database: Database) -> None:
    """Make a new Samba database with these entries, only for this user. Raises ``TdbMissing`` or ``OSError``."""
    try:
        import tdb
    except ImportError as error:
        raise TdbMissing(reason=str(error)) from None
    created = tdb.open(str(path), flags=os.O_RDWR | os.O_CREAT | os.O_EXCL, mode=0o600)
    try:
        for key, value in database.items():
            created[key] = value
    finally:
        created.close()


def entry(database: Database, kind: str, domain: str) -> bytes:
    """An entry of Samba's database about a domain, by its short name; empty if there is none."""
    return database.get(f"{kind}/{domain}".encode(), b"")


def stored_domains(database: Database) -> list[str]:
    """The short names of all domains whose password the database has."""
    start = f"{utils.SECRETS_PASSWORD}/".encode()
    return [key.removeprefix(start).decode(errors="replace") for key, value in database.items() if key.startswith(start) and value.rstrip(b"\0")]  # fmt: skip


def stored_domain(database: Database, run: Runner) -> str | None:
    """The short name of the domain whose password the database has. With several, it is the one Samba is set to."""
    domains = stored_domains(database)
    if len(domains) > 1:
        workgroup = samba_setting("workgroup", run).upper()
        domains = [domain for domain in domains if domain == workgroup]
    return domains[0] if len(domains) == 1 else None


def samba_setting(name: str, run: Runner, config: Path | None = None) -> str:
    """One of Samba's settings as Samba reads it, from ``config`` or else from its own file."""
    file = [] if config is None else [str(config)]
    return run(["testparm", "--suppress-prompt", f"--parameter-name={name}", *file], {}).strip()


# --- SSSD ---------------------------------------------------------------------------------------------


def sssd_domain() -> tuple[str, Mapping[str, str]] | None:
    """The name and options of the Active Directory domain that SSSD uses, or ``None`` if it uses none.

    Files in ``conf.d`` add to ``sssd.conf`` and override it, in the order of
    their names, as SSSD reads them.
    """
    parser = configparser.ConfigParser(interpolation=None, default_section="\0", strict=False)
    config = Path(utils.SSSD_CONFIG)
    try:
        more = [path for path in sorted((config.parent / "conf.d").glob("*.conf")) if not path.name.startswith(".")]
    except OSError:
        more = []
    for path in (config, *more):
        try:
            parser.read_string(path.read_text(encoding="utf-8"), source=str(path))
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError, configparser.Error) as error:
            log.error("can't read %s: %s", path, type(error).__name__)  # not its content: it may hold a password
    listed = [name.strip() for name in parser.get("sssd", "domains", fallback="").split(",")]
    for section in parser.sections():
        name = section.removeprefix("domain/")
        if name == section or parser.get(section, "id_provider", fallback="").strip().lower() != "ad":
            continue
        if name in listed or parser.get(section, "enabled", fallback="").strip().lower() == "true":
            return name, dict(parser[section])
    return None


def joined_domain(run: Runner = run_tool) -> str | None:
    """The name of the Active Directory domain that the PC has joined, such as ``example.org``, or ``None``."""
    sssd = sssd_domain()
    if sssd is not None:
        name, options = sssd
        return (options.get("krb5_realm", "").strip() or options.get("ad_domain", "").strip() or name).lower()
    try:
        return samba_setting("realm", run).lower() or None
    except CommandFailed as error:
        log.warning("can't tell which domain this PC has joined: %s", error)
        return None
