"""Logging the machine in with the password that Samba keeps (#145), with fake tools and a fake database.

What the tools do and say here is what the real ones did on a PC that Pardus's own
join tool had joined to a Windows domain.
"""

import json
import logging
import os
import sys
from pathlib import Path

import pytest
from test_enrollment import FakeCa, settings

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import CertificateStore
from pardus_connector.enrollment import controllers, kerberos, utils
from pardus_connector.enrollment.adcs import AdcsSource
from pardus_connector.enrollment.dns_name import DnsHostName, DnsName
from pardus_connector.enrollment.kerberos import Account
from pardus_connector.errors import (
    CommandFailed,
    MachineAccountMissing,
    MachineKeyMissing,
    MachineKeyNotMade,
    SambaSecretsUnreadable,
    SambaSettingsUnreadable,
    TdbMissing,
    ToolMissing,
)
from pardus_connector.frontends import utils as frontends_utils

NO_KEY = (
    MachineAccountMissing, MachineKeyMissing, MachineKeyNotMade, SambaSecretsUnreadable, SambaSettingsUnreadable,
    TdbMissing, ToolMissing,
)  # fmt: skip
ACCOUNT = Account("PC1$", "EXAMPLE.ORG")
FQDN = "pc1.example.org"
FIRST, SECOND = "f1rst-machine-password", "s3cond\nmachine-password"
SSSD = "[sssd]\ndomains = example.org\n\n[domain/example.org]\nid_provider = ad\n"
WRONG_PASSWORD = "Kinit for PC1$@EXAMPLE.ORG to access ldap/dc1.example.org failed: Preauthentication failed"


class FakeTdb:
    """The module ``tdb``, with JSON files."""

    def __init__(self):
        self.error = None  # what writing raises

    def open(self, name, flags, mode=0o600):
        path = Path(name)
        if flags & os.O_CREAT:
            os.close(os.open(path, flags, mode))
            path.write_text("{}")
        return FakeDatabase(path, bool(flags & os.O_RDWR), self.error)


class FakeDatabase:
    def __init__(self, path, writable, error):
        self.path, self.writable, self.error = path, writable, error
        self.entries = {key.encode(): value.encode() for key, value in json.loads(path.read_text()).items()}

    def keys(self):
        return self.entries.keys()

    def __getitem__(self, key):
        return self.entries[key]

    def __setitem__(self, key, value):
        assert self.writable, "Samba's own database is only read"
        if self.error:
            raise self.error
        self.entries[key] = value
        self.path.write_text(json.dumps({key.decode(): value.decode() for key, value in self.entries.items()}))

    def close(self):
        pass


class PC:
    """A PC as Pardus's join tool leaves it with winbind: no keytab, and a server role that isn't a member's."""

    def __init__(self, tmp_path):
        self.secrets, self.keytab, self.sssd = tmp_path / "secrets.tdb", tmp_path / "krb5.keytab", tmp_path / "sssd.conf"
        self.samba = {"realm": "example.org", "netbios name": "PC1", "workgroup": "EXAMPLE", "server role": "standalone server"}
        self.principals = []  # in the keytab
        self.password = FIRST  # what the domain has
        self.failing = {}  # by the tool's name: what it raises
        self.calls = []
        self.options = {}  # what net was given last
        self.cache = None
        self.set_password(FIRST)

    def set_password(self, password, domain="EXAMPLE"):
        entries = json.loads(self.secrets.read_text()) if self.secrets.exists() else {"SECRETS/SID/EXAMPLE": "sid"}
        self.secrets.write_text(json.dumps(entries | {f"{root_utils.SECRETS_PASSWORD}/{domain}": f"{password}\0"}))

    def __call__(self, command, variables):
        self.calls.append(command)
        if command[0] in self.failing:
            raise self.failing[command[0]]
        return getattr(self, command[0])(command)

    def testparm(self, command):
        return self.samba[command[-1].partition("=")[2]] + "\n"

    def klist(self, command):
        assert command == ["klist", "-k", str(self.keytab)]
        return "".join(f"   2 {principal}\n" for principal in self.principals)

    def net(self, command):
        assert command[:5] == ["net", "ads", "keytab", "create", "--machine-pass"]
        self.options = dict(each.removeprefix("--option=").split("=", 1) for each in command[5:])
        copy = Path(self.options["private dir"], "secrets.tdb")
        assert copy != self.secrets and copy.stat().st_mode & 0o077 == 0 and copy.parent.stat().st_mode & 0o077 == 0
        password = json.loads(copy.read_text())["SECRETS/MACHINE_PASSWORD/EXAMPLE"].rstrip("\0")
        if password != self.password:
            raise CommandFailed(command="net", status=1, output=WRONG_PASSWORD)
        Path(self.options["dedicated keytab file"]).write_text(f"key of {password}")
        return ""

    def kinit(self, command):
        keytab = Path(command[command.index("-t") + 1])
        assert command[-1] == str(ACCOUNT) and keytab.read_text() in (f"key of {self.password}", "system keys")
        self.cache = Path(command[command.index("-c") + 1])
        self.cache.write_text("ticket")
        return ""

    def kvno(self, command):
        return ""

    def ldapsearch(self, command):
        return f"dn: CN=PC1,CN=Computers,DC=example,DC=org\ndNSHostName: {FQDN}\n\n"

    def used(self):
        return [command[0] for command in self.calls]


@pytest.fixture
def tdb(monkeypatch):
    fake = FakeTdb()
    monkeypatch.setitem(sys.modules, "tdb", fake)
    return fake


@pytest.fixture
def pc(tmp_path, monkeypatch, tdb):
    pc = PC(tmp_path)
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    monkeypatch.setattr(kerberos.tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(root_utils, "SAMBA_SECRETS", pc.secrets)
    monkeypatch.setattr(root_utils, "SSSD_CONFIG", pc.sssd)
    monkeypatch.setattr(utils, "KEYTAB", pc.keytab)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    yield pc
    assert list(temporary.iterdir()) == [], "nothing is left behind, whatever happened"


def with_keytab(pc, *principals):
    pc.keytab.write_text("system keys")
    pc.principals = principals


def not_started(tool):
    return CommandFailed(command=tool, status=utils.SHELL_NOT_STARTED, output="No such file or directory")


def log_in(pc):
    account = kerberos.machine_account(pc)
    with kerberos.ticket(account, pc) as cache:
        assert Path(cache).read_text() == "ticket"
        return account


# --- a PC that joined with winbind -------------------------------------------------------------------------


def test_a_login_without_a_keytab(pc):
    before = pc.secrets.read_bytes()
    account = kerberos.machine_account(pc)
    assert account == ACCOUNT and account.in_samba
    with kerberos.ticket(account, pc) as cache:
        assert pc.used()[-2:] == ["net", "kinit"]
        assert os.listdir(Path(cache).parent) == ["cache"]  # the key is gone as soon as there is a ticket
    assert pc.secrets.read_bytes() == before
    assert not pc.keytab.exists()


def test_net_writes_only_to_its_own_directory(pc):
    log_in(pc)
    directory = Path(pc.options["private dir"])
    assert directory.parent == pc.cache.parent
    assert pc.options == {
        "private dir": str(directory),
        "lock directory": str(directory),
        "state directory": str(directory),
        "cache directory": str(directory),
        "kerberos method": "dedicated keytab",
        "dedicated keytab file": str(directory / "keytab"),
    }


def test_net_gets_everything_that_the_database_has(pc, monkeypatch):
    seen = []
    net = pc.net
    monkeypatch.setattr(pc, "net", lambda command: seen.append(json.loads(Path(command[5].partition("dir=")[2], "secrets.tdb").read_text())) or net(command))  # fmt: skip
    log_in(pc)
    assert seen == [json.loads(pc.secrets.read_text())]


def test_a_keytab_without_the_machines_key(pc):
    with_keytab(pc, "host/pc1.example.org@EXAMPLE.ORG")
    assert log_in(pc).in_samba
    with_keytab(pc, "OLD$@EXAMPLE.ORG", "OLDER$@EXAMPLE.ORG")
    assert log_in(pc) == ACCOUNT
    assert pc.used().count("net") == 2


def test_with_the_machines_key_samba_isnt_asked(pc):
    with_keytab(pc, "PC1$@EXAMPLE.ORG")
    account = log_in(pc)
    assert account == ACCOUNT and not account.in_samba
    assert pc.used() == ["klist", "kinit"]
    assert str(pc.keytab) in pc.calls[-1]


def test_a_password_that_changed_between_two_logins(pc):
    log_in(pc)
    pc.password = SECOND
    pc.set_password(SECOND)
    log_in(pc)
    assert pc.used().count("net") == 2


def test_the_name_comes_from_samba(pc):
    pc.samba["netbios name"] = "other"
    assert str(kerberos.machine_account(pc)) == "OTHER$@EXAMPLE.ORG"


def test_several_domains(pc):
    pc.set_password("old", domain="OLDDOMAIN")
    assert kerberos.machine_account(pc) == ACCOUNT
    pc.samba["workgroup"] = "WORKGROUP"
    with pytest.raises(MachineAccountMissing):
        kerberos.machine_account(pc)


def test_no_password_or_key_in_the_log(pc, caplog):
    caplog.set_level(logging.DEBUG)
    log_in(pc)
    pc.password = SECOND
    with pytest.raises(MachineKeyNotMade) as error:
        log_in(pc)
    assert FIRST not in caplog.text + str(error.value) + repr(pc.calls)


# --- what uses it ------------------------------------------------------------------------------------------


def test_a_certificate_is_requested(pc, ca, tmp_path):
    fake = FakeCa(pc, ca)
    enrollment = AdcsSource(settings(ca.file), pc, fake).enroll(CertificateStore(tmp_path / "certificates"))
    assert enrollment.certificate.exists()
    [task] = fake.tasks
    assert (task["user"], task["realm"]) == ("PC1$", "EXAMPLE.ORG")


def test_the_machines_name(pc):
    assert kerberos.machine_name(pc) == FQDN


@pytest.mark.parametrize("problem", ["no tdb", "no testparm", "wrong settings"])
def test_a_ca_without_a_domain_still_gets_a_name(pc, monkeypatch, problem):
    if problem == "no tdb":
        monkeypatch.setitem(sys.modules, "tdb", None)
    else:
        pc.failing["testparm"] = not_started("testparm") if problem == "no testparm" else CommandFailed(status=1, output="")
    assert kerberos.machine_name(pc) == "pc1"


def test_the_name_in_active_directory(pc):
    assert DnsHostName("dc1.example.org", pc).look() == DnsName("PC1$", FQDN, FQDN)


# --- what can be wrong --------------------------------------------------------------------------------------


def not_joined(pc, how):
    if how == "no database":
        pc.secrets.unlink()
    elif how == "no password":
        pc.secrets.write_text('{"SECRETS/SID/EXAMPLE": "sid"}')
    elif how == "an empty password":
        pc.set_password("")
    elif how == "no realm":
        pc.samba["realm"] = ""
    else:
        pc.secrets.write_text("{}")
        pc.failing["testparm"] = not_started("testparm")


@pytest.mark.parametrize("how", ["no database", "no password", "an empty password", "no realm", "Samba was removed"])
def test_a_pc_that_isnt_joined(pc, how):
    not_joined(pc, how)
    with pytest.raises(MachineAccountMissing) as error:
        kerberos.machine_account(pc)
    assert type(error.value) is MachineAccountMissing
    assert str(error.value) == (
        f"this PC isn't joined to a domain: neither {pc.keytab} nor Samba has a key of its computer account"
    )
    assert "net" not in pc.used()


def test_no_realm_needs_no_package(pc, monkeypatch):
    """Samba may be installed on a PC that isn't joined, without the package that reads its database."""
    pc.samba["realm"] = ""
    monkeypatch.setitem(sys.modules, "tdb", None)
    with pytest.raises(MachineAccountMissing):
        kerberos.machine_account(pc)


@pytest.mark.parametrize("principals", [None, [], ["OLD$@EXAMPLE.ORG", "OLDER$@EXAMPLE.ORG"]])
def test_an_sssd_join_never_uses_sambas_password(pc, principals):
    pc.sssd.write_text(SSSD)
    if principals is not None:
        with_keytab(pc, *principals)
    with pytest.raises(MachineKeyMissing) as error:
        kerberos.machine_account(pc)
    assert str(error.value) == (
        f"this PC is joined to example.org, but {pc.keytab} has no key of its computer account. "
        "An administrator can correct that by joining the PC again"
    )
    assert set(pc.used()) <= {"klist"}


@pytest.mark.parametrize("tool", ["net", "testparm"])
def test_a_missing_tool_names_its_package(pc, tool):
    pc.failing[tool] = not_started(tool)
    with pytest.raises(ToolMissing) as error:
        log_in(pc)
    assert str(error.value) == f"{tool} isn't installed; install the package samba-common-bin"


def test_net_fails(pc):
    pc.password = SECOND  # changed in the domain, but not here
    with pytest.raises(MachineKeyNotMade) as error:
        log_in(pc)
    assert str(error.value) == (
        f"this PC is joined to example.org, but Samba can't make the key of its computer account: {WRONG_PASSWORD}"
    )
    assert "kinit" not in pc.used()


def test_a_tool_that_fails_without_a_word(pc):
    pc.failing["net"] = CommandFailed(command="net ads", status=255, output="")
    with pytest.raises(MachineKeyNotMade, match="net ads failed with exit status 255"):
        log_in(pc)


def test_sambas_settings_cant_be_read(pc, caplog):
    """``testparm`` says much more than what is wrong, so that is only in the log."""
    pc.failing["testparm"] = CommandFailed(command="testparm", status=1, output="Error loading services.")
    with pytest.raises(SambaSettingsUnreadable) as error:
        log_in(pc)
    assert str(error.value) == (
        "this PC is joined to EXAMPLE, but Samba's settings can't be read. "
        "The command `testparm` shows what is wrong with them"
    )
    assert "Error loading services." in caplog.text


def test_the_login_itself_fails(pc):
    pc.failing["kinit"] = CommandFailed(command="kinit", status=1, output="Cannot contact any KDC")
    with pytest.raises(CommandFailed, match="Cannot contact any KDC"):
        log_in(pc)
    assert not Path(pc.options["private dir"]).exists()


def test_the_package_that_reads_the_database_is_missing(pc, monkeypatch):
    monkeypatch.setitem(sys.modules, "tdb", None)
    with pytest.raises(TdbMissing, match="python3-tdb"):
        log_in(pc)


def test_the_database_cant_be_read(pc, tdb, monkeypatch):
    def refuse(*args, **options):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(tdb, "open", refuse)
    with pytest.raises(SambaSecretsUnreadable):
        log_in(pc)


@pytest.mark.parametrize("problem", [OSError(28, "No space left on device"), RuntimeError(2, "IO Error")])
def test_the_copy_cant_be_written(pc, tdb, problem):
    tdb.error = problem
    with pytest.raises(MachineKeyNotMade):
        log_in(pc)
    assert "net" not in pc.used()


def test_an_error_while_the_ticket_is_used(pc):
    with pytest.raises(ZeroDivisionError), kerberos.ticket(kerberos.machine_account(pc), pc):
        raise ZeroDivisionError


@pytest.mark.parametrize(
    "error", NO_KEY
)
def test_what_the_front_ends_do_after_it(error):
    """The CA can still be typed in, and a new profile stays stored."""
    assert issubclass(error, frontends_utils.LOOKUP_ERRORS)
    assert issubclass(error, frontends_utils.NO_CERTIFICATE_ERRORS)


def test_looking_for_a_controller(pc):
    pc.failing["net"] = not_started("net")
    with pytest.raises(ToolMissing):
        controllers.ask("", lambda *_: "x", pc, lambda domain: ["dc1.example.org"], lambda host: True)
    del pc.failing["net"]
    found = controllers.ask("", lambda *found: found, pc, lambda domain: ["dc1.example.org"], lambda host: True)
    assert found == ("dc1.example.org", ACCOUNT, str(pc.cache))
