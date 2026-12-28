"""Tests for the NetworkManager backend. nmcli is replaced by a fake, so nothing touches the real network."""

import dataclasses
import logging
import queue
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

import pardus_connector.backends.networkmanager as nm_module
from pardus_connector import utils
from pardus_connector.backends import Network, Owner, State, Status, Target, supplicant
from pardus_connector.backends import utils as nm_utils
from pardus_connector.backends.logins import Logins, LoginWatcher
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.backends.supplicant import Result, run_command
from pardus_connector.backends.utils import LOGIN_REFUSED, NO_LOGIN, NO_SUCCESS, SERVER_NOT_ACCEPTED
from pardus_connector.connectors import EapMethod, EapSettings, Login, Scope
from pardus_connector.connectors.domain_login import DomainLoginSSO
from pardus_connector.connectors.password import UserPassword
from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed
from pardus_connector.profiles import Profile, Profiles

PASSWORD = "s3cret-pass"
NEW_PASSWORD = "n3w-s3cret"
MACHINE_ID = "0123456789abcdef0123456789abcdef"
HOST_NAME = "pc1.example.org"
KEY_PASSWORD = "key-s3cret"
REAL_POPEN = subprocess.Popen
RAW = "802-1x.password-raw"
_FLAG_NAMES = {"0": "none", "4": "not-required"}
_CERTS = ("802-1x.ca-cert", "802-1x.client-cert", "802-1x.private-key")


def escape(value):
    return value.replace("\\", "\\\\").replace(":", "\\:")


# What wpa_supplicant 2.10 logged on Pardus 25 (#29).
REFUSED = """\
eno1: Associated with 01:80:c2:00:00:03
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=21
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 21 (TTLS) selected
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
WRONG_SERVER = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-TLS-CERT-ERROR reason=10 depth=0 subject='/CN=radius.example.org' err='Domain mismatch'
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# With no switch, it gives up after a minute and calls that a failure too.
NO_ANSWER = """\
eno1: Associated with 01:80:c2:00:00:03
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# A RADIUS policy refused the certificate after the TLS handshake, which it doesn't say (#73).
REFUSED_BY_POLICY = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 13 (TLS) selected
eno1: CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/CN=Example Issuing CA' hash=6cc03cfb955901d8
eno1: CTRL-EVENT-EAP-PEER-CERT depth=0 subject='' hash=291bd089e23859ff
eno1: CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius.example.org
"""
NO_SECRETS = """\
Warning: password for '802-1x.identity' not given in 'passwd-file' and nmcli cannot ask without '--ask' option.
Error: Connection activation failed: Secrets were required, but not provided
"""


class FakeNmcli:
    """Answers the nmcli commands the backend runs as nmcli 1.52 on Pardus 25 does (#29), and records them."""

    def __init__(self, tmp_path):
        self.directory = tmp_path / "system-connections"
        self.directory.mkdir()
        self.profiles = {}  # uuid -> {"props": {...}, "file": Path}
        self.devices = {"eno1": ["ethernet", "disconnected", ""], "wlp2s0": ["wifi", "disconnected", ""]}
        self.device_info = {}  # device -> {"GENERAL.STATE": ..., "GENERAL.REASON": ...}
        self.active = {}  # device -> uuid of the profile active on it
        self.ssids = ["Corp"]
        self.access_points = [[]]  # for each Wi-Fi card: (the network's name in bytes, its security, the signal)
        self.up_results = []  # exit statuses for the next `connection up` calls; 0 when empty
        self.fail_reason = "9 (802.1X supplicant failed)"
        self.fail_error = "Error: Connection activation failed."
        self.supplicant_log = ""
        self.logged_in = {}  # what wpa_supplicant says about a cable that is in use
        self.withheld = set()  # secrets NetworkManager stores but doesn't give back
        self.clock = 1797834000.0
        self.up_seconds = 0  # how long the next `connection up` calls take
        self.live = []  # what wpa_supplicant writes while the next `connection up` runs, which then waits for its end
        self.live_ending = None  # what else happens then: None, "success" or "timeout"
        self.meanwhile = None  # called in a thread of its own while such a login runs
        self.feed = None  # the messages as pardus-connector follows them, while it does
        self.down = threading.Event()
        self.reacted = threading.Event()  # pardus-connector has read every message, or has ended the login
        self.fail_change = ""  # a `connection modify` with this in it fails
        self.written = []  # everything that was ever on the disk
        self.calls = []

    # helpers for tests
    def commands(self, *start):
        return [args for args, _ in self.calls if args[: len(start)] == list(start)]

    def all_arguments(self):
        return [item for args, _ in self.calls for item in args]

    def profile(self, uid):
        return self.profiles[uid]["props"]

    def add_foreign_profile(self, uid, name, device="", part_of="", **props):
        kind = {"connection.type": "802-3-ethernet", "connection.interface-name": device, "connection.slave-type": part_of}
        props = {"connection.id": name, "connection.uuid": uid} | {key.replace("_", "-", 1).replace("_", "."): v for key, v in props.items()}
        self.profiles[uid] = {"props": props, "kind": kind, "file": None}

    def activate(self, device, uid, state="100 (connected)"):
        """Make a profile active on a device, as if NetworkManager had connected it."""
        self.active[device] = uid
        self.devices[device][1:] = ["connected" if state.startswith("100") else "connecting", self.profile(uid)["connection.id"]]
        self.device_info[device] = {"GENERAL.STATE": state, "GENERAL.REASON": "0 (No reason given)"}

    def wait_like_nm_1_52(self, supplicant_log="", state="50 (connecting (configuring))"):
        """Make the next login go on for longer than nmcli waits, as without a time limit."""
        self.up_results, self.up_seconds, self.supplicant_log, self.waiting_state = [3], 100, supplicant_log, state

    def fail_like_nm_1_52(self, supplicant_log, seconds=75):
        """Make the next connection fail as on Pardus 25, where the device's reason is already reset."""
        self.up_results, self.up_seconds = [4], seconds
        self.fail_reason, self.fail_error = "0 (No reason given)", NO_SECRETS
        self.supplicant_log = supplicant_log

    @contextmanager
    def follow(self, since):
        """wpa_supplicant's messages as they come, like ``journalctl --follow``."""
        self.feed = messages = queue.SimpleQueue()

        def lines():
            while (line := messages.get()) is not None:
                yield line
                if messages.empty():
                    self.reacted.set()

        try:
            yield lines()
        finally:
            self.feed = None
            messages.put(None)

    def write(self, text):
        for line in text.splitlines(keepends=True):
            self.feed.put(line)

    def _run_live(self, uid, dev):
        """A login that is still running while its messages come in. Return nmcli's exit status."""
        self.activate(dev, uid, "60 (connecting (need authentication))")
        self.down.clear()
        self.reacted.clear()
        text = self.live.pop(0)
        if self.feed is not None and text:
            self.write(text)
            assert self.reacted.wait(5), "pardus-connector stopped reading"
        if self.meanwhile is not None:
            other = threading.Thread(target=self.meanwhile)
            other.start()
            other.join(5)
            assert not other.is_alive(), "it waits for the login's end"
        if self.live_ending is None:
            assert self.down.wait(5), "pardus-connector didn't end the login"
            return 4
        return 0 if self.live_ending == "success" else 4

    # nmcli
    def __call__(self, args, stdin=None):
        self.calls.append((list(args), stdin))
        ok = Result(0, "", "")
        temporary = args[:3] == ["connection", "modify", "--temporary"]
        if temporary:
            args = [*args[:2], *args[3:]]
        match args:
            case ["--terse", "--show-secrets", "connection", "show", "uuid", uid]:
                if uid not in self.profiles:
                    return Result(10, "", f"Error: {uid} - no such connection profile.")
                return Result(0, "".join(f"{k}:{self._shown(k, v)}\n" for k, v in self.profile(uid).items()), "")
            case ["--terse", "--fields", "UUID,DEVICE", "connection", "show", "--active"]:
                return Result(0, "".join(f"{uid}:{escape(dev)}\n" for dev, uid in self.active.items()), "")
            case ["--terse", "--fields", names, "connection", "show", *uuids] if uuids and names.startswith("connection.uuid,"):
                found = [self.profiles[uid] for uid in uuids if uid in self.profiles]
                texts = ["".join(f"{k}:{(p['kind'] | p['props']).get(k, '')}\n" for k in names.split(",")) for p in found]
                return Result(0 if len(found) == len(uuids) else 10, "\n".join(texts), "")  # with an empty line between two
            case ["--terse", "--fields", "UUID", "connection", "show"]:
                return Result(0, "".join(f"{uid}\n" for uid in self.profiles), "")
            case ["--terse", "--fields", "UUID,FILENAME", "connection", "show"]:
                lines = [f"{uid}:{escape(str(p['file']) if p['file'] else '')}\n" for uid, p in self.profiles.items()]
                return Result(0, "".join(lines), "")
            case ["--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION", "device"]:
                return Result(0, "".join(f"{d}:{t}:{s}:{escape(c)}\n" for d, (t, s, c) in self.devices.items()), "")
            case ["--terse", "--fields", "SSID", "device", "wifi", "list", "--rescan", "no"]:
                return Result(0, "".join(f"{escape(s)}\n" for s in self.ssids), "")
            case ["--terse", "--fields", "SSID-HEX,SECURITY,SIGNAL", "device", "wifi", "list", "--rescan", "auto"]:
                cards = ["".join(f"{n.hex().upper()}:{security}:{signal}\n" for n, security, signal in card) for card in self.access_points]  # fmt: skip
                return Result(0, "\n".join(cards), "")  # with an empty line between two cards
            case ["--terse", "--fields", "GENERAL.STATE,GENERAL.REASON,GENERAL.CON-UUID", "device", "show", dev]:
                if dev not in self.devices:
                    return Result(10, "", f"Error: Device '{dev}' not found.")
                info = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": "0 (No reason given)"}
                info |= self.device_info.get(dev, {})
                info["GENERAL.CON-UUID"] = self.active.get(dev, "")
                return Result(0, "".join(f"{k}:{v}\n" for k, v in info.items()), "")
            case ["connection", "add", *rest]:
                props = dict(zip(rest[::2], rest[1::2]))
                uid, name, on_disk = props.pop("connection.uuid"), props.pop("con-name"), props.pop("save", "yes") == "yes"
                kind = {"connection.type": "802-3-ethernet" if props["type"] == "ethernet" else "802-11-wireless"}
                kind["connection.interface-name"] = props["ifname"].removeprefix("*")
                self.profiles[uid] = {"props": {"connection.id": name, "connection.uuid": uid}, "kind": kind, "file": None}
                self.profile(uid).update({k: v for k, v in props.items() if k not in ("type", "ifname")})
                self._save(uid, on_disk)
                return ok
            case ["connection", "modify", "uuid", uid, *rest]:
                if self.fail_change and any(self.fail_change in each for each in rest):
                    return Result(2, "", "Error: failed to modify the connection.")
                changes = dict(zip(rest[::2], rest[1::2]))
                if changes.get(RAW) == "":
                    del changes[RAW]  # nmcli says nothing, but the bytes stay (seen on 1.52, #108)
                if changes.get(f"{RAW}-flags") == "4":
                    changes[RAW] = ""  # only this clears them
                self.profile(uid).update(changes)
                self._save(uid, not temporary)
                return ok
            case ["connection", "edit", "uuid", uid]:
                lines = stdin.removesuffix("\n").split("\n")
                assert lines[0] == "nmcli save-confirmation no"
                assert lines[-2] in ("save persistent", "save temporary") and lines[-1] == "quit"
                for line in lines[1:-2]:
                    _, key, value = line.split(" ", 2)
                    self.profile(uid)[key] = value
                self._save(uid, lines[-2] == "save persistent")
                return Result(0, "".join(f"nmcli> {line}\n" for line in lines), "")
            case ["connection", "delete", "uuid", uid]:
                file = self.profiles.pop(uid)["file"]
                file.unlink(missing_ok=True) if file else None
                for dev in [dev for dev, active in self.active.items() if active == uid]:
                    del self.active[dev]
                    self.devices[dev][1:] = ["disconnected", ""]
                return ok
            case ["connection", "down", "uuid", uid]:
                found = [dev for dev, active in self.active.items() if active == uid]
                for dev in found:
                    del self.active[dev]
                    self.devices[dev][1:] = ["disconnected", ""]
                self.down.set()
                self.reacted.set()
                return ok if found else Result(10, "", f"Error: '{uid}' is not an active connection.")
            case ["--wait", "100", "connection", "up", "uuid", uid, "ifname", dev]:
                if self.live:
                    status = self._run_live(uid, dev)
                else:
                    status = self.up_results.pop(0) if self.up_results else 0
                self.clock += self.up_seconds
                if status == 0:
                    self.activate(dev, uid)
                    return ok
                if status == 3:
                    self.activate(dev, uid, self.waiting_state)
                    return Result(3, "", "Error: Timeout expired (100 seconds)\n")
                self.active.pop(dev, None)
                self.devices[dev][1:] = ["disconnected", ""]
                self.device_info[dev] = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": self.fail_reason}
                return Result(status, "", self.fail_error)
        raise AssertionError(f"unexpected nmcli call: {args}")

    def _shown(self, key, value):
        """Show a value the way nmcli does: flags with their name, certificates as file:// URLs."""
        if key.endswith("-flags") and value in _FLAG_NAMES:
            return f"{value} ({_FLAG_NAMES[value]})"
        if key in _CERTS and value:
            return "file://" + value
        return "" if value in self.withheld else value

    def _save(self, uid, on_disk=True):
        """Without ``on_disk``, only in memory. A later change that isn't temporary writes it to the disk (seen on 1.52, #156)."""
        profile = self.profiles[uid]
        file = f"{profile['props']['connection.id']}.nmconnection"
        if not on_disk:
            assert profile["file"] is None or profile["file"].is_relative_to(nm_utils.IN_MEMORY), "the old file stays on the disk"
            profile["file"] = nm_utils.IN_MEMORY / "system-connections" / file
            return
        profile["file"] = self.directory / file
        profile["file"].write_text("".join(f"{k}={v}\n" for k, v in sorted(profile["props"].items())))
        self.written.append(profile["file"].read_text())


@pytest.fixture(autouse=True)
def backup_dir(tmp_path, monkeypatch):
    directory = tmp_path / "backups"
    monkeypatch.setattr(utils, "BACKUP_DIR", directory)
    return directory


@pytest.fixture
def fake(tmp_path):
    return FakeNmcli(tmp_path)


@pytest.fixture(autouse=True)
def no_real_journal(monkeypatch):
    def popen(*args, **kwargs):
        raise AssertionError("a test follows the real journal")

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)


@pytest.fixture(autouse=True)
def clock(fake, monkeypatch):
    now = lambda: fake.clock  # noqa: E731
    monkeypatch.setattr(nm_module, "time", SimpleNamespace(time=now, monotonic=now))


@pytest.fixture
def logins():
    return Logins()


@pytest.fixture
def backend(fake, logins):
    return NetworkManager(
        run=fake,
        machine_id=MACHINE_ID,
        host_name=lambda: HOST_NAME,
        supplicant_log=lambda since, until: fake.supplicant_log,
        supplicant_feed=fake.follow,
        logins=logins,
        logged_in=fake.logged_in.get,
    )


WIRED = Target.wired("eno1")
WIFI = Target.wifi("Corp")
MACHINE = Owner.machine()
ALICE = Owner.for_user("alice")
ANY_USER = Owner.for_user()


def ttls(**overrides):
    values = {
        "method": "ttls",
        "inner_method": "pap",
        "identity": "alice@example.org",
        "password": PASSWORD,
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    return EapSettings(**(values | overrides))


def tls(**overrides):
    values = {
        "method": "tls",
        "identity": "host/pc1.example.org",
        "client_cert": "/var/lib/pardus-connector/cert.pem",
        "private_key": "/var/lib/pardus-connector/key.pem",
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    return EapSettings(**(values | overrides))


EXPECTED_8021X_TTLS = [
    "802-1x.eap", "ttls",
    "802-1x.identity", "alice@example.org",
    "802-1x.anonymous-identity", "",
    "802-1x.phase2-auth", "pap",
    "802-1x.ca-cert", "/etc/pardus-connector/ca.pem",
    "802-1x.domain-match", "radius.example.org",
    "802-1x.client-cert", "",
    "802-1x.private-key", "",
    "802-1x.password-flags", "0",
    "802-1x.private-key-password-flags", "4",
    "802-1x.auth-timeout", "2147483647",
]  # fmt: skip


# --- creating a profile --------------------------------------------------------


def test_creates_a_wired_profile_with_exact_commands(fake, backend):
    assert backend.apply(WIRED, MACHINE, ttls()) is True

    uid = backend.profile_uuid(WIRED, MACHINE)
    assert fake.commands("connection", "add") == [
        [
            "connection", "add", "type", "ethernet", "ifname", "eno1",
            "con-name", "pardus-connector-eno1 (pc1)", "connection.uuid", uid,
            "ipv4.method", "auto", "ipv6.method", "auto",
            "connection.autoconnect", "yes",
            "connection.autoconnect-priority", "50",
            "connection.permissions", "",
            *EXPECTED_8021X_TTLS,
        ]
    ]  # fmt: skip
    edits = [stdin for args, stdin in fake.calls if args[:2] == ["connection", "edit"]]
    assert edits == [f"nmcli save-confirmation no\nset 802-1x.password {PASSWORD}\nsave persistent\nquit\n"]
    assert fake.commands("--wait") == [["--wait", "100", "connection", "up", "uuid", uid, "ifname", "eno1"]]
    assert fake.profile(uid)["802-1x.password"] == PASSWORD


def test_creates_a_wifi_profile(fake, backend):
    backend.apply(WIFI, MACHINE, tls())

    (add,) = fake.commands("connection", "add")
    assert add[:7] == ["connection", "add", "type", "wifi", "ifname", "*", "con-name"]
    assert add[7] == "Corp (pc1)"
    pairs = dict(zip(add[8::2], add[9::2]))
    assert pairs["802-11-wireless.ssid"] == "Corp"
    assert pairs["802-11-wireless-security.key-mgmt"] == "wpa-eap"
    assert pairs["802-11-wireless-security.proto"] == "rsn"
    assert pairs["802-1x.eap"] == "tls"
    assert pairs["802-1x.client-cert"] == "/var/lib/pardus-connector/cert.pem"
    assert pairs["802-1x.private-key-password-flags"] == "4"  # unencrypted key, as in the pilot
    assert fake.commands("connection", "edit") == []  # no secrets to store
    assert fake.commands("--wait")[0][-2:] == ["ifname", "wlp2s0"]


def test_server_check_off_leaves_ca_and_server_name_empty(fake, backend):
    backend.apply(WIRED, MACHINE, ttls(check_server=False))
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert props["802-1x.ca-cert"] == "" and props["802-1x.domain-match"] == ""


# --- running again ----------------------------------------------------------------


def test_applying_again_changes_nothing(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    calls = len(fake.calls)

    assert backend.apply(WIRED, MACHINE, ttls()) is False

    changes = [args for args, _ in fake.calls[calls:] if args[0] in ("connection", "--wait")]
    assert changes == []
    assert not backup_dir.exists()  # nothing changed, so nothing was backed up


def test_changed_settings_are_backed_up_then_modified(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    old_file = fake.profiles[uid]["file"]
    old_content = old_file.read_text()

    assert backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org")) is True

    (directory,) = backup_dir.iterdir()
    assert (directory / old_file.relative_to(old_file.anchor)).read_text() == old_content
    (modify,) = fake.commands("connection", "modify")
    assert modify[:4] == ["connection", "modify", "uuid", uid]
    assert dict(zip(modify[4::2], modify[5::2]))["802-1x.identity"] == "bob@example.org"
    assert fake.profile(uid)["802-1x.identity"] == "bob@example.org"


def test_a_changed_secret_alone_goes_through_the_editor(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD))

    assert fake.commands("connection", "modify") == []
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["802-1x.password"] == NEW_PASSWORD


def test_switching_to_tls_clears_the_old_password(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert props.get("802-1x.password", "") == ""
    assert props["802-1x.private-key-password"] == KEY_PASSWORD
    assert props["802-1x.private-key-password-flags"] == "0"


# --- secrets ------------------------------------------------------------------------


def test_no_secret_ever_appears_in_nmcli_arguments(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD))
    backend.apply(WIFI, MACHINE, tls(private_key_password=KEY_PASSWORD))
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=PASSWORD))  # rolls back to NEW_PASSWORD

    arguments = " ".join(fake.all_arguments())
    for secret in (PASSWORD, NEW_PASSWORD, KEY_PASSWORD):
        assert secret not in arguments


@pytest.mark.parametrize(
    "password",
    ["back\\slash \\: \\\\", "a:b", "MyErrorPw", "Error: x", "Şifreğüıİ€", "two  spaces", "line\u2028separator", "quit"],
)
def test_unusual_secrets_are_stored_and_read_back_as_they_are(fake, backend, password):
    backend.apply(WIRED, MACHINE, ttls(password=password))
    assert backend.stored_secrets(WIRED, MACHINE) == {"password": password}
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is False


def test_a_secret_the_editor_refuses_raises_command_failed_without_showing_it(fake, backend):
    def refusing(args, stdin=None):
        if args[:2] == ["connection", "edit"]:
            echo = "".join(f"nmcli> {line}\n" for line in stdin.splitlines())
            return Result(0, f"{echo}Error: failed to set 'password' property: '{PASSWORD}' is not valid.\n", "")
        return fake(args, stdin)

    backend._run = refusing
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["output"] == "Error: failed to set 'password' property: '***' is not valid."
    assert fake.commands("--wait") == []


def test_a_secret_that_isnt_given_back_raises_command_failed(fake, backend):
    fake.withheld = {KEY_PASSWORD}  # a wrong password for the private key, while a secret agent runs
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    assert raised.value.values["output"] == (
        "NetworkManager doesn't give back what was set for 802-1x.private-key-password"
    )
    assert fake.commands("--wait") == []


def test_a_secret_that_isnt_given_back_puts_the_previous_settings_back_without_reconnecting(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    before = dict(fake.profile(backend.profile_uuid(WIRED, MACHINE)))
    fake.withheld = {NEW_PASSWORD}

    with caplog.at_level(logging.ERROR), pytest.raises(CommandFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=NEW_PASSWORD))

    assert fake.profile(backend.profile_uuid(WIRED, MACHINE)) == before
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert "could not change profile pardus-connector-eno1 (pc1)" in caplog.text
    assert NEW_PASSWORD not in caplog.text


ODD_PASSWORDS = ["line\nbreak", "carriage\rreturn", " leading", "trailing ", "a\ttab", "ctrl\x15u", "esc\x1bape", "\x7f", "\u0085漢\ue017"]


@pytest.mark.parametrize("password", ODD_PASSWORDS)
def test_a_password_that_could_break_the_editor_is_stored_as_bytes(fake, backend, password):
    """A computer account's password can hold any character (#108)."""
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is True
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert bytes.fromhex(props[RAW]).decode() == password
    assert props.get("802-1x.password", "") == ""
    assert (props["802-1x.password-flags"], props[f"{RAW}-flags"]) == ("4", "0")
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is False
    assert props[RAW] not in fake.all_arguments()


@pytest.mark.parametrize("password", ODD_PASSWORDS)
def test_a_key_password_that_could_break_the_editor_is_refused_before_any_change(fake, backend, password):
    with pytest.raises(ValueError):
        backend.apply(WIRED, MACHINE, tls(private_key_password=password))
    assert fake.profiles == {}


def test_from_a_password_as_bytes_to_one_as_text_and_back(fake, backend):
    uid = backend.profile_uuid(WIRED, MACHINE)
    backend.apply(WIRED, MACHINE, ttls(password="odd\x14"))
    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert (fake.profile(uid)["802-1x.password"], fake.profile(uid)[RAW]) == (PASSWORD, "")
    assert backend.apply(WIRED, MACHINE, ttls()) is False
    assert backend.apply(WIRED, MACHINE, ttls(password="odd\x14")) is True
    assert (fake.profile(uid)["802-1x.password"], fake.profile(uid)[RAW]) == ("", "6F646414")


@pytest.mark.parametrize("old, new", [(PASSWORD, "odd\x14"), ("odd\x14", PASSWORD), ("odd\x14", "odd\x15")])
def test_the_previous_password_is_put_back_in_either_form(fake, backend, old, new):
    backend.apply(WIRED, MACHINE, ttls(password=old))
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = {key: fake.profile(uid).get(key, "") for key in ("802-1x.password", RAW)}
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(password=new))
    assert {key: fake.profile(uid).get(key, "") for key in before} == before
    assert backend.apply(WIRED, MACHINE, ttls(password=old)) is False


def test_a_profile_without_bytes_gets_no_new_property(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert RAW not in " ".join(fake.all_arguments())


def test_storing_a_new_password_leaves_the_connection_alone(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD), connect=False) is True
    assert len(fake.commands("--wait")) == 1
    assert fake.commands("connection", "down") == []


# --- failures -------------------------------------------------------------------------


def test_failed_change_puts_the_previous_settings_back(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = dict(fake.profile(uid))
    fake.up_results = [4, 0]  # the changed profile fails, the restored one connects

    with caplog.at_level(logging.INFO), pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=NEW_PASSWORD))

    assert fake.profile(uid) == before
    assert len(fake.commands("--wait")) == 3  # first apply, the failed change, the restored profile
    assert raised.value.values == {"interface": "eno1", "reason": "802.1X supplicant failed"}
    assert "putting the previous settings of profile pardus-connector-eno1 (pc1) back" in caplog.text


def test_failure_on_first_apply_keeps_the_new_profile(fake, backend):
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    assert backend.profile_uuid(WIRED, MACHINE) in fake.profiles
    assert fake.commands("connection", "modify") == []  # nothing to go back to


def test_timeout_raises_authentication_timeout(fake, backend):
    fake.up_results = [4]
    fake.fail_reason = "11 (802.1X supplicant took too long to authenticate)"
    with pytest.raises(AuthenticationTimeout) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "seconds": 75}


@pytest.mark.parametrize("log", [NO_ANSWER, "", REFUSED.replace("eno1:", "eno10:")])
def test_no_answer_raises_authentication_timeout_on_pardus_25(fake, backend, log):
    fake.fail_like_nm_1_52(log)
    with pytest.raises(AuthenticationTimeout) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "seconds": 75}


@pytest.mark.parametrize(
    ("log", "reason"),
    [
        (REFUSED, "the login was refused"),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)"),
        (REFUSED_BY_POLICY, "the login was refused: no success after the server's certificate was accepted"),
    ],
)
def test_a_refusal_raises_authentication_failed_on_pardus_25(fake, backend, log, reason):
    fake.fail_like_nm_1_52(log)
    with pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "reason": reason}


def test_the_timer_may_end_a_little_early(fake, backend):
    fake.fail_like_nm_1_52(NO_ANSWER, seconds=74.8)
    with pytest.raises(AuthenticationTimeout):
        backend.apply(WIRED, MACHINE, ttls())


def test_a_quick_failure_isnt_called_a_timeout(fake, backend):
    fake.fail_like_nm_1_52("", seconds=0.3)  # a wrong password for the private key
    with pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    assert raised.value.values == {"interface": "eno1", "reason": "Secrets were required, but not provided"}


def test_only_messages_of_this_login_count(fake, backend):
    """NetworkManager may be at the next login by the time they are read."""
    asked = []
    backend._supplicant_log = lambda since, until: asked.append((since, until)) or NO_ANSWER
    fake.fail_like_nm_1_52("")
    start = fake.clock
    with pytest.raises(AuthenticationTimeout):
        backend.apply(WIRED, MACHINE, ttls())
    assert asked == [(start, start + 75)]


def test_previous_settings_that_dont_connect_either_are_kept_and_logged(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    before = dict(fake.profile(backend.profile_uuid(WIRED, MACHINE)))
    fake.up_results = [4, 4]
    with caplog.at_level(logging.ERROR), pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE)) == before
    assert "pardus-connector-eno1 (pc1) doesn't connect with its previous settings either" in caplog.text


def test_failure_is_logged_with_interface_profile_and_reason(fake, backend, caplog):
    fake.up_results = [4]
    with caplog.at_level(logging.ERROR), pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    assert "802.1X on eno1 with profile pardus-connector-eno1 (pc1) failed" in caplog.text
    assert "802.1X supplicant failed" in caplog.text


def test_other_activation_failures_raise_command_failed(fake, backend):
    fake.up_results = [4]
    fake.fail_reason = "5 (IP configuration could not be reserved)"
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["command"].startswith("nmcli --wait 100 connection up uuid ")


def test_failing_nmcli_raises_command_failed(fake, backend):
    def broken(args, stdin=None):
        if args[:2] == ["connection", "add"]:
            return Result(2, "", "Error: invalid property 'foo'.")
        return fake(args, stdin)

    backend._run = broken
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["status"] == 2
    assert raised.value.values["output"] == "Error: invalid property 'foo'."


# --- targets that aren't available ------------------------------------------------


def test_unplugged_cable_skips_connecting(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert fake.commands("--wait") == []


def test_wifi_out_of_range_skips_connecting(fake, backend):
    fake.ssids = ["Other"]
    backend.apply(WIFI, MACHINE, ttls())
    assert fake.commands("--wait") == []


# --- networks to choose from (#117) ---------------------------------------------------------


def wifi(name, is_8021x):
    return Network(Target.wifi(name), available=True, is_8021x=is_8021x)


def test_networks(fake, backend):
    """Virtual cables have the type of real ones, as on Pardus 25. NetworkManager leaves Docker's alone."""
    fake.devices = {
        "lo": ["loopback", "connected (externally)", "lo"],
        "wlp2s0": ["wifi", "connected", "Corp (pc1)"],
        "p2p-dev-wlp2s0": ["wifi-p2p", "disconnected", ""],
        "eno2": ["ethernet", "unavailable", ""],
        "eno1": ["ethernet", "connected", "Corp-eno1 (pc1)"],
        "vethf3a1": ["ethernet", "unmanaged", ""],
        "docker0": ["bridge", "connected (externally)", "docker0"],
    }
    fake.access_points = [[(b"Guest", "", 40), (b"Corp", "WPA2 802.1X", 71), (b"Home", "WPA2 WPA3", 90)]]
    assert backend.networks() == [
        Network(Target.wired("eno1"), available=True),
        Network(Target.wired("eno2"), available=False),
        wifi("Home", False),
        wifi("Corp", True),
        wifi("Guest", False),
    ]


def test_a_wifi_network_with_several_access_points_is_one(fake, backend):
    """A foreign one with the same name doesn't hide that the real one uses 802.1X. The strongest signal counts."""
    del fake.devices["eno1"]
    fake.access_points = [[(b"Corp", "", 99), (b"Home", "WPA2", 80)], [], [(b"Corp", "WPA2 802.1X", 30)]]
    assert backend.networks() == [wifi("Corp", True), wifi("Home", False)]


def test_names_that_a_profile_cant_have_are_left_out(fake, backend):
    del fake.devices["eno1"]
    names = [b"", bytes(4), b"Caf\xe9", b"two\nlines", b"C:\\x: y", "Çalışma".encode(), b"\x1b[2J"]
    fake.access_points = [[(name, "WPA2 802.1X", 50) for name in names]]
    # Control characters stay: whoever shows the name makes it safe for a terminal.
    assert backend.networks() == [wifi("\x1b[2J", True), wifi("C:\\x: y", True), wifi("Çalışma", True)]


def test_no_network_card_at_all(fake, backend):
    fake.devices = {"lo": ["loopback", "connected (externally)", "lo"]}
    assert backend.networks() == []


@pytest.mark.parametrize("state", ["unavailable", "unmanaged"])
def test_wifi_that_is_switched_off(fake, backend, state):
    fake.devices["wlp2s0"][1] = state
    fake.access_points = [[(b"Corp", "WPA2 802.1X", 71)]]
    assert backend.networks() == [Network(Target.wired("eno1"), available=True)]
    assert not fake.commands("--terse", "--fields", "SSID-HEX,SECURITY,SIGNAL")  # nobody waits for a scan


def test_networks_without_networkmanager():
    stopped = NetworkManager(run=lambda args, stdin: Result(8, "", "Error: NetworkManager is not running."), machine_id=MACHINE_ID)
    with pytest.raises(CommandFailed):
        stopped.networks()


# --- remove ------------------------------------------------------------------------------


def test_remove_deletes_only_our_profile_after_a_backup(fake, backend, backup_dir):
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    profile_file = fake.profiles[uid]["file"]

    assert backend.remove(WIRED, MACHINE) is True

    assert fake.commands("connection", "delete") == [["connection", "delete", "uuid", uid]]
    assert list(fake.profiles) == ["11111111-2222-3333-4444-555555555555"]
    (directory,) = backup_dir.iterdir()
    assert (directory / profile_file.relative_to(profile_file.anchor)).is_file()
    assert backend.remove(WIRED, MACHINE) is False


# --- status ----------------------------------------------------------------------------------


def test_status_not_configured(backend):
    assert backend.status(WIRED, MACHINE).state is State.NOT_CONFIGURED


def test_status_connected(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_status_connecting(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    backend.apply(WIRED, MACHINE, ttls())
    fake.activate("eno1", backend.profile_uuid(WIRED, MACHINE), "60 (need-auth)")
    assert backend.status(WIRED, MACHINE).state is State.CONNECTING


def test_status_after_a_failed_login_and_after_one_that_works(fake, backend, logins):
    """NetworkManager itself no longer knows about the failure, so the daemon's record of it is used (Q58)."""
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    del fake.active["eno1"]
    fake.device_info["eno1"] = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": "0 (No reason given)"}
    assert backend.status(WIRED, MACHINE) == Status(State.DISCONNECTED)

    logins.failed(uid, "the login was refused", refused=True)
    assert backend.status(WIRED, MACHINE) == Status(State.FAILED, "the login was refused", refused=True)
    fake.activate("eno1", uid, "50 (connecting (configuring))")  # NetworkManager tries again
    assert backend.status(WIRED, MACHINE) == Status(State.CONNECTING, "the login was refused", refused=True)
    fake.activate("eno1", uid)
    logins.worked(uid)
    assert backend.status(WIRED, MACHINE) == Status(State.CONNECTED)


def test_status_when_networkmanager_missed_a_refusal(fake, backend, logins):
    backend.apply(WIRED, MACHINE, ttls())
    logins.answered(backend.profile_uuid(WIRED, MACHINE), refused=True)
    status = backend.status(WIRED, MACHINE)
    assert (status.state, status.refused) == (State.CONNECTED, True)


# --- a refusal that wpa_supplicant takes for a success (#150) ----------------------------------------------------


@pytest.fixture
def refusing(backend, logins):
    """The network refuses the next logins, as many as the list has reasons, and NetworkManager doesn't notice."""
    reasons, run, uid = [], backend._run, backend.profile_uuid(WIRED, MACHINE)

    def answer(args, stdin=None):
        result = run(args, stdin)
        if "up" in args:
            reason = reasons.pop(0) if reasons else None
            for owner in (MACHINE, POLICY):
                logins.answered(backend.profile_uuid(WIRED, owner), reason is not None, let_in=False, reason=reason or "")
        return result

    backend._run = answer
    return SimpleNamespace(reasons=reasons, uid=uid)


def test_a_new_profile_that_is_refused_where_the_port_is_open(fake, backend, refusing, caplog):
    refusing.reasons.append(NO_SUCCESS)
    with pytest.raises(AuthenticationFailed) as caught:
        backend.apply(WIRED, MACHINE, ttls())
    assert caught.value.values["reason"] == NO_SUCCESS
    assert "failed, but the cable works without it" in caplog.text and "connected eno1" not in caplog.text
    status = backend.status(WIRED, MACHINE)
    assert status == Status(State.CONNECTED, LOGIN_REFUSED, refused=True)
    assert (status.has_used_login, status.is_logged_in, status.is_wrong) == (False, False, True)


def test_the_previous_settings_come_back_after_it(fake, backend, refusing):
    backend.apply(WIRED, MACHINE, ttls())
    refusing.reasons.append(NO_SUCCESS)
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(refusing.uid)["802-1x.identity"] == "alice@example.org"
    assert backend.status(WIRED, MACHINE) == Status(State.CONNECTED)


@pytest.mark.parametrize(("result", "state"), [(3, "70 (connecting (getting IP configuration))"), (4, "")])
def test_the_refusal_is_the_reason_where_no_address_comes(fake, backend, refusing, result, state):
    fake.up_results, fake.waiting_state = [result], state
    fake.fail_reason = "5 (IP configuration could not be reserved)"
    refusing.reasons.append(NO_SUCCESS)
    with pytest.raises(AuthenticationFailed) as caught:
        backend.apply(WIRED, MACHINE, ttls())
    assert caught.value.values["reason"] == NO_SUCCESS


def test_a_cable_pulled_out_after_a_refusal(fake, backend, refusing):
    backend.apply(WIRED, MACHINE, ttls())
    fake.up_results, fake.fail_reason = [4], "40 (Carrier/link changed)"
    refusing.reasons.append(NO_SUCCESS)
    run = backend._run

    def pulled(args, stdin=None):
        result = run(args, stdin)
        if "up" in args:
            fake.devices["eno1"][1] = "unavailable"
        return result

    backend._run = pulled
    assert backend.connect(WIRED, MACHINE) is False


def test_a_cable_that_may_work_without_a_login_does(fake, backend, refusing):
    """Also once wpa_supplicant says that the refused login worked."""
    refusing.reasons.append(NO_SUCCESS)
    backend._logged_in = {"eno1": True}.get
    assert backend.apply(WIRED, POLICY, ttls(optional=True)) is True
    assert backend.status(WIRED, POLICY) == Status(State.CONNECTED, LOGIN_REFUSED, refused=True)


@pytest.mark.parametrize(
    ("reason", "shown"), [(NO_SUCCESS, NO_SUCCESS), ("", "the login was refused"), (f"{SERVER_NOT_ACCEPTED} (x)", "")]
)
def test_status_tells_a_refusal_at_once_but_the_login_goes_on(fake, backend, logins, reason, shown):
    """The machine's login has more than one try (Q61), so nothing follows from it yet."""
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    fake.activate("eno1", uid, "50 (connecting (configuring))")
    logins.answered(uid, True, let_in=False, reason=reason)
    status = backend.status(WIRED, MACHINE)
    assert status == Status(State.CONNECTING, shown, refused=False) and not status.is_wrong


def test_status_failed_while_another_profile_is_in_use(fake, backend, logins):
    """On Pardus, the default cable profile takes over after a failure (#29)."""
    backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "no answer within 75 seconds")
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    assert backend.status(WIRED, MACHINE) == Status(State.FAILED, "no answer within 75 seconds")


def test_status_is_disconnected_with_the_cable_out_even_after_a_failure(fake, backend, logins):
    backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "the login was refused")
    del fake.active["eno1"]
    fake.device_info["eno1"] = {"GENERAL.STATE": "20 (unavailable)", "GENERAL.REASON": "40 (Carrier/link changed)"}
    assert backend.status(WIRED, MACHINE) == Status(State.DISCONNECTED, "Carrier/link changed")


def test_status_wifi_failed(fake, backend, logins):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIFI, MACHINE), "the login was refused")
    assert backend.status(WIFI, MACHINE) == Status(State.FAILED, "the login was refused")


def test_a_changed_or_deleted_profile_forgets_its_failure(fake, backend, logins):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    uid = backend.profile_uuid(WIFI, MACHINE)
    logins.failed(uid, "the login was refused")
    backend.apply(WIFI, MACHINE, ttls())  # the same settings: it still counts
    assert backend.status(WIFI, MACHINE).state is State.FAILED
    backend.apply(WIFI, MACHINE, ttls(password=NEW_PASSWORD))
    assert backend.status(WIFI, MACHINE).state is State.DISCONNECTED
    logins.failed(uid, "the login was refused")
    backend.remove(WIFI, MACHINE)
    assert logins.failure(uid) is None


def test_status_disconnected_when_another_profile_is_active(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    backend.apply(WIRED, MACHINE, ttls())
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    assert backend.status(WIRED, MACHINE).state is State.DISCONNECTED


def test_status_wifi_not_in_use(fake, backend):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    assert backend.status(WIFI, MACHINE).state is State.DISCONNECTED


def test_status_wifi_connected(fake, backend):
    backend.apply(WIFI, MACHINE, ttls())
    assert backend.status(WIFI, MACHINE).state is State.CONNECTED


# --- owners: one profile each (Q45) -----------------------------------------------------------


def test_each_owner_gets_its_own_profile_and_secrets(fake, backend):
    backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    backend.apply(WIRED, ALICE, ttls())
    backend.apply(WIRED, ANY_USER, ttls(identity="guest@example.org", password=NEW_PASSWORD))

    machine, alice, anyone = (backend.profile_uuid(WIRED, owner) for owner in (MACHINE, ALICE, ANY_USER))
    assert len({machine, alice, anyone}) == 3
    assert fake.profile(machine)["connection.id"] == "pardus-connector-eno1 (pc1)"
    assert fake.profile(alice)["connection.id"] == "pardus-connector-eno1 (alice)"
    assert fake.profile(anyone)["connection.id"] == "pardus-connector-eno1 (users)"
    # the user profiles didn't touch the machine's secret
    assert fake.profile(machine)["802-1x.private-key-password"] == KEY_PASSWORD
    assert fake.profile(alice)["802-1x.password"] == PASSWORD
    assert fake.profile(anyone)["802-1x.password"] == NEW_PASSWORD


def test_user_profiles_dont_connect_by_themselves(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(identity="alice2@example.org"), connect=False)

    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["connection.autoconnect"] == "yes"
    assert fake.profile(backend.profile_uuid(WIRED, ALICE))["connection.autoconnect"] == "no"
    assert len(fake.commands("--wait")) == 1  # only the machine's was connected
    assert fake.active["eno1"] == backend.profile_uuid(WIRED, MACHINE)


def test_removing_a_user_profile_keeps_the_machine_one(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(), connect=False)

    assert backend.remove(WIRED, ALICE) is True
    assert list(fake.profiles) == [backend.profile_uuid(WIRED, MACHINE)]
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_status_of_a_user_profile_while_the_machine_one_is_in_use(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.status(WIRED, ALICE).state is State.NOT_CONFIGURED
    backend.apply(WIRED, ALICE, ttls(), connect=False)
    assert backend.status(WIRED, ALICE).state is State.DISCONNECTED
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_a_named_users_profile_is_limited_to_that_user(fake, backend):
    for owner in (MACHINE, ALICE, ANY_USER, Owner.for_user("bob@corp.example")):
        backend.apply(WIRED, owner, ttls())
    permissions = {o: fake.profile(backend.profile_uuid(WIRED, o))["connection.permissions"] for o in (MACHINE, ALICE, ANY_USER)}
    assert permissions == {MACHINE: "", ALICE: "user:alice", ANY_USER: ""}
    bob = fake.profile(backend.profile_uuid(WIRED, Owner.for_user("bob@corp.example")))
    assert bob["connection.permissions"] == "user:bob@corp.example"
    assert backend.apply(WIRED, ALICE, ttls()) is False


def test_a_profile_from_before_the_limit_gets_it(fake, backend):
    backend.apply(WIRED, ALICE, ttls())
    uid = backend.profile_uuid(WIRED, ALICE)
    fake.profile(uid)["connection.permissions"] = ""
    assert backend.apply(WIRED, ALICE, ttls()) is True
    assert fake.profile(uid)["connection.permissions"] == "user:alice"


def test_a_failed_machine_profile_doesnt_mark_user_profiles_failed(fake, backend, logins):
    backend.apply(WIRED, ALICE, ttls())
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "the login was refused")

    assert backend.status(WIRED, MACHINE).state is State.FAILED
    assert backend.status(WIRED, ALICE).state is State.DISCONNECTED


def test_stored_secrets(fake, backend):
    assert backend.stored_secrets(WIRED, MACHINE) == {}
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIFI, MACHINE, tls(private_key_password=KEY_PASSWORD))
    backend.apply(WIFI, ALICE, tls())

    assert backend.stored_secrets(WIRED, MACHINE) == {"password": PASSWORD}
    assert backend.stored_secrets(WIFI, MACHINE) == {"private_key_password": KEY_PASSWORD}
    assert backend.stored_secrets(WIFI, ALICE) == {}  # an unencrypted key: nothing stored


def test_stored_secrets_reapplied_change_nothing(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    secrets = backend.stored_secrets(WIRED, MACHINE)
    assert backend.apply(WIRED, MACHINE, ttls(password=secrets["password"])) is False


def test_owner():
    assert str(MACHINE) == "machine"
    assert str(ALICE) == "user:alice"
    assert str(ANY_USER) == "user:*"
    assert Owner("user", "alice") == ALICE  # the scope may be given as text
    with pytest.raises(ValueError):
        Owner("machine", "alice")
    with pytest.raises(ValueError):
        Owner("nobody")
    for bad in ("", "a:b", "a/b", "a b", "..", "a\nb"):
        with pytest.raises(ValueError):
            Owner.for_user(bad)


# --- names (Q50, Q52, Q55) -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "owner", "name"),
    [
        (WIFI, MACHINE, "Corp (pc1)"),
        (WIFI, ALICE, "Corp (alice)"),
        (WIFI, ANY_USER, "Corp (users)"),
        (WIRED, MACHINE, "CORP-eno1 (pc1)"),
        (WIRED, ALICE, "CORP-eno1 (alice)"),
        (WIRED, Owner.for_user("alice@corp.example"), "CORP-eno1 (alice@corp.example)"),
        (WIRED, ANY_USER, "CORP-eno1 (users)"),
    ],
)
def test_names(fake, target, owner, name):
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)
    backend.apply(target, owner, ttls())
    assert fake.profile(backend.profile_uuid(target, owner))["connection.id"] == name


@pytest.mark.parametrize(
    ("host_name", "name"),
    [
        ("pc1", "Corp (pc1)"),
        ("pc1.example.org", "Corp (pc1)"),
        ("PC-1.example.org\n", "Corp (PC-1)"),
        # no usable name: never a reason to stay off the network
        ("", "Corp (machine)"),
        (".example.org", "Corp (machine)"),
        ("localhost", "Corp (machine)"),
        ("localhost.localdomain", "Corp (machine)"),
        ("(none)", "Corp (machine)"),
        ("pc\x1b1", "Corp (machine)"),
        ("pc\udcff", "Corp (machine)"),  # not UTF-8, as Python reads it
    ],
)
def test_the_machine_name_is_the_short_host_name(fake, host_name, name):
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, host_name=lambda: host_name)
    assert backend.apply(WIFI, MACHINE, ttls()) is True
    assert fake.profile(backend.profile_uuid(WIFI, MACHINE))["connection.id"] == name


def test_a_machine_profiles_name_never_holds_a_user_name(fake, backend):
    for owner in (MACHINE, ALICE, ANY_USER):
        backend.apply(WIRED, owner, ttls(identity="alice"))
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["connection.id"] == "pardus-connector-eno1 (pc1)"


def test_renaming_the_machine_renames_only_its_profiles_without_reconnecting(fake, backup_dir):
    names = ["pc1"]
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, host_name=lambda: names[-1])
    for owner in (MACHINE, ALICE, ANY_USER):
        backend.apply(WIRED, owner, ttls(), connect=owner is MACHINE)
    names.append("pc2")

    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert backend.apply(WIRED, ALICE, ttls(), connect=False) is False
    assert backend.apply(WIRED, ANY_USER, ttls(), connect=False) is False

    shown = [fake.profile(backend.profile_uuid(WIRED, owner))["connection.id"] for owner in (MACHINE, ALICE, ANY_USER)]
    assert shown == ["pardus-connector-eno1 (pc2)", "pardus-connector-eno1 (alice)", "pardus-connector-eno1 (users)"]
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert len(list(backup_dir.iterdir())) == 1


def test_the_host_name_comes_from_the_system_by_default(fake):
    backend = NetworkManager(run=fake, machine_id=MACHINE_ID)
    assert backend._host_name is nm_module.socket.gethostname


@pytest.mark.parametrize("prefix", ["", "a b", "a/b", None])
def test_a_wrong_cable_prefix_is_refused(fake, prefix):
    with pytest.raises(ValueError):
        NetworkManager(run=fake, cable_prefix=prefix)


def test_a_new_prefix_renames_the_profile_without_reconnecting(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    old_file, before = fake.profiles[uid]["file"], dict(fake.profile(uid))
    old_content = old_file.read_text()
    renamed = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)

    assert renamed.apply(WIRED, MACHINE, ttls()) is True

    assert fake.profile(uid) == before | {"connection.id": "CORP-eno1 (pc1)"}
    assert fake.commands("connection", "modify") == [["connection", "modify", "uuid", uid, "connection.id", "CORP-eno1 (pc1)"]]
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert renamed.status(WIRED, MACHINE).state is State.CONNECTED
    (directory,) = backup_dir.iterdir()
    assert (directory / old_file.relative_to(old_file.anchor)).read_text() == old_content
    assert renamed.apply(WIRED, MACHINE, ttls()) is False  # and nothing more to do


def test_a_new_prefix_with_a_failed_change_keeps_the_new_name_and_the_old_settings(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = dict(fake.profile(uid))
    renamed = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)
    fake.up_results = [4, 0]

    with pytest.raises(AuthenticationFailed):
        renamed.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(uid) == before | {"connection.id": "CORP-eno1 (pc1)"}


def test_an_ssid_with_edge_spaces_isnt_renamed_every_time(fake, backend):
    fake.ssids = [" Corp "]
    backend.apply(Target.wifi(" Corp "), MACHINE, ttls())
    assert backend.apply(Target.wifi(" Corp "), MACHINE, ttls()) is False


def test_another_connection_with_the_same_name_is_left_alone(fake, backend):
    foreign = "11111111-2222-3333-4444-555555555555"
    fake.add_foreign_profile(foreign, "Corp (pc1)")
    before = dict(fake.profile(foreign))

    backend.apply(WIFI, MACHINE, ttls())
    backend.apply(WIFI, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(foreign) == before
    assert fake.profile(backend.profile_uuid(WIFI, MACHINE))["connection.id"] == "Corp (pc1)"

    assert backend.remove(WIFI, MACHINE) is True
    assert list(fake.profiles) == [foreign]
    assert backend.remove(WIFI, MACHINE) is False


# --- switching (#41) ------------------------------------------------------------------------------


@pytest.fixture
def both(fake, backend):
    """A machine and a user profile for the cable, with the machine's in use."""
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(identity="alice2@example.org"), connect=False)
    return backend


def test_connecting_a_user_and_the_machine_again(fake, both):
    assert both.connect(WIRED, ALICE) is True
    assert both.status(WIRED, ALICE).state is State.CONNECTED
    assert both.status(WIRED, MACHINE).state is State.DISCONNECTED
    assert both.connect(WIRED, MACHINE) is True
    assert both.status(WIRED, MACHINE).state is State.CONNECTED


def test_connecting_where_there_is_no_network(fake, both):
    fake.devices["eno1"][1] = "unavailable"
    fake.ssids = []
    both.apply(WIFI, ALICE, ttls(), connect=False)
    assert both.connect(WIRED, ALICE) is False
    assert both.connect(WIFI, ALICE) is False


@pytest.mark.parametrize(
    ("log", "seconds", "error"),
    [
        (REFUSED, 45, AuthenticationFailed(interface="eno1", reason="the login was refused")),
        (NO_ANSWER, 45, AuthenticationTimeout(interface="eno1", seconds=45)),
        (NO_ANSWER, 44.7, AuthenticationTimeout(interface="eno1", seconds=45)),
    ],
)
def test_a_users_login_that_fails(fake, both, log, seconds, error):
    fake.fail_like_nm_1_52(log, seconds)
    with pytest.raises(type(error)) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values == error.values


def test_a_cable_pulled_out_during_a_login_isnt_a_failed_login(fake, both, backup_dir):
    def pull(args, stdin=None):
        if args[0] == "--wait":
            fake.devices["eno1"][1:] = ["unavailable", ""]
            return Result(4, "", "Error: Connection activation failed: The base network connection was interrupted\n")
        return fake(args, stdin)

    both._run = pull
    assert both.connect(WIRED, ALICE) is False
    fake.devices["eno1"][1:] = ["disconnected", ""]
    assert both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD)) is True  # nothing speaks against the new settings
    assert fake.profile(both.profile_uuid(WIRED, ALICE))["802-1x.password"] == NEW_PASSWORD


def test_a_users_password_is_sent_only_once(fake, both):
    """wpa_supplicant sends a refused password again after 60 seconds, and NetworkManager tries 3 times by default."""
    alice = fake.profile(both.profile_uuid(WIRED, ALICE))
    assert alice["connection.auth-retries"] == "1"
    assert int(alice["802-1x.auth-timeout"]) < 60
    machine = fake.profile(both.profile_uuid(WIRED, MACHINE))
    assert "connection.auth-retries" not in machine
    assert machine["802-1x.auth-timeout"] == "2147483647"


# --- a user's login ends at the first refusal (Q61, #48) ---


@pytest.fixture
def wifi_too(both):
    both.apply(WIFI, MACHINE, ttls())
    both.apply(WIFI, ALICE, ttls(), connect=False)
    return both


@pytest.mark.parametrize(("target", "device"), [(WIRED, "eno1"), (WIFI, "wlp2s0")])
@pytest.mark.parametrize(
    ("log", "reason"),
    [
        (REFUSED, "the login was refused"),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)"),
    ],
)
def test_a_refusal_ends_a_users_login_at_once(fake, wifi_too, logins, caplog, target, device, log, reason):
    fake.live = [log.replace("eno1", device)]
    with pytest.raises(AuthenticationFailed) as caught:
        wifi_too.connect(target, ALICE)
    assert caught.value.values == {"interface": device, "reason": reason}
    alice = wifi_too.profile_uuid(target, ALICE)
    assert fake.commands("connection", "down") == [["connection", "down", "uuid", alice]]
    assert device not in fake.active
    assert wifi_too.status(target, ALICE) == Status(State.FAILED, reason, refused=log == REFUSED)
    assert f"802.1X on {device} with profile" in caplog.text
    assert wifi_too.connect(target, ALICE) is True


def test_a_refused_change_ends_at_once_and_goes_back(fake, both):
    both.connect(WIRED, ALICE)
    fake.live = [REFUSED]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert len(fake.commands("connection", "down")) == 1
    assert fake.profile(both.profile_uuid(WIRED, ALICE))["802-1x.password"] == PASSWORD
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_old_settings_that_are_refused_too_end_at_once(fake, both):
    both.connect(WIRED, ALICE)
    fake.live = [REFUSED, REFUSED]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert len(fake.commands("connection", "down")) == 2


ANOTHER_DEVICE = REFUSED.replace("eno1", "eno2")
STILL_RUNNING = REFUSED.replace("eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed\n", "")


@pytest.mark.parametrize("log", [NO_ANSWER, ANOTHER_DEVICE, STILL_RUNNING, REFUSED_BY_POLICY, "", "x\n: \neno1\neno1: \n"])
def test_nothing_else_ends_a_users_login(fake, both, log):
    """A failure without a start is from an earlier login, or wpa_supplicant only gave up waiting.

    While the login runs, its success may still come after the server's certificate.
    """
    fake.live, fake.live_ending = [log], "timeout"
    fake.up_seconds, fake.fail_reason, fake.fail_error = 45, "0 (No reason given)", NO_SECRETS
    fake.supplicant_log = NO_ANSWER
    with pytest.raises(AuthenticationTimeout) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values == {"interface": "eno1", "seconds": 45}
    assert fake.commands("connection", "down") == []


@pytest.fixture
def signals(fake, logins):
    """NetworkManager's and wpa_supplicant's signals for the cable, as the daemon gets them."""
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: fake.supplicant_log, in_background=lambda work: work(),
                           logged_in=lambda _: False, later=lambda *_: None)  # fmt: skip
    watcher.added("/device", {nm_utils.NM_DEVICE: {"Interface": "eno1"}})

    def connect(uid):
        watcher.added(f"/active/{uid}", {nm_utils.NM_ACTIVE: {"Uuid": uid}})
        watcher.properties_changed("/device", nm_utils.NM_DEVICE, {"ActiveConnection": f"/active/{uid}"})

    return SimpleNamespace(connect=connect, refuse=lambda: watcher.login_ended("eno1", refused=True),
                           accept=lambda: watcher.login_ended("eno1", refused=False))  # fmt: skip


@pytest.mark.parametrize("policy", [False, True])
def test_a_refused_certificate_ends_a_users_login_at_once(fake, both, logins, signals, caplog, policy):
    """wpa_supplicant has no message for it, only a signal (#153)."""
    owner = ALICE
    if policy:  # on such a cable, NetworkManager would wait for an address, too
        owner = POLICY_USERS
        both.apply(WIRED, owner, ttls(optional=True), connect=False)
    uid = both.profile_uuid(WIRED, owner)

    def refused():
        signals.connect(uid)
        signals.refuse()

    fake.live, fake.meanwhile, fake.supplicant_log = [REFUSED_BY_POLICY], refused, REFUSED_BY_POLICY
    with pytest.raises(AuthenticationFailed) as caught:
        both.connect(WIRED, owner)
    assert caught.value.values == {"interface": "eno1", "reason": nm_utils.NO_SUCCESS}
    assert fake.commands("connection", "down") == [["connection", "down", "uuid", uid]]
    assert both.status(WIRED, owner) == Status(State.FAILED, nm_utils.NO_SUCCESS, refused=True)
    assert "802.1X on eno1 with profile" in caplog.text
    signals.connect(uid)
    assert both.connect(WIRED, owner) is True
    assert both.status(WIRED, owner).state is State.CONNECTED


def test_a_refusal_that_is_told_in_both_ways_ends_a_users_login_once(fake, both, signals):
    def refused():
        signals.connect(both.profile_uuid(WIRED, ALICE))
        signals.refuse()

    fake.live, fake.meanwhile, fake.supplicant_log = [REFUSED], refused, REFUSED
    with pytest.raises(AuthenticationFailed) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values["reason"] == "the login was refused"
    assert len(fake.commands("connection", "down")) == 1


@pytest.mark.parametrize("who", ["the machine", "another profile", "somebody who was let in"])
def test_other_refusals_dont_end_a_login(fake, both, signals, who):
    owner = MACHINE if who == "the machine" else ALICE

    def refused():
        signals.connect(both.profile_uuid(WIRED, MACHINE if who == "another profile" else owner))
        if who == "somebody who was let in":  # the switch asks again before NetworkManager is done
            signals.accept()
        signals.refuse()

    fake.live, fake.live_ending, fake.meanwhile, fake.supplicant_log = [REFUSED_BY_POLICY], "success", refused, REFUSED_BY_POLICY
    if who == "the machine":  # to NetworkManager it works (#150)
        with pytest.raises(AuthenticationFailed):
            both.connect(WIRED, owner)
    else:
        assert both.connect(WIRED, owner) is True
    assert fake.commands("connection", "down") == []


def test_a_signal_that_comes_when_the_login_is_over_ends_nothing(fake, both, signals):
    signals.connect(both.profile_uuid(WIRED, ALICE))
    assert both.connect(WIRED, ALICE) is True
    signals.refuse()
    assert fake.commands("connection", "down") == []


# --- the machine's login after a refused one: the switch may ignore the PC (Q112, #153) ---


@pytest.fixture
def asked(both, monkeypatch):
    """The devices on which the network was asked again. It is quicker here than on a real PC."""
    devices = []
    monkeypatch.setattr(nm_utils, "ASK_AGAIN", 0.01)
    both._ask_again = devices.append
    return devices


def until(condition):
    end = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.001)


def test_the_network_is_asked_again_until_it_answers(fake, both, asked, caplog):
    counts = []

    def answers_late():
        until(lambda: len(asked) >= 3)
        fake.write(ANOTHER_DEVICE)
        count = len(asked)
        until(lambda: len(asked) > count)  # that was another network
        fake.write(REFUSED_BY_POLICY)
        time.sleep(0.1)  # until it has been read
        counts.append(len(asked))
        time.sleep(0.1)  # a RADIUS server may take its time
        counts.append(len(asked))

    fake.live, fake.live_ending, fake.meanwhile = [""], "success", answers_late
    with caplog.at_level(logging.INFO):
        assert both.connect(WIRED, MACHINE, after_refusal=True) is True
    assert counts[0] == counts[1] and set(asked) == {"eno1"}
    assert caplog.text.count("asked again") == 1
    assert fake.commands("connection", "down") == []
    assert both.status(WIRED, MACHINE).state is State.CONNECTED


def test_nothing_is_asked_when_the_login_is_over(fake, both, asked):
    """Also when it fails. Somebody else may be connecting by then."""
    fake.live, fake.live_ending, fake.meanwhile = [""], "timeout", lambda: until(lambda: asked)
    fake.fail_reason, fake.fail_error = "0 (No reason given)", NO_SECRETS
    with pytest.raises(AuthenticationFailed):
        both.connect(WIRED, MACHINE, after_refusal=True)
    count = len(asked)
    time.sleep(0.05)
    assert len(asked) == count


def test_a_network_that_answers_at_once_isnt_asked_again(fake, both, asked, monkeypatch):
    def answers():
        fake.write(REFUSED_BY_POLICY)
        time.sleep(0.5)

    monkeypatch.setattr(nm_utils, "ASK_AGAIN", 0.3)
    fake.live, fake.live_ending, fake.meanwhile = [""], "success", answers
    assert both.connect(WIRED, MACHINE, after_refusal=True) is True
    assert asked == []


@pytest.mark.parametrize("case", ["no refusal", "Wi-Fi", "no journal"])
def test_where_nobody_is_asked_again(fake, wifi_too, asked, monkeypatch, case):
    if case == "no journal":  # nothing would say when to stop
        wifi_too._supplicant_feed = lambda since: nullcontext(())
        monkeypatch.setattr(nm_utils, "ASK_AGAIN", 0.1)
    target = WIFI if case == "Wi-Fi" else WIRED  # an access point asks by itself when the PC joins it
    fake.live, fake.live_ending, fake.meanwhile = [""], "success", lambda: time.sleep(0.25)
    assert wifi_too.connect(target, MACHINE, after_refusal=case != "no refusal") is True
    assert asked == []


def test_the_machines_login_isnt_cut_short(fake, both):
    """Nothing better is there to go back to, so NetworkManager goes on trying."""

    def follow(since):
        raise AssertionError("pardus-connector follows the machine's login")

    both._supplicant_feed = follow
    fake.live, fake.live_ending = [REFUSED], "success"
    assert both.connect(WIRED, MACHINE) is True
    assert fake.commands("connection", "down") == []


def test_a_message_that_comes_when_the_login_is_over_ends_nothing(fake, both):
    """It must not take down the connection that is in use by then."""
    real = fake.follow

    @contextmanager
    def late(since):
        with real(since) as messages:
            feed = fake.feed
            yield messages
            for line in REFUSED.splitlines(keepends=True):
                feed.put(line)

    both._supplicant_feed = late
    assert both.connect(WIRED, ALICE) is True
    assert fake.commands("connection", "down") == []
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_login_that_ends_by_itself_while_we_end_it(fake, both):
    """nmcli says that it isn't active any more, and why it failed is found out as always."""

    def run(args, stdin=None):
        if args[:2] == ["connection", "down"]:
            fake.active.clear()
        return fake(args, stdin)

    both._run = run
    fake.live = [REFUSED]
    fake.fail_reason, fake.fail_error, fake.supplicant_log = "0 (No reason given)", NO_SECRETS, REFUSED
    with pytest.raises(AuthenticationFailed) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values["reason"] == "the login was refused"


def test_a_login_that_cant_be_ended_goes_on(fake, both):
    """Whatever comes of it then is the result, here a server that accepts the user after all."""
    attempts = []

    def run(args, stdin=None):
        if args[:2] == ["connection", "down"]:
            attempts.append(args)
            fake.reacted.set()
            return Result(1, "", "Error: timeout expired")
        return fake(args, stdin)

    both._run = run
    fake.live, fake.live_ending = [REFUSED], "success"
    assert both.connect(WIRED, ALICE) is True
    assert len(attempts) == 1
    assert both.status(WIRED, ALICE).state is State.CONNECTED


@pytest.mark.parametrize("broken", ["not installed", "ends at once"])
def test_without_the_journal_a_users_login_works_as_before(fake, both, monkeypatch, caplog, broken):
    class Ended:
        stdout = ()
        terminate = wait = lambda self: None

    def popen(*args, **kwargs):
        if broken == "not installed":
            raise FileNotFoundError("journalctl")
        return Ended()

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)
    both._supplicant_feed = supplicant.follow_supplicant_log
    assert both.connect(WIRED, ALICE) is True
    fake.fail_like_nm_1_52(REFUSED, 45)
    with pytest.raises(AuthenticationFailed):
        both.connect(WIRED, ALICE)
    assert ("can't follow wpa_supplicant's messages" in caplog.text) is (broken == "not installed")


def test_changing_the_machines_profile_without_connecting(fake, both):
    both.connect(WIRED, ALICE)
    connected = len(fake.commands("--wait"))
    assert both.apply(WIRED, MACHINE, ttls(identity="new@example.org"), connect=False) is True
    assert fake.profile(both.profile_uuid(WIRED, MACHINE))["802-1x.identity"] == "new@example.org"
    assert len(fake.commands("--wait")) == connected
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_users_failed_change_goes_back_to_settings_that_worked(fake, both):
    both.connect(WIRED, ALICE)
    before = dict(fake.profile(both.profile_uuid(WIRED, ALICE)))
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert fake.profile(both.profile_uuid(WIRED, ALICE)) == before
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_users_old_password_isnt_tried_again_if_it_didnt_work(fake, both):
    """She mistyped the new one, and the old one has expired."""
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    alice = both.profile_uuid(WIRED, ALICE)
    assert len([args for args in fake.commands("--wait") if alice in args]) == 1
    assert fake.profile(alice)["802-1x.password"] == PASSWORD


def test_disconnecting(fake, both):
    both.disconnect(WIRED, ALICE)  # not in use
    assert fake.commands("connection", "down") == []
    both.connect(WIRED, ALICE)
    both.disconnect(WIRED, ALICE)
    assert both.status(WIRED, ALICE).state is State.DISCONNECTED


def test_where_a_connection_can_be_made(fake, backend):
    assert backend.can_connect(WIRED) is True
    assert backend.can_connect(WIFI) is True
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Home")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    fake.activate("wlp2s0", "11111111-2222-3333-4444-555555555555")
    assert backend.can_connect(WIRED) is True  # a cable leads to one network
    assert backend.can_connect(WIFI) is False  # the user chose another one
    fake.devices["eno1"][1] = "unavailable"
    fake.devices["wlp2s0"][1:] = ["disconnected", ""]
    fake.ssids = ["Home"]
    assert backend.can_connect(WIRED) is False
    assert backend.can_connect(WIFI) is False


# --- nmcli ------------------------------------------------------------------------------------


def test_profile_uuid_is_stable_and_per_target_owner_and_machine(fake):
    one = NetworkManager(run=fake, machine_id="a" * 32)
    again = NetworkManager(run=fake, machine_id="a" * 32)
    other_machine = NetworkManager(run=fake, machine_id="b" * 32)
    assert one.profile_uuid(WIRED, MACHINE) == again.profile_uuid(WIRED, MACHINE)
    assert one.profile_uuid(WIRED, MACHINE) != one.profile_uuid(WIFI, MACHINE)
    assert one.profile_uuid(WIRED, MACHINE) != other_machine.profile_uuid(WIRED, MACHINE)
    owners = {one.profile_uuid(WIRED, owner) for owner in (MACHINE, ALICE, ANY_USER, Owner.for_user("bob"))}
    assert len(owners) == 4


def test_machine_id_is_read_from_the_system_file(fake, tmp_path, monkeypatch):
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("c" * 32 + "\n")
    monkeypatch.setattr(nm_module.utils, "MACHINE_ID_FILE", machine_id)
    from_file = NetworkManager(run=fake).profile_uuid(WIRED, MACHINE)
    assert from_file == NetworkManager(run=fake, machine_id="c" * 32).profile_uuid(WIRED, MACHINE)


def test_nmcli_runs_without_a_shell_in_the_c_utf8_locale(monkeypatch):
    seen = {}
    monkeypatch.setenv("LANGUAGE", "tr")

    def fake_run(command, **kwargs):
        seen.update(command=command, **kwargs)
        return subprocess.CompletedProcess(command, 0, b"out", b"")

    monkeypatch.setattr(supplicant.subprocess, "run", fake_run)
    result = nm_module.run_nmcli(["--terse", "device"], "input")

    assert seen["command"] == ["nmcli", "--terse", "device"]
    assert seen.get("shell", False) is False
    assert seen["env"]["LC_ALL"] == "C.UTF-8"  # in plain "C", nmcli prints "?" for every non-ASCII character
    assert "LANGUAGE" not in seen["env"]
    assert seen["input"] == b"input"
    assert result == Result(0, "out", "")


def test_the_supplicant_log_is_read_from_the_journal(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, REFUSED.encode() if "--unit" in command else b"", b"")

    monkeypatch.setattr(supplicant.subprocess, "run", fake_run)
    assert supplicant.read_supplicant_log(1797834000.25, 1797834075.5) == REFUSED
    assert commands[0] == ["journalctl", "--sync"]
    assert commands[1][0] == "journalctl"
    assert commands[1][-6:-2] == ["--unit", "wpa_supplicant", "--since", "@1797834000.250000"]
    assert commands[1][-2:] == ["--until", "@1797834075.600000"]  # its last messages may take a moment to get there


def test_the_supplicant_log_is_followed_until_the_login_is_over(monkeypatch):
    """With a stand-in for journalctl that goes on for ever."""
    commands, processes, real = [], [], REAL_POPEN

    def popen(command, **kwargs):
        commands.append(command)
        script = "printf 'eno1: CTRL-EVENT-EAP-STARTED x\\neno1: \\377\\neno1: CTRL-EVENT-EAP-FAILURE x\\n'; exec sleep 60"
        processes.append(real(["sh", "-c", script], **kwargs))
        return processes[-1]

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)
    with supplicant.follow_supplicant_log(1797834000.25) as messages:
        assert supplicant.refusal(messages, "eno1") == "the login was refused"
        assert processes[0].poll() is None
    assert processes[0].returncode is not None
    assert list(messages) == []
    assert commands[0][0] == "journalctl"
    assert commands[0][-6:] == ["--unit", "wpa_supplicant", "--since", "@1797834000.250000", "--no-tail", "--follow"]


@pytest.mark.parametrize(
    ("line", "fields"),
    [
        ("eno1:ethernet:connected:pardus-connector-eno1", ["eno1", "ethernet", "connected", "pardus-connector-eno1"]),
        ("uuid:/etc/NetworkManager/system-connections/a\\:b.nmconnection", ["uuid", "/etc/NetworkManager/system-connections/a:b.nmconnection"]),
        ("back\\\\slash:x", ["back\\slash", "x"]),
    ],
)  # fmt: skip
def test_terse_lines_are_split_on_unescaped_colons(line, fields):
    assert nm_module._split(line) == fields


def test_only_a_refusal_of_this_machine_counts_for_its_certificate():
    from pardus_connector.backends.supplicant import refuses_us

    assert refuses_us("the login was refused") is True
    assert refuses_us("the server's certificate was not accepted (Domain mismatch)") is False
    assert refuses_us(None) is False and refuses_us("") is False


def test_the_backend_asks_the_helper(fake):
    backend = NetworkManager(run=fake, machine_id=MACHINE_ID, private_files=lambda: True)
    assert backend.checks_private_files() is True


# --- files that were moved (#100) ---------------------------------------------------------------


def test_moved_files_are_found_without_reconnecting(fake, backend, backup_dir):
    backend.apply(WIFI, MACHINE, tls())
    uid = backend.profile_uuid(WIFI, MACHINE)
    fake.calls.clear()
    moved = {Path("/var/lib/pardus-connector"): Path("/srv/new"), Path("/etc/pardus"): Path("/srv/wrong")}

    assert backend.move_files(WIFI, MACHINE, moved) is True
    changed = fake.commands("connection", "modify")
    assert changed == [
        ["connection", "modify", "uuid", uid, "802-1x.client-cert", "/srv/new/cert.pem", "802-1x.private-key", "/srv/new/key.pem"]
    ]  # and not the CA certificate, whose directory only starts with the same letters
    assert not fake.commands("--wait") and not fake.commands("connection", "down")
    assert len(list(backup_dir.iterdir())) == 1
    assert backend.move_files(WIFI, MACHINE, moved) is False
    assert len(list(backup_dir.iterdir())) == 1


def test_a_profile_without_a_connection_has_no_files_to_move(fake, backend):
    assert backend.move_files(WIFI, MACHINE, {Path("/var/lib/pardus-connector"): Path("/srv/new")}) is False
    assert not fake.commands("connection", "modify")


# --- running commands ----------------------------------------------------------------------------------


def test_output_with_half_a_character_is_no_error(monkeypatch):
    """nmcli's editor cuts a long password anywhere when it echoes it (seen in the lab, #108)."""
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    result = run_command([sys.executable, "-c", r"import sys; sys.stdout.buffer.write(b'\x9b x\r\nError: \xc5\x9f\n')"])
    assert (result.returncode, result.stdout) == (0, "\ufffd x\nError: ş\n")


def test_input_and_output_are_utf_8(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    result = run_command([sys.executable, "-c", "import sys; b = sys.stdin.buffer.read(); sys.stderr.buffer.write(b)"], "ş漢\n")
    assert (result.stdout, result.stderr) == ("", "ş漢\n")
    assert run_command([sys.executable, "-c", "pass"]).stdout == ""


# --- the login to the PC (#113) -------------------------------------------------------------------


@pytest.mark.parametrize("password", ["logins-s3cret", " şifre with spaces ", "tab\there"])
def test_a_login_is_stored_for_that_person_alone_and_never_backed_up(fake, backend, backup_dir, password):
    assert backend.stored_login(WIRED, ANY_USER) is None
    settings = ttls(identity="alice@example.org", password=password, person="alice")
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is True
    assert fake.profile(backend.profile_uuid(WIRED, ANY_USER))["connection.permissions"] == "user:alice"  # Q88
    assert backend.stored_login(WIRED, ANY_USER) == Login("alice", "alice@example.org", password)
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is False

    assert backend.apply(WIRED, ANY_USER, ttls(password="another", person="alice"), connect=False) is True
    assert backend.remove(WIRED, ANY_USER, back_up=False) is True
    assert backend.stored_login(WIRED, ANY_USER) is None
    assert not backup_dir.exists()
    assert password not in " ".join(fake.all_arguments())


@pytest.mark.parametrize("owner", [ANY_USER, ALICE, Owner(Scope.USER, policy=True)])
def test_a_login_never_reaches_the_disk(fake, backend, backup_dir, owner):
    """#156: a shutdown stops NetworkManager before the daemon can delete anything, and a power cut stops everything."""
    fake.add_foreign_profile("5b0e", "Office", device="eno1", ipv4_method="manual", ipv4_addresses="192.0.2.7/24")
    uid = backend.profile_uuid(WIRED, owner)
    for password in ("the-first", "the-second", " third\t"):  # the last one is stored as bytes
        backend.apply(WIRED, owner, ttls(identity="alice@example.org", password=password, person="alice"), connect=False)
        assert backend.stored_login(WIRED, owner).password == password
    fake.profile(uid)["connection.id"] = "an old name"
    fake.profile(uid)["connection.autoconnect"] = "yes"
    backend.set_aside(WIRED, owner, True)
    backend.apply(WIRED, owner, ttls(identity="alice@example.org", password="the-fourth", person="alice"))
    fake.fail_like_nm_1_52(REFUSED)
    with pytest.raises(AuthenticationFailed):  # so the settings from before come back
        backend.apply(WIRED, owner, ttls(identity="alice@example.com", password="the-fifth", person="alice"))
    assert backend.stored_login(WIRED, owner) == Login("alice", "alice@example.org", "the-fourth")
    assert fake.profiles[uid]["file"].is_relative_to("/run")
    assert backend.remove(WIRED, owner) is True
    assert fake.written == [] and list(fake.directory.iterdir()) == [] and not backup_dir.exists()


def test_only_a_login_is_kept_in_memory(fake, backend):
    """The machine's password and the one somebody entered for their profile are needed after a restart of the PC."""
    for owner in (MACHINE, ALICE):
        backend.apply(WIRED, owner, ttls(), connect=False)
        backend.apply(WIRED, owner, ttls(password=NEW_PASSWORD), connect=False)
        assert NEW_PASSWORD in fake.profiles[backend.profile_uuid(WIRED, owner)]["file"].read_text()


def test_a_profile_that_gets_the_domain_login_doesnt_keep_its_old_file(fake, backend, tmp_path, monkeypatch):
    """The login would be written into the connection that is on the disk."""
    monkeypatch.setattr(utils, "PROFILE_DIR", tmp_path / "profiles")
    monkeypatch.setattr(utils, "FILES_DIR", tmp_path / "files")
    profiles = Profiles(backend, {UserPassword.name: UserPassword, DomainLoginSSO.name: DomainLoginSSO})
    settings = {"identity": "alice@example.org", "password": PASSWORD, "check_server": False}
    password = Profile(name="cable", target=WIRED, scope=Scope.USER, user="alice", connector=UserPassword.name, settings=settings)
    profiles.save(password, connect=False)
    uid = backend.profile_uuid(WIRED, ALICE)
    assert fake.profiles[uid]["file"].exists()
    domain_login = dataclasses.replace(password, connector="domain-login", settings={"check_server": False, "domain": "example.org"})
    profiles.save(domain_login, connect=False)
    assert uid not in fake.profiles and list(fake.directory.iterdir()) == []
    fake.written.clear()
    profiles.apply("cable", login=Login("alice", "alice@example.org", "the-login"), connect=False)
    assert profiles.stored_login(domain_login).password == "the-login"
    assert fake.written == [] and list(fake.directory.iterdir()) == []


def test_a_login_that_an_earlier_version_wrote_to_the_disk(fake, backend):
    """Somebody is logged in while the package is upgraded. Their connection goes on as it is, and is deleted at the logout."""
    backend.apply(WIRED, ANY_USER, ttls(identity="alice@example.org", person="alice"), connect=False)
    uid = backend.profile_uuid(WIRED, ANY_USER)
    fake._save(uid)
    backend.apply(WIRED, ANY_USER, ttls(identity="alice@example.org", password=NEW_PASSWORD, person="alice"), connect=False)
    assert backend.stored_login(WIRED, ANY_USER).password == NEW_PASSWORD
    assert backend.remove(WIRED, ANY_USER, back_up=False) is True
    assert list(fake.directory.iterdir()) == []


def test_a_named_users_login_is_stored_for_the_account_that_logged_in(fake, backend):
    backend.apply(WIRED, ALICE, ttls(person="alice@example.org"), connect=False)
    assert fake.profile(backend.profile_uuid(WIRED, ALICE))["connection.permissions"] == "user:alice@example.org"


def test_a_login_with_a_certificate_is_stored_for_that_person_alone(fake, backend, backup_dir, pki):
    """#116: its files stay where they are, and no copy of the connection is kept."""
    key = pki.key()
    certificate, private = pki.cert_file(pki.certificate(key)), pki.key_file(key)
    settings = EapSettings(
        method=EapMethod.TLS, identity="alice@example.org", client_cert=certificate, private_key=private,
        check_server=False, person="alice",
    )  # fmt: skip
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is True
    assert fake.profile(backend.profile_uuid(WIRED, ANY_USER))["connection.permissions"] == "user:alice"
    login = Login("alice", "alice@example.org", client_cert=certificate, private_key=private)
    assert backend.stored_login(WIRED, ANY_USER) == login
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is False
    assert backend.apply(WIRED, ANY_USER, ttls(password="the-password", person="alice"), connect=False) is True
    assert backend.stored_login(WIRED, ANY_USER).client_cert is None and not backup_dir.exists()


# --- a Group Policy's profile (#129) ------------------------------------------------------------------

POLICY, POLICY_USERS = Owner(Scope.MACHINE, policy=True), Owner(Scope.USER, policy=True)
OTHER = "c06cdc02-49c1-3f48-86cc-6eca72bd5310"


def test_a_policys_profile_is_another_one(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, POLICY, ttls(identity="pc1", optional=True))
    mine, policys = (fake.profile(backend.profile_uuid(WIRED, owner)) for owner in (MACHINE, POLICY))
    assert policys["connection.id"] == "pardus-connector-eno1 (pc1, group policy)"
    assert backend.profile_name(WIFI, POLICY_USERS) == "Corp (users, group policy)"
    assert (mine["802-1x.identity"], policys["802-1x.identity"]) == ("alice@example.org", "pc1")
    assert (policys["802-1x.optional"], policys["802-1x.auth-timeout"]) == ("yes", "15")
    assert "802-1x.optional" not in mine and mine["802-1x.auth-timeout"] == "2147483647"


def test_a_policy_names_no_user():
    with pytest.raises(ValueError):
        Owner(Scope.USER, "alice", policy=True)
    assert [str(owner) for owner in (MACHINE, POLICY, ALICE, POLICY_USERS)] == ["machine", "machine+policy", "user:alice", "user:*+policy"]


def test_an_enforced_policy_needs_a_login(fake, backend):
    backend.apply(WIRED, POLICY, ttls())
    props = fake.profile(backend.profile_uuid(WIRED, POLICY))
    assert (props["802-1x.optional"], props["802-1x.auth-timeout"]) == ("no", "2147483647")


def test_wifi_never_works_without_a_login(fake, backend):
    backend.apply(WIFI, POLICY, tls())
    assert "802-1x.optional" not in fake.profile(backend.profile_uuid(WIFI, POLICY))


@pytest.mark.parametrize(("owner", "autoconnect"), [(MACHINE, "yes"), (ALICE, "no")])
def test_a_profile_is_set_aside_and_used_again(fake, backend, backup_dir, owner, autoconnect):
    backend.apply(WIRED, owner, ttls())
    uid = backend.profile_uuid(WIRED, owner)
    assert backend.status(WIRED, owner).state is State.CONNECTED

    assert backend.set_aside(WIRED, owner, True)
    assert fake.profile(uid)["connection.autoconnect"] == "no"
    assert fake.active == {}
    assert backup_dir.exists() is (owner == MACHINE)  # nothing in the file changed for the other
    calls = len(fake.calls)
    assert not backend.set_aside(WIRED, owner, True)
    assert not [args for args, _ in fake.calls[calls:] if args[0] == "connection"]

    assert backend.set_aside(WIRED, owner, False) is (owner == MACHINE)
    assert fake.profile(uid)["connection.autoconnect"] == autoconnect


@pytest.mark.parametrize(
    ("target", "owner", "limit"),
    [(WIRED, MACHINE, "2147483647"), (WIRED, ALICE, "45"), (WIFI, MACHINE, "75"), (WIFI, ALICE, "45")],
)
def test_only_the_pcs_login_on_a_cable_has_no_time_limit(fake, backend, target, owner, limit):
    """After one, NetworkManager takes a connection without 802.1X and stays on it (#129)."""
    backend.apply(target, owner, ttls())
    assert fake.profile(backend.profile_uuid(target, owner))["802-1x.auth-timeout"] == limit


def test_a_profile_from_an_earlier_version_loses_its_time_limit(fake, backend, backup_dir, caplog):
    """When the daemon starts, and without connecting again."""
    backend.apply(WIRED, MACHINE, ttls())
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    props["802-1x.auth-timeout"] = "75"
    calls = len(fake.calls)
    with caplog.at_level(logging.INFO):
        assert backend.set_aside(WIRED, MACHINE, False)
    assert props["802-1x.auth-timeout"] == "2147483647"
    assert [args for args, _ in fake.calls[calls:] if args[0] == "connection"] == [
        ["connection", "modify", "uuid", backend.profile_uuid(WIRED, MACHINE), "802-1x.auth-timeout", "2147483647"]
    ]
    assert "has another time limit" in caplog.text and "can be used again" not in caplog.text
    assert backup_dir.exists()
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED
    assert not backend.set_aside(WIRED, MACHINE, False)


@pytest.mark.parametrize(("target", "owner"), [(WIRED, POLICY), (WIRED, ALICE), (WIFI, MACHINE)])
def test_the_other_profiles_keep_theirs(fake, backend, target, owner):
    backend.apply(target, owner, tls(optional=owner.policy))
    limit = fake.profile(backend.profile_uuid(target, owner))["802-1x.auth-timeout"]
    assert not backend.set_aside(target, owner, False)
    assert fake.profile(backend.profile_uuid(target, owner))["802-1x.auth-timeout"] == limit != "2147483647"


def test_nobody_answers_and_the_login_goes_on(fake, backend):
    fake.wait_like_nm_1_52(NO_ANSWER)
    with pytest.raises(AuthenticationTimeout) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "seconds": 75}
    assert backend.status(WIRED, MACHINE).state is State.CONNECTING


@pytest.mark.parametrize(
    ("log", "reason"), [(REFUSED, "the login was refused"), (REFUSED_BY_POLICY, supplicant.utils.NO_SUCCESS)]
)
def test_a_refused_login_goes_on_and_the_previous_settings_come_back(fake, backend, log, reason):
    backend.apply(WIRED, MACHINE, ttls())
    before = dict(fake.profile(backend.profile_uuid(WIRED, MACHINE)))
    fake.wait_like_nm_1_52(log)
    with pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert raised.value.values == {"interface": "eno1", "reason": reason}
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE)) == before
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_a_login_that_worked_but_no_address_came(fake, backend):
    """That isn't the login's fault, although nmcli says the same."""
    fake.wait_like_nm_1_52(REFUSED, "70 (connecting (getting IP configuration))")
    with pytest.raises(CommandFailed, match="Timeout expired"):
        backend.apply(WIRED, MACHINE, ttls())


def test_nothing_to_set_aside(backend):
    assert not backend.set_aside(WIRED, MACHINE, True)


def test_new_settings_for_a_profile_that_is_set_aside(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.set_aside(WIRED, MACHINE, True)
    assert backend.apply(WIRED, MACHINE, ttls(identity="new"), connect=False, aside=True)
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert (props["802-1x.identity"], props["connection.autoconnect"]) == ("new", "no")
    assert not backend.apply(WIRED, MACHINE, ttls(identity="new"), connect=False, aside=True)


def test_the_cable_sockets(fake, backend, monkeypatch, tmp_path):
    """Those of the PC, also with the cable out, but not virtual ones, nor those that belong to something bigger."""
    monkeypatch.setattr(nm_module.Checker, "is_real_interface", staticmethod(lambda name: name != "veth0"))
    fake.devices |= {
        "enx1": ["ethernet", "unavailable", ""], "veth0": ["ethernet", "connected", "x"],
        "eno2": ["ethernet", "unmanaged", ""], "eno3": ["ethernet", "disconnected", ""],
    }  # fmt: skip
    fake.add_foreign_profile(OTHER, "bridge port", device="eno3", part_of="bridge")
    assert backend.cables() == {
        Target.wired("eno1"): True, Target.wired("enx1"): True, Target.wired("eno3"): False, Target.wired("veth0"): False,
    }  # fmt: skip


def test_a_real_interface(monkeypatch, tmp_path):
    from pardus_connector.backends import utils as backend_utils

    virtual = tmp_path / "devices" / "virtual"
    for path in (virtual / "net" / "veth0", tmp_path / "devices" / "pci" / "net" / "eno1"):
        path.mkdir(parents=True)
    interfaces = tmp_path / "net"
    interfaces.mkdir()
    (interfaces / "veth0").symlink_to(virtual / "net" / "veth0")
    (interfaces / "eno1").symlink_to(tmp_path / "devices" / "pci" / "net" / "eno1")
    monkeypatch.setattr(backend_utils, "INTERFACES_DIR", interfaces)
    monkeypatch.setattr(backend_utils, "VIRTUAL_DEVICES_DIR", virtual)
    assert [backend_utils.Checker.is_real_interface(name) for name in ("eno1", "veth0", "gone", "../eno1")] == [True, False, False, False]


FIXED = {"ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24", "ipv4.gateway": "10.0.0.1", "ipv6.method": "ignore"}


def test_a_policys_profile_takes_over_a_fixed_address(fake, backend):
    fake.add_foreign_profile(OTHER, "Kablolu", device="eno1")
    fake.profile(OTHER).update(FIXED)
    fake.activate("eno1", OTHER)
    backend.apply(WIRED, POLICY, ttls())
    assert FIXED.items() <= fake.profile(backend.profile_uuid(WIRED, POLICY)).items()
    calls = len(fake.calls)
    fake.profile(OTHER)["ipv4.addresses"] = "10.0.0.9/24"  # only once: afterwards it is changed in the policy's own
    backend.apply(WIRED, POLICY, ttls(identity="new"))
    assert not [args for args, _ in fake.calls[calls:] if "ipv4.addresses" in args]


def test_the_address_of_the_connection_that_was_used_last(fake, backend):
    for number, (device, time, part_of) in enumerate([("eno1", 5, ""), ("eno1", 900, ""), ("eno1", 999, "bridge"), ("eno2", 990, "")]):
        uid = f"{OTHER[:-1]}{number}"
        fake.add_foreign_profile(uid, "x", device=device, part_of=part_of)
        fake.profile(uid).update({"ipv4.method": "manual", "ipv4.addresses": f"10.0.0.{number}/24", "connection.timestamp": str(time)})
    backend.apply(WIRED, POLICY, ttls(), connect=False)
    assert fake.profile(backend.profile_uuid(WIRED, POLICY))["ipv4.addresses"] == "10.0.0.1/24"


def test_without_its_address_there_is_no_new_connection(fake, backend):
    fake.add_foreign_profile(OTHER, "Kablolu", device="eno1")
    fake.profile(OTHER).update(FIXED)
    fake.activate("eno1", OTHER)
    fake.fail_change = "ipv4.addresses"
    with pytest.raises(CommandFailed):
        backend.apply(WIRED, POLICY, ttls())
    assert list(fake.profiles) == [OTHER] and fake.active == {"eno1": OTHER}


def test_somebodys_own_profile_doesnt_take_over_an_address(fake, backend):
    """It never did, so that nobody is surprised (1.7)."""
    fake.add_foreign_profile(OTHER, "Kablolu", device="eno1")
    fake.profile(OTHER).update(FIXED)
    backend.apply(WIRED, MACHINE, ttls())
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["ipv4.method"] == "auto"


@pytest.mark.parametrize(("logged_in", "reason"), [(True, ""), (False, NO_LOGIN), (None, "")])
def test_a_cable_that_works_without_a_login_says_so(fake, backend, logged_in, reason):
    fake.logged_in = {"eno1": logged_in}
    backend._logged_in = fake.logged_in.get
    backend.apply(WIRED, POLICY, ttls(optional=True))
    status = backend.status(WIRED, POLICY)
    assert status == Status(State.CONNECTED, reason)
    assert (status.has_used_login, status.is_logged_in, status.is_wrong) == (not reason, not reason, False)


@pytest.mark.parametrize("text", [REFUSED, REFUSED_BY_POLICY])
def test_a_refusal_on_a_cable_that_works_all_the_same(fake, backend, logins, caplog, text):
    fake.supplicant_log = text
    backend._logged_in = {"eno1": False}.get
    backend.apply(WIRED, POLICY, ttls(optional=True))
    status = backend.status(WIRED, POLICY)
    assert status == Status(State.CONNECTED, LOGIN_REFUSED, refused=True)
    assert (status.has_used_login, status.is_logged_in, status.is_wrong) == (False, False, True)
    backend._logged_in = {"eno1": True}.get  # so says wpa_supplicant after a minute of silence (#150)
    assert backend.status(WIRED, POLICY) == status


def test_a_refusal_where_the_port_stays_shut(fake, backend):
    """NetworkManager only notices that there is no address, and the RADIUS policy's refusal is no event (Q80)."""
    fake.up_results, fake.supplicant_log = [4], REFUSED_BY_POLICY
    fake.fail_reason = "5 (IP configuration could not be reserved)"
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, POLICY, ttls(optional=True))
    fake.up_results, fake.supplicant_log = [4], ""
    with pytest.raises(CommandFailed):
        backend.connect(WIRED, POLICY)
