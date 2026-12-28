"""Tests for how a failed login is noticed (Q58), with the signals NetworkManager 1.52 sent on Pardus 25."""

from types import SimpleNamespace

import pytest

from pardus_connector.backends import logins as logins_module
from pardus_connector.backends import supplicant, utils
from pardus_connector.backends.logins import Logins, LoginWatcher

NM = "org.freedesktop.NetworkManager"
DEVICE = f"{NM}.Device"
ACTIVE = f"{NM}.Connection.Active"
ENO1 = "/org/freedesktop/NetworkManager/Devices/2"
OURS = "4b215f7f-5041-561c-9faf-f2c0b004f83f"
DEFAULT = "c06cdc02-49c1-3f48-86cc-6eca72bd5310"  # Pardus's own cable profile

REFUSED = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
NO_ANSWER = "eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed\n"
WRONG_SERVER = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-TLS-CERT-ERROR reason=10 depth=0 subject='/CN=radius.example.org' err='Domain mismatch'
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# What wpa_supplicant 2.10 logged on Pardus 25 when a RADIUS policy refused the certificate after the TLS handshake (#73).
# It says nothing about the refusal. After a minute, the switch asks again.
HANDSHAKE = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=13
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 13 (TLS) selected
eno1: CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/CN=Example Issuing CA' hash=6cc03cfb955901d8
eno1: CTRL-EVENT-EAP-PEER-CERT depth=0 subject='' hash=291bd089e23859ff
eno1: CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius.example.org
"""
REFUSED_BY_POLICY = "eno1: Associated with 01:80:c2:00:00:03\n" + HANDSHAKE + HANDSHAKE
ACCEPTED = HANDSHAKE + "eno1: CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully\n"
ASKED_AGAIN = "eno1: CTRL-EVENT-EAP-STARTED EAP authentication started\n"
# The RADIUS server is down: the switch only asks who is there, again and again.
SERVER_DOWN = "eno1: Associated with 01:80:c2:00:00:03\n" + ASKED_AGAIN * 4
NEVER = lambda seconds, work: None  # noqa: E731


class NetworkManager:
    """Sends a watcher what NetworkManager sends."""

    def __init__(self, watcher, clock):
        self.watcher, self.clock, self.number = watcher, clock, 0
        watcher.added(ENO1, {DEVICE: {"Interface": "eno1"}})

    def active(self, uid):
        self.number += 1
        path = f"/org/freedesktop/NetworkManager/ActiveConnection/{self.number}"
        self.watcher.added(path, {ACTIVE: {"Id": "x", "Uuid": uid, "State": 1}})
        return path

    def connect(self, uid):
        """Start connecting, as far as 802.1X."""
        self.watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": self.active(uid)})
        for new, old in ((40, 30), (50, 40), (60, 50), (40, 60), (50, 40)):
            self.watcher.state_changed(ENO1, new, old, 0)

    def succeed(self):
        for new, old in ((70, 50), (80, 70), (90, 80), (100, 90)):
            self.watcher.state_changed(ENO1, new, old, 0)

    def fail(self, seconds=75, reason=7):
        self.clock.now += seconds
        self.watcher.state_changed(ENO1, 60, 50, 0)
        self.watcher.state_changed(ENO1, 120, 60, reason)
        self.watcher.removed(f"/org/freedesktop/NetworkManager/ActiveConnection/{self.number}", [ACTIVE])
        self.watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": "/"})
        self.watcher.state_changed(ENO1, 30, 120, 0)  # at once, and without the reason (#29)


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=1797834000.0)
    monkeypatch.setattr(logins_module, "time", SimpleNamespace(time=lambda: clock.now, monotonic=lambda: clock.now))
    return clock


@pytest.fixture
def logins():
    return Logins()


@pytest.fixture
def journal():
    return SimpleNamespace(text="", since=None, until=None, logged_in=True)


@pytest.fixture
def watcher(logins, clock, journal):
    def read(since, until):
        journal.since, journal.until = since, until
        return journal.text

    return LoginWatcher(logins, supplicant_log=read, in_background=lambda work: work(), logged_in=lambda _: journal.logged_in, later=NEVER)


@pytest.fixture
def nm(watcher, clock):
    return NetworkManager(watcher, clock)


def test_no_answer(nm, logins, journal, clock):
    started = clock.now
    journal.text = NO_ANSWER
    nm.connect(OURS)
    assert logins.failure(OURS) is None
    nm.fail()
    assert logins.failure(OURS) == f"no answer within {utils.AUTH_TIMEOUT} seconds"
    assert (journal.since, journal.until) == (started, started + 75)  # only this login's messages count


def test_a_timer_that_ends_slightly_early_is_no_answer_too(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=74.8)
    assert logins.failure(OURS) == f"no answer within {utils.AUTH_TIMEOUT} seconds"


@pytest.mark.parametrize(
    ("text", "reason", "refused"),
    [
        (REFUSED, "the login was refused", True),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)", False),  # not of this machine
        (REFUSED.replace("eno1", "eno2"), f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # another cable's
        (REFUSED_BY_POLICY, utils.NO_SUCCESS, True),
        (REFUSED_BY_POLICY + ASKED_AGAIN, utils.NO_SUCCESS, True),
        (REFUSED_BY_POLICY.replace("eno1", "eno2"), f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
        (SERVER_DOWN, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
        (ACCEPTED + ASKED_AGAIN, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # it worked, and then nobody answered
        (ACCEPTED + HANDSHAKE, utils.NO_SUCCESS, True),  # it worked, until the switch asked again
        (HANDSHAKE + ACCEPTED, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # the switch started anew halfway
        # The server's name is only checked after its certificate is announced. No failure came of it here.
        (HANDSHAKE + WRONG_SERVER.splitlines()[1], f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
    ],
)
def test_a_refusal(nm, logins, journal, text, reason, refused):
    journal.text = text
    nm.connect(OURS)
    nm.fail()
    assert logins.failure(OURS) == reason
    assert logins.refused(OURS) is refused


def test_a_refusal_wakes_the_daemon_again_once_it_is_known(logins, clock, journal):
    woken = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: journal.text, in_background=lambda work: work(),
                           changed=lambda: woken.append(logins.refused(OURS)))  # fmt: skip
    nm = NetworkManager(watcher, clock)
    journal.text = REFUSED
    nm.connect(OURS)
    woken.clear()
    nm.fail()
    assert True in woken  # after the reason was read from the journal (#73)


def test_a_wrong_stored_secret_fails_at_once(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=0.3)
    assert logins.failure(OURS) == "Secrets were required, but not provided"


def test_the_supplicants_own_failures(nm, logins):
    nm.connect(OURS)
    nm.fail(reason=11)
    assert logins.failure(OURS) == "802.1X supplicant took too long to authenticate"


def test_a_login_that_works_clears_the_failure(nm, logins):
    nm.connect(OURS)
    nm.fail()
    nm.connect(OURS)
    assert logins.failure(OURS) is not None  # not yet
    nm.watcher.state_changed(ENO1, 70, 50, 0)  # 802.1X is done; only the address is missing
    assert logins.failure(OURS) is None


def test_the_profile_that_takes_over_doesnt_clear_it(nm, logins):
    """Pardus's default cable profile connects by itself after a failure (#29)."""
    nm.connect(OURS)
    nm.fail()
    nm.connect(DEFAULT)
    nm.succeed()
    assert logins.failure(OURS) is not None
    assert logins.failure(DEFAULT) is None


@pytest.mark.parametrize("reason", [40, 39, 5])  # the cable was pulled, the user disconnected, no address
def test_other_ends_of_a_connection_are_no_failed_login(nm, logins, reason):
    nm.connect(OURS)
    nm.watcher.state_changed(ENO1, 20 if reason == 40 else 120, 50, reason)
    assert logins.failure(OURS) is None


def test_a_failure_long_after_the_login_worked(nm, logins, journal):
    """The switch asks again after an hour, and the password has expired."""
    nm.connect(OURS)
    nm.succeed()
    nm.clock.now += 3600
    journal.text = REFUSED
    nm.watcher.state_changed(ENO1, 60, 100, 8)
    nm.watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) == "the login was refused"


def test_a_login_that_was_already_running_when_the_daemon_started(watcher, logins, journal, clock):
    active = "/org/freedesktop/NetworkManager/ActiveConnection/1"
    watcher.snapshot({
        ENO1: {DEVICE: {"Interface": "eno1", "ActiveConnection": active}},
        active: {ACTIVE: {"Uuid": OURS}},
    })  # fmt: skip
    journal.text = REFUSED
    watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) == "the login was refused"
    assert journal.since == clock.now - utils.AUTH_TIMEOUT


def test_a_new_network_manager_forgets_the_old_objects_but_not_the_results(nm, logins):
    nm.connect(OURS)
    nm.fail()
    nm.connect(DEFAULT)
    nm.watcher.reset()
    nm.watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) is not None
    assert logins.failure(DEFAULT) is None


def test_a_reason_that_comes_late_doesnt_replace_a_newer_result(logins, clock):
    """Reading the journal takes a moment. A login may work meanwhile."""
    later = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: REFUSED, in_background=later.append, logged_in=lambda _: True, later=NEVER)
    nm = NetworkManager(watcher, clock)
    nm.connect(OURS)
    nm.fail()
    assert logins.failure(OURS) == ""  # failed, but why isn't known yet
    nm.connect(OURS)
    nm.succeed()
    for work in later:
        work()
    assert logins.failure(OURS) is None


def test_a_failure_is_logged_without_any_secret(nm, journal, caplog):
    journal.text = REFUSED
    nm.connect(OURS)
    nm.fail()
    assert f"802.1X on eno1 with profile {OURS} failed: the login was refused" in caplog.text


def test_unknown_objects_are_ignored(watcher, logins):
    watcher.state_changed("/unknown", 120, 60, 7)
    watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": "/unknown"})
    watcher.state_changed(ENO1, 120, 60, 7)
    watcher.removed("/unknown", [DEVICE, ACTIVE])
    watcher.properties_changed("/x", ACTIVE, {"Uuid": ""})
    assert logins.failure("") is None


def test_whoever_waits_for_a_change_is_told(logins, clock):
    """Only when a device comes to rest, looks for networks, or NetworkManager starts (#41)."""
    changes = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: "", in_background=lambda work: work(), changed=lambda: changes.append(1), logged_in=lambda _: True, later=NEVER)
    nm = NetworkManager(watcher, clock)
    nm.connect(OURS)
    assert changes == []
    nm.succeed()
    assert len(changes) == 1
    watcher.state_changed(ENO1, 20, 100, 40)  # the cable is pulled, also from a connection that isn't followed
    watcher.properties_changed("/x", f"{DEVICE}.Wireless", {"LastScan": 5})
    watcher.properties_changed("/x", f"{DEVICE}.Wireless", {"Bitrate": 5})
    watcher.snapshot({})
    assert len(changes) == 4


def test_a_users_shorter_timeout_is_no_answer_too(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=45)
    assert logins.failure(OURS) == "no answer within 45 seconds"


def test_a_refusal_that_networkmanager_doesnt_notice(nm, logins):
    """The switch asks a connected PC to log in again (#108)."""
    woken = []
    nm.watcher._changed = lambda: woken.append(True)
    nm.connect(OURS)
    nm.succeed()
    woken.clear()
    nm.watcher.login_ended("wlan0", refused=True)  # another device
    assert not logins.refused_again(OURS) and woken == []
    nm.watcher.login_ended("eno1", refused=True)
    assert logins.refused_again(OURS) and woken == [True]
    assert logins.failure(OURS) is None  # NetworkManager still says "connected"
    nm.watcher.login_ended("eno1", refused=False)
    assert not logins.refused_again(OURS)


def test_a_new_connection_ends_such_a_refusal(nm, logins):
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    nm.connect(OURS)
    assert not logins.refused_again(OURS) and logins.kept_out(OURS) is None  # nobody has refused this one yet
    nm.watcher.login_ended("eno1", refused=False)
    nm.succeed()
    assert not logins.refused_again(OURS) and logins.failure(OURS) is None


# --- a refusal that wpa_supplicant takes for a success (#150) -------------------------------------------------


def refuse_unnoticed(nm, journal, text=HANDSHAKE):
    """The network refuses the certificate after the handshake, and the switch then says nothing for a minute."""
    journal.text = text
    nm.watcher.login_ended("eno1", refused=True)
    nm.clock.now += 60
    journal.text += "eno1: CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully\n"
    nm.watcher.state_changed(ENO1, 70, 50, 0)


def test_a_port_that_is_open_for_everyone(nm, logins, journal, caplog):
    nm.connect(OURS)
    refuse_unnoticed(nm, journal)
    woken = []
    nm.watcher._changed = lambda: woken.append(logins.kept_out(OURS))
    for new, old in ((80, 70), (90, 80), (100, 90)):
        nm.watcher.state_changed(ENO1, new, old, 0)
    assert logins.kept_out(OURS) == utils.NO_SUCCESS and logins.refused_again(OURS)
    assert woken[-1] == utils.NO_SUCCESS  # the daemon may put an older certificate back
    assert caplog.text.count("the cable works without a login") == 1

    nm.watcher.login_ended("eno1", refused=False)  # the switch asks again, and lets the PC in
    assert logins.kept_out(OURS) is None and not logins.refused_again(OURS) and logins.failure(OURS) is None


def test_a_port_that_stays_shut(nm, logins, journal, caplog):
    woken = []
    nm.watcher._changed = lambda: woken.append(logins.refused(OURS))
    nm.connect(OURS)
    refuse_unnoticed(nm, journal)
    assert (logins.failure(OURS), logins.refused(OURS)) == (utils.NO_SUCCESS, True) and woken[-1]
    nm.clock.now += 45
    nm.watcher.state_changed(ENO1, 120, 70, 5)  # no address
    assert (logins.failure(OURS), logins.refused(OURS)) == (utils.NO_SUCCESS, True)
    assert caplog.text.count("failed: ") == 1


def test_no_address_just_after_the_false_success(nm, logins, journal):
    """On a cable that may work without a login, both take a minute."""
    journal.logged_in = False
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    nm.watcher.state_changed(ENO1, 70, 50, 0)
    assert logins.failure(OURS) is None  # an address has to show whether the cable works without a login
    journal.text = ACCEPTED
    nm.watcher.state_changed(ENO1, 120, 70, 5)
    assert logins.refused(OURS)


def test_a_refusal_without_a_word_in_the_journal(nm, logins, journal):
    nm.connect(OURS)
    refuse_unnoticed(nm, journal, text="")
    assert (logins.failure(OURS), logins.refused(OURS)) == (utils.REFUSED, True)


def test_the_networks_yes_isnt_enough(nm, logins):
    """This PC may not accept the server. NetworkManager only goes on if both do."""
    logins.failed(OURS, "the login was refused", refused=True)
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=False)
    assert logins.failure(OURS) is not None


@pytest.mark.parametrize("faster", ["wpa_supplicant", "NetworkManager"])
def test_the_second_try_works(nm, logins, journal, faster):
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    if faster == "wpa_supplicant":
        nm.watcher.login_ended("eno1", refused=False)
        nm.succeed()
    else:
        nm.succeed()
        nm.watcher.login_ended("eno1", refused=False)
    assert logins.failure(OURS) is None and logins.kept_out(OURS) is None and not logins.refused_again(OURS)


def test_who_was_let_in_before_isnt_kept_out(nm, logins):
    """The port may be shut now, but NetworkManager doesn't notice (#108)."""
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=False)
    nm.succeed()
    nm.watcher.login_ended("eno1", refused=True)
    assert logins.refused_again(OURS) and logins.kept_out(OURS) is None


@pytest.mark.parametrize(("state", "kept_out"), [(100, False), (50, True)])
def test_what_a_connection_from_before_the_daemon_says(watcher, logins, state, kept_out):
    active = "/org/freedesktop/NetworkManager/ActiveConnection/1"
    watcher.snapshot({
        ENO1: {DEVICE: {"Interface": "eno1", "ActiveConnection": active, "State": state}},
        active: {ACTIVE: {"Uuid": OURS}},
    })  # fmt: skip
    watcher.login_ended("eno1", refused=True)
    assert logins.refused_again(OURS) and (logins.kept_out(OURS) is not None) is kept_out


@pytest.mark.parametrize(
    ("text", "reason"),
    [(HANDSHAKE, utils.NO_SUCCESS), (REFUSED, utils.REFUSED), ("", utils.REFUSED),
     (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)")],
)  # fmt: skip
def test_why_a_login_was_refused(nm, logins, journal, clock, text, reason):
    started, journal.text = clock.now, ACCEPTED
    nm.connect(OURS)
    clock.now += 5
    nm.watcher.login_ended("eno1", refused=True)
    assert (journal.since, journal.until) == (started, started + 5)
    journal.text = text
    clock.now += 60
    nm.watcher.login_ended("eno1", refused=True)
    assert (journal.since, journal.until) == (started + 5, started + 65)  # only the last login's messages count
    assert logins.kept_out(OURS) == reason
    assert logins.failure(OURS) is None  # the machine's login has more than one try (Q61)


def test_a_reason_that_comes_late_doesnt_hide_a_login_that_worked(logins, clock):
    later = []
    nm = NetworkManager(LoginWatcher(logins, lambda *_: HANDSHAKE, later.append, logged_in=lambda _: True, later=NEVER), clock)
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    assert logins.kept_out(OURS) == utils.REFUSED  # refused, but why isn't known yet
    nm.watcher.login_ended("eno1", refused=False)
    for work in later:
        work()
    assert logins.kept_out(OURS) is None and not logins.refused_again(OURS)


# --- news for the front ends (#117) ---------------------------------------------------------------------------


@pytest.fixture
def news():
    """How often a front end is told that a status may be another one."""
    return []


@pytest.fixture
def told(news, clock, journal):
    note = lambda: news.append(1)  # noqa: E731
    logins = Logins(note)
    watcher = LoginWatcher(logins, supplicant_log=lambda *_: journal.text, in_background=lambda work: work(), status_changed=note, logged_in=lambda _: True, later=NEVER)
    nm = NetworkManager(watcher, clock)
    news.clear()

    def count(work, *arguments):
        news.clear()
        work(*arguments)
        return len(news)

    return SimpleNamespace(watcher=watcher, logins=logins, nm=nm, count=count)


def test_every_step_of_a_login_is_news(told, journal):
    journal.text = REFUSED
    assert told.count(told.nm.connect, OURS) >= 1
    assert told.count(told.nm.fail) >= 1
    assert told.count(told.nm.connect, OURS) >= 1
    assert told.count(told.nm.succeed) >= 1
    assert told.count(told.watcher.state_changed, ENO1, 20, 100, 40) == 1  # the cable is out


def test_the_reason_is_news_when_it_is_known(clock, journal, news):
    """Reading the journal takes a moment. Whoever asked before has a status without the reason."""
    waiting, logins, journal.text = [], Logins(lambda: news.append(logins.failure(OURS))), REFUSED
    nm = NetworkManager(LoginWatcher(logins, lambda *_: journal.text, waiting.append, logged_in=lambda _: True, later=NEVER), clock)
    nm.connect(OURS)
    nm.fail()
    assert news == [""]
    waiting.pop()()
    assert news == ["", "the login was refused"]


def test_a_result_is_news_only_once(told):
    assert told.count(told.logins.failed, OURS, "refused", True) == 1
    assert [told.count(told.logins.worked, OURS) for _ in range(2)] == [1, 0]
    assert [told.count(told.logins.answered, OURS, True) for _ in range(2)] == [1, 0]
    assert [told.count(told.logins.answered, OURS, False) for _ in range(2)] == [1, 0]
    told.logins.answered(OURS, True)
    assert [told.count(told.logins.forget, OURS) for _ in range(2)] == [1, 0]


def test_connections_devices_and_networkmanager_itself(told):
    path, connection = "/org/freedesktop/NetworkManager/Settings/9", f"{NM}.Settings.Connection"
    assert told.count(told.watcher.added, path, {connection: {}}) == 1
    assert told.count(told.watcher.removed, path, [connection]) == 1
    assert told.count(told.watcher.removed, ENO1, [DEVICE]) == 1  # such as a USB adapter
    assert told.count(told.watcher.reset) == 1
    assert told.count(told.watcher.snapshot, {}) == 1


def test_what_is_no_news(told):
    veth = "/org/freedesktop/NetworkManager/Devices/9"  # Docker makes one for each container
    assert told.count(told.watcher.added, veth, {DEVICE: {"Interface": "vethf3a1"}}) == 0
    assert told.count(told.watcher.state_changed, veth, 10, 0, 0) == 0
    assert told.count(told.watcher.properties_changed, ENO1, f"{DEVICE}.Wireless", {"LastScan": 5}) == 0
    assert told.count(told.watcher.properties_changed, ENO1, DEVICE, {"Mtu": 1500}) == 0


# --- a cable that may work without a login (Q108) -----------------------------------------------------


def no_address(nm):
    """Nobody let the PC in within 15 seconds, so NetworkManager went on without a login, but no address came."""
    nm.clock.now += 15
    nm.watcher.state_changed(ENO1, 70, 50, 0)
    nm.clock.now += 45
    nm.watcher.state_changed(ENO1, 120, 70, 5)


@pytest.mark.parametrize(("text", "refused"), [(REFUSED, True), (REFUSED_BY_POLICY, True), (SERVER_DOWN, False), ("", False)])
def test_no_address_because_of_a_refusal(nm, logins, journal, text, refused):
    journal.text = text
    nm.connect(OURS)
    no_address(nm)
    assert logins.refused(OURS) is refused
    assert (logins.failure(OURS) is not None) is refused


def test_no_address_because_the_server_isnt_accepted(nm, logins, journal):
    journal.text = WRONG_SERVER
    nm.connect(OURS)
    no_address(nm)
    assert logins.failure(OURS).startswith(utils.SERVER_NOT_ACCEPTED) and not logins.refused(OURS)


def test_the_next_try_without_a_login_doesnt_hide_the_refusal(nm, logins, journal):
    """NetworkManager goes on without a login each time, and the port stays shut."""
    journal.text, journal.logged_in = REFUSED, False
    nm.connect(OURS)
    no_address(nm)
    journal.text = ""
    nm.connect(OURS)
    nm.watcher.state_changed(ENO1, 70, 50, 0)
    assert logins.refused(OURS) and logins.failure(OURS) == "the login was refused"
    journal.logged_in = True
    nm.succeed()
    assert logins.failure(OURS) is None and not logins.refused_again(OURS)


def test_the_cable_works_without_a_login(nm, logins, journal, caplog):
    journal.text, journal.logged_in = SERVER_DOWN, False
    nm.connect(OURS)
    no_address(nm)
    logins.failed(OURS, "the login was refused", refused=True)
    nm.connect(OURS)
    nm.succeed()  # another port, where nobody asks
    assert logins.failure(OURS) is None and not logins.refused_again(OURS)
    assert "works without a login" not in caplog.text


@pytest.mark.parametrize("text", [REFUSED, REFUSED_BY_POLICY])
def test_the_cable_works_although_the_login_was_refused(nm, logins, journal, caplog, text):
    """Such as at the PC's start, when nobody waits for the result."""
    journal.text, journal.logged_in = text, False
    nm.connect(OURS)
    woken = []
    nm.watcher._changed = lambda: woken.append(logins.refused_again(OURS))
    nm.succeed()
    assert logins.refused_again(OURS) and woken[-1]  # the daemon looks again once it is known
    assert caplog.text.count("the cable works without a login") == 1
    nm.watcher.login_ended("eno1", refused=False)  # the switch asked again, and let the PC in
    assert not logins.refused_again(OURS)


def test_an_answer_about_an_earlier_login_doesnt_count(logins, clock, journal):
    later = []
    nm = NetworkManager(LoginWatcher(logins, lambda *_: REFUSED, later.append, logged_in=lambda _: True, later=NEVER), clock)
    nm.connect(OURS)
    nm.succeed()
    nm.connect(OURS)
    logins.failed(OURS, "the login was refused", refused=True)
    for work in later:
        work()
    assert logins.refused(OURS)


# --- whether a cable in use has a login ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        (['{"type":"o","data":["/fi/w1/wpa_supplicant1/Interfaces/3"]}', '{"type":"s","data":"completed"}'], True),
        (['{"type":"o","data":["/fi/w1/wpa_supplicant1/Interfaces/3"]}', '{"type":"s","data":"associated"}'], False),
        ([None], None),  # wpa_supplicant isn't running, or doesn't have the interface
        (['{"type":"o","data":["/x"]}', None], None),
        (["oops"], None),
        (['{"type":"o"}'], None),
    ],
)
def test_what_wpa_supplicant_says_about_a_cable(monkeypatch, answers, expected):
    asked = []

    def run(command):
        asked.append(command)
        text = answers[len(asked) - 1]
        return supplicant.Result(1, "", "Call failed") if text is None else supplicant.Result(0, text, "")

    monkeypatch.setattr(supplicant, "run_command", run)
    assert supplicant.is_logged_in("eno1") is expected
    assert asked[0][:2] == ["busctl", "--json=short"] and asked[0][-1] == "eno1"


def test_without_busctl_it_isnt_known(monkeypatch):
    def run(command):
        raise FileNotFoundError("busctl")

    monkeypatch.setattr(supplicant, "run_command", run)
    assert supplicant.is_logged_in("eno1") is None


# --- making wpa_supplicant ask the switch again (Q112) ---------------------------------------------------


@pytest.fixture
def busctl(monkeypatch):
    """wpa_supplicant's D-Bus interface: its answers by method or property, and what it was told to do."""
    bus = SimpleNamespace(state="associated", failing=(), told=[])

    def run(command):
        name = command[-1]
        if "GetInterface" in command:
            return supplicant.Result(0, '{"type":"o","data":["/fi/w1/wpa_supplicant1/Interfaces/3"]}', "")
        if name == "State":
            return supplicant.Result(0, f'{{"type":"s","data":"{bus.state}"}}', "")
        assert command[:-1] == ["busctl", "call", "fi.w1.wpa_supplicant1", "/fi/w1/wpa_supplicant1/Interfaces/3", "fi.w1.wpa_supplicant1.Interface"]
        bus.told.append(name)
        return supplicant.Result(1, "", "Call failed: no\n") if name in bus.failing else supplicant.Result(0, "", "")

    monkeypatch.setattr(supplicant, "run_command", run)
    return bus


def test_wpa_supplicant_begins_the_login_anew(busctl, caplog):
    supplicant.ask_again("eno1")
    assert busctl.told == ["EAPLogoff", "EAPLogon"] and caplog.text == ""


@pytest.mark.parametrize("failing", ["EAPLogoff", "EAPLogon"])
def test_a_logoff_is_always_followed_by_a_logon(busctl, caplog, failing):
    busctl.failing = (failing,)
    supplicant.ask_again("eno1")
    assert busctl.told == ["EAPLogoff", "EAPLogon"]
    assert f"can't make wpa_supplicant ask again on eno1: {failing}: Call failed: no" in caplog.text


def test_a_login_that_has_worked_isnt_begun_anew(busctl):
    busctl.state = "completed"
    supplicant.ask_again("eno1")
    assert busctl.told == []


def test_without_wpa_supplicant_or_busctl_nothing_is_asked(monkeypatch):
    commands = []

    def run(command):
        commands.append(command)
        if len(commands) == 2:
            raise FileNotFoundError("busctl")
        return supplicant.Result(1, "", "Call failed")

    monkeypatch.setattr(supplicant, "run_command", run)
    supplicant.ask_again("eno1")
    supplicant.ask_again("eno1")
    assert len(commands) == 2


# --- a login that NetworkManager lets go on for ever (#129) ----------------------------------------------------


class Waiting:
    """A PC on a cable that must have a login, and the time that goes by."""

    def __init__(self, clock):
        self.clock, self.due, self.woken, self.asked = clock, [], [], []
        self.text, self.logged_in, self.meanwhile = "", False, lambda: None
        self.logins = Logins()
        self.watcher = LoginWatcher(
            self.logins, self.read, in_background=lambda work: work(), changed=lambda: self.woken.append(1),
            logged_in=lambda _: self.logged_in, later=lambda seconds, work: self.due.append((clock.now + seconds, work)),
        )  # fmt: skip
        self.nm = NetworkManager(self.watcher, clock)
        self.started = clock.now

    def read(self, since, until):
        self.asked.append((since - self.started, until - self.started))
        self.meanwhile()
        return self.text

    def go_on(self, seconds):
        end = self.clock.now + seconds
        while self.due and min(self.due, key=lambda each: each[0])[0] <= end:
            first = min(self.due, key=lambda each: each[0])
            self.due.remove(first)
            self.clock.now = first[0]
            first[1]()
        self.clock.now = end

    @property
    def result(self):
        return self.logins.failure(OURS), self.logins.refused(OURS)


@pytest.fixture
def waiting(clock):
    waiting = Waiting(clock)
    waiting.nm.connect(OURS)
    waiting.woken.clear()
    return waiting


NOBODY = f"no answer within {utils.AUTH_TIMEOUT} seconds"


def test_nobody_answers_a_login_without_a_time_limit(waiting, caplog):
    waiting.text = NO_ANSWER
    waiting.go_on(77)
    assert waiting.result == (None, False)
    waiting.go_on(1)
    assert waiting.result == (NOBODY, False)
    waiting.go_on(3600)
    assert waiting.result == (NOBODY, False)
    assert waiting.woken == []  # that says nothing about the settings
    assert caplog.text.count("failed, and goes on") == 1  # not every time

    waiting.logged_in = True  # the switch began to ask
    waiting.nm.succeed()
    assert waiting.result == (None, False)
    waiting.go_on(3600)
    assert (waiting.result, waiting.due) == ((None, False), [])


@pytest.mark.parametrize(
    ("text", "reason", "refused"),
    [
        (REFUSED, "the login was refused", True),
        (REFUSED_BY_POLICY, utils.NO_SUCCESS, True),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)", False),
        (SERVER_DOWN, NOBODY, False),
    ],
)
def test_a_login_without_a_time_limit_is_refused(waiting, text, reason, refused):
    """NetworkManager says nothing, and wpa_supplicant repeats it every minute."""
    waiting.text = text
    waiting.go_on(600)
    assert waiting.result == (reason, refused)
    assert waiting.woken == [1] * refused  # the daemon, once


def test_the_server_is_down_and_refuses_the_login_later(waiting):
    waiting.text = SERVER_DOWN
    waiting.go_on(200)
    assert waiting.result == (NOBODY, False)
    waiting.text = REFUSED_BY_POLICY
    waiting.go_on(75)
    assert waiting.result == (utils.NO_SUCCESS, True)
    assert waiting.woken == [1]


def test_which_messages_count(waiting):
    """Not the last ones: a login that is still going on looks like a refused one. The next look has all of it."""
    waiting.go_on(300)
    assert waiting.asked == [(0, 75), (3, 150), (78, 225)]


def test_a_login_that_works_while_the_journal_is_read(waiting):
    def it_works():
        waiting.logged_in = True
        waiting.nm.succeed()

    waiting.text, waiting.meanwhile = HANDSHAKE, it_works
    waiting.go_on(78)
    assert (waiting.result, waiting.woken, waiting.due) == ((None, False), [1], [])  # it is connected, which wakes the daemon


def test_what_is_no_login_or_not_the_same_one_any_more(waiting, clock):
    waiting.logged_in = None  # wpa_supplicant doesn't have the cable, so it has no 802.1X
    waiting.go_on(300)
    assert (waiting.asked, waiting.due) == ([], [])
    waiting.logged_in = False
    waiting.nm.connect(OURS)
    waiting.go_on(40)
    waiting.watcher.state_changed(ENO1, 20, 50, 40)  # the cable is out
    waiting.go_on(20)
    waiting.nm.connect(DEFAULT)
    waiting.go_on(77)
    assert waiting.asked == []
    waiting.watcher.reset()  # NetworkManager stops
    waiting.go_on(300)
    assert (waiting.asked, waiting.result, waiting.due) == ([], (None, False), [])


def test_a_login_that_was_waiting_when_the_daemon_started(clock):
    waiting = Waiting(clock)
    waiting.text = REFUSED
    active = "/org/freedesktop/NetworkManager/ActiveConnection/9"
    waiting.watcher.snapshot({
        ENO1: {DEVICE: {"Interface": "eno1", "State": 50, "ActiveConnection": active}}, active: {ACTIVE: {"Uuid": OURS}},
    })  # fmt: skip
    waiting.go_on(78)
    assert waiting.result == ("the login was refused", True)
    assert waiting.asked == [(-75, 75)]


def test_looking_later(monkeypatch):
    timers = []

    class Timer:
        def __init__(self, seconds, work):
            timers.append((seconds, work, self))

        def start(self):
            assert self.daemon  # so the daemon can stop

    monkeypatch.setattr(logins_module.threading, "Timer", Timer)
    logins_module._later(5, print)
    assert timers[0][:2] == (5, print)


# --- who waits for a login's end is told of a refusal (#153) --------------------------------------------------


def test_a_refusal_is_told_with_its_reason(nm, logins, journal):
    told = []
    journal.text = HANDSHAKE
    with logins.telling(OURS, told.append):
        nm.connect(OURS)
        nm.watcher.login_ended("eno1", refused=True)
        assert told == [utils.NO_SUCCESS]
        journal.text = WRONG_SERVER
        nm.watcher.login_ended("eno1", refused=True)
        assert told[1:] == [f"{utils.SERVER_NOT_ACCEPTED} (Domain mismatch)"]
        journal.text = ""
        nm.watcher.login_ended("eno1", refused=True)
        assert told[2:] == [utils.REFUSED]
    nm.watcher.login_ended("eno1", refused=True)
    assert len(told) == 3  # nobody waits any more


def test_only_a_refusal_that_still_counts_is_told(nm, logins, journal):
    """Reading the journal takes a moment, and the next login may be running by then."""
    told, works = [], []
    nm.watcher._in_background = works.append
    journal.text = HANDSHAKE
    with logins.telling(OURS, told.append):
        nm.connect(OURS)
        nm.watcher.login_ended("eno1", refused=True)
        nm.connect(OURS)
        for work in works:
            work()
        assert told == []
        nm.connect(DEFAULT)
        nm.watcher.login_ended("eno1", refused=True)
        works.pop()()
        assert told == []  # another profile's


def test_a_refusal_after_a_login_that_worked_isnt_told(nm, logins, journal):
    told = []
    with logins.telling(OURS, told.append):
        nm.connect(OURS)
        nm.watcher.login_ended("eno1", refused=False)
        nm.watcher.login_ended("eno1", refused=True)
    assert told == [] and logins.refused_again(OURS)


def test_an_earlier_refusal_doesnt_end_a_new_login(nm, logins, journal):
    """Its reason may come when the next login has been asked for, but NetworkManager hasn't begun with it."""
    told, works = [], []
    nm.watcher._in_background = works.append
    journal.text = HANDSHAKE
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    with logins.telling(OURS, told.append):
        works.pop()()
        assert told == []
        nm.connect(OURS)
        nm.watcher.login_ended("eno1", refused=True)
        works.pop()()
        assert told == [utils.NO_SUCCESS]
