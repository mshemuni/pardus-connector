"""Following Group Policy (#129): the profiles that the daemon creates, changes and removes by itself."""

import dataclasses
import json
import pwd
import shutil
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend
from test_domain_login import FIRST, profile_for
from test_enrolled import FakeSource, World
from test_switching import UIDS, Logind

from pardus_connector import utils
from pardus_connector.backends import Owner, State, Target
from pardus_connector.backends.utils import SERVER_NOT_ACCEPTED, TargetKind
from pardus_connector.connectors import Problem, Scope
from pardus_connector.connectors.domain_login import DomainLoginSSO
from pardus_connector.connectors.enrolled import EnrolledCertificateSSO
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.following import Follower, PolicyProfiles
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.daemon.utils import Action
from pardus_connector.enrollment.authorities import CaCertificate
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.utils import Outcome
from pardus_connector.errors import (
    AccessDenied,
    AuthenticationFailed,
    AuthenticationTimeout,
    CommandFailed,
    DnsHostNameWrong,
    EnrollmentFailed,
    FromGroupPolicy,
    InvalidProfile,
    MachineAccountMissing,
    NoControllerAnswers,
    SetAside,
)
from pardus_connector.group_policy.networks import NetworkSettings
from pardus_connector.group_policy.plan import make_plan
from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork, PolicyReport
from pardus_connector.group_policy.scope import GroupPolicy
from pardus_connector.presets import Defaults
from pardus_connector.profiles import Profile, Profiles

DC, DC2 = "dc1.example.org", "dc2.example.org"
ROOT, SOMEONE = Caller(0), Caller(1000)
CABLE, DOCK, WIFI, GUEST = Target.wired("eno1"), Target.wired("enx1"), Target.wifi("Corp"), Target.wifi("Ofis (A) Şube")
PC, USERS = Owner(Scope.MACHINE, policy=True), Owner(Scope.USER, policy=True)
MINE, ANYONE = Owner.machine(), Owner.for_user()
REJECTED = AuthenticationFailed(interface="eno1", reason="rejected")
SILENT = AuthenticationTimeout(interface="eno1", seconds=45)
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


class Domain:
    """What the domain controllers say about the policies."""

    def __init__(self, pem=PEM):
        self.ca = CaCertificate("CN=Example Root", "2040-01-01T00:00:00+00:00", "ab" * 32, pem)
        self.networks, self.site, self.enrollment, self.problems = [], "Merkez", None, ()
        self.errors = {}  # by domain controller. "" is for whichever answers first
        self.asked = []

    def __call__(self, controller, defaults):
        self.asked.append(controller)
        if controller in self.errors:
            raise self.errors[controller]
        return PolicyReport(
            controller or DC, "CN=PC1,DC=example,DC=org", self.site, tuple(self.networks),
            enrollment=self.enrollment, enrollment_policy="Certificates", problems=self.problems,
        )  # fmt: skip

    def sets_up(self, kind=TargetKind.WIRED, *ssids, name="Office", logins=(Scope.MACHINE, Scope.USER), problems=(), given=None, **more):
        """A policy for one network, instead of the one for the same kind or SSID."""
        profiles = [self.planned(scope, **(given or {}).get(scope, {})) for scope in logins]
        settings = NetworkSettings(kind, "label", ssids, logins=tuple(logins), problems=tuple(problems), **more)
        policy = GroupPolicy("{1}", name, "OU=Workstations,DC=example,DC=org", kinds=(kind,))
        self.networks = [n for n in self.networks if (n.settings.kind, n.settings.ssids) != (kind, ssids)]
        self.networks.append(PolicyNetwork(policy, settings, name, tuple(profiles)))

    def planned(self, scope, connector=None, certificates=None, problems=(), **settings):
        if connector is None:
            connector = "dummy" if scope is Scope.MACHINE else "domain-login"
        given = {
            "dummy": {"identity": "pc1", "password": "s3cret"},
            "domain-login": {"domain": "example.org", "server_name": "radius.example.org"},
        }.get(connector, {})  # fmt: skip
        files = {"ca_cert": (self.ca,)}
        return PlannedProfile(scope, connector, given | settings, files | (certificates or {}), tuple(problems))


class Daemon:
    """The daemon without D-Bus. ``restart`` keeps the files and the connections, but nothing it remembered."""

    def __init__(self, world):
        self.world, self.backend, self.logind = world, FakeBackend(), Logind()
        self.domain = Domain(world.ca.file.read_text())
        self.backend.sockets = {CABLE: True}
        self.fixed, self.fixes, self.wrong_name = [], True, False
        self.restart()

    def restart(self):
        world, daemon = self.world, self

        class Source(FakeSource):
            def dns_name(self):
                daemon.check_name()
                return super().dns_name()

        class Enrolled(EnrolledCertificateSSO):
            def source(self, settings):
                return Source(world, self.with_defaults(settings))

            def certificate(self, settings):
                return MachineCertificate(self.source(settings), str(settings["template"]), world.now)

        class Name:
            def __init__(self, controller):
                self.controller = controller

            def fix(self):
                daemon.fixed.append(self.controller)
                daemon.wrong_name = daemon.wrong_name and not daemon.fixes
                return True

        connectors = {each.name: each for each in (Dummy, DomainLoginSSO, Enrolled)}
        self.profiles = Profiles(self.backend, connectors)
        switcher = Switcher(self.profiles, self.backend, Screen(self.logind), lambda *_: None)
        self.profiles.connects = switcher.connects
        access = Access(lambda caller, right: caller.uid == 0)
        self.service = Service(self.profiles, access, switcher, dns_host_name=Name, look_up_policies=self.domain)

    def check_name(self):
        if self.wrong_name:
            raise DnsHostNameWrong(value="PC1", expected="pc1.example.org")

    def follow(self):
        """The regular look at the policies. Return what it did."""
        assert self.service.follow_policies()
        return self.did()

    def did(self):
        return [(each.action.value, each.name) for each in self.service.policy_state(SOMEONE).changes]

    def update(self, **options):
        state = self.service.update_policies(ROOT, options.pop("controller", ""), options.pop("only_look", False))
        return [(each.action.value, each.name) for each in state.changes]

    def why(self, language="C"):
        changes = self.service.policy_state(SOMEONE).changes
        return [f"{problem.field}: {problem.message(language)}" for each in changes for problem in each.problems]

    def add(self, owner=MINE, target=CABLE):
        """A profile that an administrator made."""
        if owner.scope is Scope.MACHINE:
            values = {"identity": "hand-made", "password": "x", "check_server": False}
            profile = Profile(name="office", target=target, scope=owner.scope, connector="dummy", settings=values)
        else:
            profile = profile_for(owner, target)
        self.service.save(ROOT, profile, {})

    def settle(self):
        self.backend.logins.clear()
        self.service.settle()
        return self.backend.in_use.get(CABLE)

    def log_in(self, user="alice"):
        self.service.log_in(ROOT, f"{user}@example.org", FIRST)
        self.logind.log_in(user)
        return self.settle()

    def names(self):
        return self.profiles.names()


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "USER_TASKS_DIR", "CERTIFICATES_DIR", "BACKUP_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)
    monkeypatch.setattr(utils, "POLICY_STATE_FILE", tmp_path / "group-policy.json")
    monkeypatch.setattr(utils, "SETTINGS_FILE", tmp_path / "pardus-connector.conf")
    (tmp_path / "passwd").write_text("root:x:0:0::/root:/bin/bash\n")
    monkeypatch.setattr(utils, "LOCAL_ACCOUNTS", tmp_path / "passwd")
    by_uid = {uid: name for name, uid in UIDS.items()}

    def account(name):
        name = name.removesuffix("@example.org")
        return SimpleNamespace(pw_name=name, pw_uid=UIDS[name], pw_gid=UIDS[name])

    monkeypatch.setattr(pwd, "getpwnam", account)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name=by_uid[uid], pw_uid=uid, pw_gid=uid))


@pytest.fixture
def daemon(ca):
    return Daemon(World(ca))


CREATED = [("created", "policy-eno1-pc"), ("created", "policy-eno1-users")]


def write_settings(text):
    utils.SETTINGS_FILE.write_text(text)
    utils.SETTINGS_FILE.chmod(0o644)  # one that a group can change isn't used


# --- a policy comes, changes and goes ------------------------------------------------------------------


def test_a_policy_for_the_cable(daemon):
    daemon.domain.sets_up()
    assert daemon.follow() == CREATED
    assert daemon.backend.in_use == {CABLE: PC}
    machine = daemon.backend.profiles[CABLE, PC]
    assert (machine.identity, machine.check_server, machine.optional) == ("pc1", True, True)
    assert machine.ca_cert.read_text() == daemon.domain.ca.pem
    assert machine.ca_cert.is_relative_to(utils.FILES_DIR)
    info = {each.name: each for each in daemon.service.profiles(SOMEONE)}
    assert {name: (each.policy, each.owner.scope if hasattr(each, "owner") else each.scope) for name, each in info.items()} == {
        "policy-eno1-pc": ("Office", Scope.MACHINE), "policy-eno1-users": ("Office", Scope.USER),
    }  # fmt: skip
    assert not list(utils.RUNTIME_DIR.iterdir())  # nothing is left of the files on the way


def test_the_same_policy_again_changes_nothing(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.logins.clear()
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.logins == []


def test_a_changed_policy_is_used_at_once(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.logins.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "pc1-new"}}, name="Office 2")
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1-new"
    assert daemon.backend.logins == [(CABLE, PC)]
    assert daemon.profiles.load("policy-eno1-pc").policy == "Office 2"


def test_a_policy_takes_the_place_of_what_somebody_made_and_gives_it_back(daemon):
    daemon.add()
    daemon.add(ANYONE)
    assert daemon.backend.in_use == {CABLE: MINE}
    daemon.domain.sets_up()
    assert daemon.follow() == [*CREATED, ("aside", "office"), ("aside", "wired-users")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.backend.aside == {(CABLE, MINE)}  # the other has no connection until somebody logs in
    assert {each.name: each.set_aside for each in daemon.service.profiles(SOMEONE)} == {
        "office": "Office", "wired-users": "Office", "policy-eno1-pc": "", "policy-eno1-users": "",
    }  # fmt: skip

    daemon.domain.networks = []
    assert daemon.follow() == [
        ("removed", "policy-eno1-pc"), ("removed", "policy-eno1-users"), ("back", "office"), ("back", "wired-users"),
    ]  # fmt: skip
    assert daemon.names() == ["office", "wired-users"]
    assert daemon.backend.in_use == {CABLE: MINE}
    assert daemon.backend.aside == set()
    assert daemon.follow() == []


def test_a_policy_for_one_login_sets_aside_the_other_too(daemon):
    daemon.add(ANYONE)
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    assert daemon.follow() == [("created", "policy-eno1-pc"), ("aside", "wired-users")]
    assert daemon.log_in() == PC


def test_a_login_that_the_policy_has_no_more(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("removed", "policy-eno1-users")]


def test_a_person_logs_in_through_the_policys_profile(daemon):
    daemon.add()
    daemon.add(ANYONE)
    daemon.domain.sets_up()
    daemon.follow()
    assert daemon.log_in() == USERS
    assert daemon.backend.profiles[CABLE, USERS].identity == "alice@example.org"
    assert (CABLE, ANYONE) not in daemon.backend.profiles
    daemon.logind.log_out("alice")
    assert daemon.settle() == PC


def test_somebody_at_the_screen_isnt_interrupted(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.log_in()
    daemon.backend.logins.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "pc1-new"}})
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.in_use == {CABLE: USERS}
    assert daemon.backend.logins == []


def test_a_new_login_for_the_machine_doesnt_take_somebody_off_the_network(daemon):
    daemon.domain.sets_up(logins=(Scope.USER,))
    daemon.follow()
    assert daemon.log_in() == USERS
    daemon.backend.logins.clear()
    daemon.domain.sets_up()
    assert daemon.follow() == [("created", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.logins == []
    assert daemon.backend.in_use == {CABLE: USERS}


def test_a_profile_that_couldnt_be_set_aside_is_at_the_next_event(daemon, monkeypatch):
    daemon.add()
    daemon.domain.sets_up()
    set_aside, calls = daemon.backend.set_aside, []

    def fails(*_):
        raise CommandFailed(command="nmcli", status=1, message="busy")

    monkeypatch.setattr(daemon.backend, "set_aside", fails)
    daemon.follow()
    assert daemon.backend.aside == set()
    monkeypatch.setattr(daemon.backend, "set_aside", lambda *a: (calls.append(a), set_aside(*a)))
    daemon.settle()
    assert daemon.backend.aside == {(CABLE, MINE)}

    daemon.domain.networks = []
    daemon.follow()
    calls.clear()
    daemon.settle()
    assert calls == []  # NetworkManager isn't asked at every event


def test_nothing_connects_with_what_is_set_aside(daemon):
    daemon.add()
    daemon.add(ANYONE)
    assert daemon.profiles.connects(CABLE, MINE)
    daemon.domain.sets_up()
    daemon.follow()
    assert daemon.profiles.connects(CABLE, PC)
    assert not daemon.profiles.connects(CABLE, MINE)
    daemon.log_in()
    assert not daemon.profiles.connects(CABLE, ANYONE)


@pytest.mark.parametrize("enforced", [True, False])
def test_a_cable_where_nothing_asks_for_a_login(daemon, enforced):
    """It works, unless the policy says that there must be one (Q108)."""
    daemon.domain.sets_up(enforced=enforced)
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    assert daemon.backend.profiles[CABLE, PC].optional is not enforced
    assert daemon.backend.in_use == ({} if enforced else {CABLE: PC})
    record = daemon.service._policies.known.records[CABLE]
    assert (record.tested, record.worked, record.refused) == (False, None, "")


def test_a_policy_begins_to_ask_for_a_login(daemon):
    """Where nothing asks for one, no answer isn't the policy's fault: the PC waits, and its old settings don't come back."""
    daemon.domain.sets_up()
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    assert daemon.backend.in_use == {CABLE: PC}
    daemon.domain.sets_up(enforced=True)
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    assert "no answer" in daemon.why()[0]
    assert not daemon.backend.profiles[CABLE, PC].optional
    assert daemon.backend.in_use == {}
    record = daemon.service._policies.known.records[CABLE]
    assert (record.tested, record.refused, record.worked) == (False, "", None)

    daemon.backend.logins.clear()
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.logins == []  # it is waiting already
    daemon.backend.without_login.clear()  # the switch begins to ask
    daemon.backend.autoconnect(CABLE, PC)
    assert daemon.settle() == PC
    assert daemon.service._policies.known.records[CABLE].tested


def test_a_policy_that_begins_to_ask_for_a_login_logs_in_at_once(daemon, monkeypatch):
    daemon.domain.sets_up()
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    connect = daemon.backend.connect
    monkeypatch.setattr(daemon.backend, "connect", lambda *a: (daemon.backend.without_login.clear(), connect(*a))[1])
    daemon.domain.sets_up(enforced=True)
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    assert (daemon.why(), daemon.backend.in_use) == ([], {CABLE: PC})
    record = daemon.service._policies.known.records[CABLE]
    assert record.tested and record.worked == record.current


@pytest.mark.parametrize("error", [REJECTED, CommandFailed(command="nmcli", status=4, output="no address")])
def test_a_policy_that_begins_to_ask_for_a_login_is_wrong(daemon, monkeypatch, error):
    """Then the cable works again as before, without a login."""
    daemon.domain.sets_up()
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    connect = daemon.backend.connect

    def fails_if_it_must_log_in(target, owner):
        daemon.backend.errors = {} if daemon.backend.profiles[target, owner].optional else {(target, owner): error}
        return connect(target, owner)

    monkeypatch.setattr(daemon.backend, "connect", fails_if_it_must_log_in)
    daemon.domain.sets_up(enforced=True, given={Scope.MACHINE: {"identity": "wrong"}, Scope.USER: {"domain": "other.org"}})
    assert daemon.follow() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert (daemon.backend.profiles[CABLE, PC].optional, daemon.backend.profiles[CABLE, PC].identity) == (True, "pc1")
    assert daemon.profiles.load("policy-eno1-users").settings["domain"] == "example.org"
    record = daemon.service._policies.known.records[CABLE]
    assert (record.tested, record.worked, record.current.optional) == (False, None, True)
    daemon.backend.logins.clear()
    assert [action for action, _ in daemon.follow()] == ["refused", "refused"]
    assert daemon.backend.logins == []


def test_a_policy_begins_to_ask_for_a_login_where_there_was_one(daemon):
    """Then somebody has to answer: if nobody does, the new settings are wrong."""
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = SILENT
    daemon.domain.sets_up(enforced=True)
    assert daemon.follow() == [("refused", "policy-eno1-pc")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.backend.profiles[CABLE, PC].optional


def test_a_policy_begins_to_ask_for_a_login_while_somebody_is_there(daemon):
    daemon.domain.sets_up()
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    person = daemon.log_in()
    assert person.scope is Scope.USER
    daemon.domain.sets_up(enforced=True)
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    assert daemon.backend.in_use == {}  # not without a login any more
    assert daemon.settle() is None
    assert daemon.backend.logins == [(CABLE, person), (CABLE, PC)]
    assert daemon.settle() is None
    assert daemon.backend.logins == []


@pytest.mark.parametrize(("kind", "target"), [(TargetKind.WIRED, CABLE), (TargetKind.WIFI, WIFI)])
def test_a_policy_changes_while_the_pc_waits_for_an_answer(daemon, kind, target):
    """The new settings stay, so they are there when somebody answers. Otherwise every update would try them again."""
    ssids = [target.name] if kind is TargetKind.WIFI else []
    daemon.domain.sets_up(kind, *ssids, logins=(Scope.MACHINE,), enforced=True)
    daemon.backend.errors[target, PC] = AuthenticationTimeout(interface="eno1", seconds=75)
    ((_, name),) = daemon.follow()
    daemon.domain.sets_up(kind, *ssids, logins=(Scope.MACHINE,), enforced=True, given={Scope.MACHINE: {"identity": "pc1-new"}})
    daemon.backend.logins.clear()
    assert daemon.follow() == [("changed", name)]
    assert "no answer" in daemon.why()[0]
    assert daemon.backend.logins == [(target, PC)]  # once
    assert daemon.backend.profiles[target, PC].identity == "pc1-new"
    assert daemon.follow() == [("same", name)]
    assert daemon.backend.logins == [(target, PC)]

    daemon.backend.errors[target, PC] = REJECTED  # somebody answers, and refuses what changed next
    daemon.domain.sets_up(kind, *ssids, logins=(Scope.MACHINE,), enforced=True, given={Scope.MACHINE: {"identity": "wrong"}})
    assert daemon.follow() == [("refused", name)]
    assert daemon.backend.profiles[target, PC].identity == "pc1-new"
    record = daemon.service._policies.known.records[target]
    assert (record.tested, record.worked) == (False, None)


def test_a_first_login_is_refused_after_settings_that_never_got_a_certificate(daemon):
    """Nothing has worked yet, so there is nothing to go back to. The new profile stays, with the reason."""
    daemon.world.outcome = Outcome.WAITING
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,), enforced=True)
    assert daemon.follow() == [("unusable", "policy-eno1-pc")]
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.domain.sets_up(logins=(Scope.MACHINE,), enforced=True)
    assert daemon.follow() == [("created", "policy-eno1-pc")]
    assert "rejected" in daemon.why()[0]
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"


@pytest.mark.parametrize("error", [REJECTED, SILENT])
def test_going_back_when_what_worked_doesnt_work_now_either(daemon, error):
    """The settings from before are there all the same, not the refused ones."""
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "wrong"}})
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    daemon.backend.errors[CABLE, PC] = error
    assert daemon.settle() is None
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"
    assert daemon.profiles.load("policy-eno1-pc").settings["identity"] == "pc1"
    assert [action for action, _ in daemon.follow()] == ["refused", "refused"]


def test_going_back_is_no_login_for_the_pc_while_somebody_is_there(daemon):
    """Their own connection is the right one."""
    daemon.domain.sets_up()
    daemon.follow()
    person = daemon.log_in()
    assert person.scope is Scope.USER
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "wrong"}})
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    assert daemon.settle() == person
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"
    assert daemon.backend.logins == [(CABLE, person)]


def test_a_person_stays_connected_where_no_login_is_asked_for(daemon):
    """The policy has new settings, but the cable may still work without a login."""
    daemon.domain.sets_up()
    daemon.backend.without_login.add(CABLE)
    daemon.follow()
    person = daemon.log_in()
    daemon.domain.sets_up(given={Scope.USER: {"server_name": "radius2.example.org"}})
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    assert daemon.backend.in_use == {CABLE: person}


def test_wifi_networks(daemon):
    daemon.domain.sets_up(TargetKind.WIFI, "Corp", GUEST.name)
    assert [name for _, name in daemon.follow()] == [
        "policy-wifi-Corp-pc", "policy-wifi-Corp-users", "policy-wifi-Ofis-A-ube-891ab1-pc", "policy-wifi-Ofis-A-ube-891ab1-users",
    ]  # fmt: skip
    assert set(daemon.backend.profiles) == {(WIFI, PC), (GUEST, PC)}
    assert not daemon.backend.profiles[WIFI, PC].optional
    daemon.domain.networks = []
    daemon.domain.sets_up(TargetKind.WIFI, "Corp")
    assert [change for change in daemon.follow() if change[0] == "removed"] == [
        ("removed", "policy-wifi-Ofis-A-ube-891ab1-pc"), ("removed", "policy-wifi-Ofis-A-ube-891ab1-users"),
    ]  # fmt: skip


def test_a_name_that_is_taken(daemon):
    values = {"identity": "a", "password": "b", "check_server": False}
    taken = Profile(name="policy-eno1-pc", target=WIFI, scope=Scope.MACHINE, connector="dummy", settings=values)
    daemon.service.save(ROOT, taken, {})
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    assert daemon.follow() == [("created", "policy-eno1-pc-2")]
    assert daemon.follow() == [("same", "policy-eno1-pc-2")]


# --- the sockets -----------------------------------------------------------------------------------------


def test_every_socket_gets_the_policy_also_one_that_comes_later(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.settle()
    daemon.backend.sockets[DOCK] = True
    daemon.settle()
    assert daemon.backend.in_use == {CABLE: PC, DOCK: PC}
    assert daemon.names() == ["policy-eno1-pc", "policy-eno1-users", "policy-enx1-pc", "policy-enx1-users"]
    del daemon.backend.sockets[DOCK]  # unplugged, which is no reason to forget it
    assert ("same", "policy-enx1-pc") in daemon.follow()


def test_a_new_socket_after_a_restart(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.restart()
    daemon.backend.sockets[DOCK] = True
    daemon.settle()
    assert daemon.backend.in_use[DOCK] == PC


def test_a_socket_is_set_up_once_and_not_at_every_event(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": None}}, logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.backend.sockets[DOCK] = True
    daemon.settle()
    before = daemon.service.policy_state(SOMEONE)
    daemon.settle()
    assert daemon.service.policy_state(SOMEONE) == before
    assert daemon.did() == [("unusable", ""), ("unusable", "")]


def test_a_socket_that_became_part_of_a_bridge(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.sockets[CABLE] = False
    assert daemon.follow() == [("removed", "policy-eno1-pc"), ("removed", "policy-eno1-users")]


def test_no_socket_for_the_policy(daemon):
    daemon.backend.sockets = {CABLE: False}
    daemon.domain.sets_up()
    assert daemon.follow() == []
    assert daemon.backend.profiles == {}


def test_a_socket_that_networkmanager_doesnt_manage_for_a_moment(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.sockets = {}
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]


# --- settings that a network refuses -------------------------------------------------------------------------


def test_refused_with_a_profile_from_before(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    assert daemon.follow() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]
    assert daemon.names() == ["office"]
    assert daemon.backend.in_use == {CABLE: MINE}
    assert daemon.backend.aside == set()
    assert "rejected" in daemon.why()[0]

    daemon.backend.logins.clear()
    assert daemon.follow() == [("refused", ""), ("refused", "")]  # not tried again
    daemon.restart()
    assert daemon.follow() == [("refused", ""), ("refused", "")]
    assert "rejected" in daemon.why()[0]
    assert daemon.backend.logins == []

    assert daemon.update() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]  # asked for
    assert (CABLE, PC) in daemon.backend.logins
    daemon.backend.errors.clear()
    assert daemon.update() == [*CREATED, ("aside", "office")]


def test_refused_at_a_port_that_is_open_for_everyone(daemon):
    """The cable works, but what logged in before the policy is better."""
    daemon.add()
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.without_login.add(CABLE)
    assert daemon.follow() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]
    assert daemon.names() == ["office"]


def test_a_refused_policy_is_tried_again_once_it_changes(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.follow()
    daemon.backend.errors.clear()
    assert daemon.follow() == [("refused", ""), ("refused", "")]
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "pc1-new"}})
    assert daemon.follow() == [*CREATED, ("aside", "office")]


def test_refused_with_nothing_from_before(daemon):
    """The new profile stays, and its status says why it doesn't work."""
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    assert daemon.follow() == CREATED
    assert "rejected" in daemon.why()[0]
    (machine, _) = daemon.service.profiles(SOMEONE)
    assert (machine.status.state, machine.status.refused) == (State.FAILED, True)
    daemon.backend.logins.clear()
    assert daemon.follow() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]
    assert daemon.backend.logins == []
    assert daemon.update()[0] == ("refused", "policy-eno1-pc")  # somebody asked for it
    assert daemon.backend.logins == [(CABLE, PC)]
    daemon.backend.errors.clear()  # somebody corrected it at the server
    daemon.backend.autoconnect(CABLE, PC)
    daemon.settle()
    assert daemon.why() == []
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]


def test_another_try_that_works(daemon):
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.follow()
    daemon.backend.errors.clear()
    assert daemon.update() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.follow()[0] == ("same", "policy-eno1-pc")


@pytest.mark.parametrize("error", [REJECTED, SILENT])
def test_a_change_that_doesnt_work_goes_back_to_the_settings_before(daemon, error):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = error
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "wrong"}, Scope.USER: {"domain": "other.org"}})
    assert daemon.follow() == [("refused", "policy-eno1-pc")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"
    assert daemon.profiles.load("policy-eno1-pc").settings["identity"] == "pc1"
    assert daemon.profiles.load("policy-eno1-users").settings["domain"] == "example.org"
    daemon.backend.logins.clear()
    assert [action for action, _ in daemon.follow()] == ["refused", "refused"]
    assert daemon.backend.logins == []


def test_nobody_answers_and_nothing_worked_before(daemon):
    """That says nothing about the settings, so they are kept, and NetworkManager goes on trying."""
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = SILENT
    assert daemon.follow() == CREATED
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.service._policies.known.records[CABLE].refused == ""


def test_nobody_answers_where_another_profile_worked(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = SILENT
    assert daemon.follow() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]
    assert daemon.backend.in_use == {CABLE: MINE}


def test_the_cable_is_out_and_the_login_is_refused_later(daemon):
    daemon.add()
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    daemon.domain.sets_up()
    assert daemon.follow() == [*CREATED, ("aside", "office")]
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    assert daemon.settle() == MINE
    assert daemon.names() == ["office"]
    assert daemon.did()[:2] == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]


def test_a_change_with_the_cable_out_that_is_refused_later(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "wrong"}, Scope.USER: {"domain": "other.org"}})
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("changed", "policy-eno1-users")]
    daemon.restart()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    daemon.backend.errors.clear()
    assert daemon.settle() == PC
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"
    assert daemon.profiles.load("policy-eno1-users").settings["domain"] == "example.org"
    assert daemon.did() == [("refused", "policy-eno1-pc"), ("refused", "policy-eno1-users")]


def test_a_refusal_after_it_has_worked_isnt_the_policys_fault(daemon):
    """Such as an account that was disabled: the settings are right."""
    daemon.add()
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    daemon.settle()
    assert "policy-eno1-pc" in daemon.names()
    assert daemon.follow()[0] == ("same", "policy-eno1-pc")


def test_a_person_whose_login_is_refused_says_nothing_about_the_policy(daemon):
    daemon.add()
    daemon.domain.sets_up(logins=(Scope.USER,))
    daemon.follow()
    daemon.backend.errors[CABLE, USERS] = REJECTED
    daemon.log_in()
    daemon.settle()
    assert daemon.names() == ["office", "policy-eno1-users"]
    daemon.restart()
    daemon.settle()
    assert daemon.backend.logins == []  # their login isn't sent again, also by a daemon that starts anew


def test_going_back_removes_a_login_that_wasnt_there_before(daemon):
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "wrong"}})
    assert daemon.follow() == [("changed", "policy-eno1-pc"), ("created", "policy-eno1-users")]
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.backend.autoconnect(CABLE, PC)
    daemon.settle()
    assert daemon.names() == ["policy-eno1-pc"]


def test_settings_from_before_that_are_refused_later_arent_the_policys_fault(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "pc1-new"}})
    daemon.follow()
    record = daemon.service._policies.known.records[CABLE]
    refused = record.refused
    assert refused and record.tested
    daemon.backend.autoconnect(CABLE, PC)
    daemon.settle()
    assert (record.refused, record.tested) == (refused, True)
    assert daemon.backend.profiles[CABLE, PC].identity == "pc1"


def test_a_server_that_a_persons_login_doesnt_accept_does(daemon):
    daemon.add()
    daemon.domain.sets_up(logins=(Scope.USER,))
    daemon.follow()

    class NotAccepted(AuthenticationTimeout):
        def __str__(self):
            return f"{SERVER_NOT_ACCEPTED}: other name"

    daemon.backend.errors[CABLE, USERS] = NotAccepted(interface="eno1", seconds=45)
    daemon.log_in()
    daemon.settle()
    assert daemon.names() == ["office"]
    assert daemon.backend.in_use == {CABLE: MINE}


# --- what stays as it is ------------------------------------------------------------------------------------------


def test_a_domain_that_doesnt_answer_changes_nothing(daemon, caplog):
    daemon.domain.sets_up()
    daemon.follow()
    caplog.clear()
    daemon.domain.errors = {DC: NoControllerAnswers(domain="example.org"), "": NoControllerAnswers(domain="example.org")}
    daemon.domain.networks = []
    assert not daemon.service.follow_policies()
    assert not daemon.service.follow_policies()
    assert daemon.names() == ["policy-eno1-pc", "policy-eno1-users"]
    state = daemon.service.policy_state(SOMEONE)
    assert state.read and "example.org" in state.problem.message()
    assert len([each for each in caplog.records if "can't be read now" in each.message]) == 1  # not at every try


def test_a_pc_without_a_domain_is_silent(daemon, caplog):
    daemon.domain.errors[""] = MachineAccountMissing()
    assert not daemon.service.follow_policies()
    assert caplog.records == []
    assert daemon.service.policy_state(SOMEONE).problem is None


def test_the_controller_that_answered_is_asked_again_before_another_one(daemon):
    daemon.follow()
    daemon.follow()
    daemon.domain.errors[DC] = NoControllerAnswers(domain="example.org")
    daemon.follow()
    assert daemon.domain.asked == ["", DC, DC, ""]
    daemon.update(controller=DC2)
    daemon.follow()
    assert daemon.domain.asked[4:] == [DC2, DC2]


@pytest.mark.parametrize("which", ["policy", "site"])
def test_what_isnt_known_changes_nothing(daemon, which):
    daemon.domain.sets_up()
    daemon.follow()
    if which == "site":
        daemon.domain.networks, daemon.domain.site = [], None
        daemon.domain.problems = (Problem("site", "the domain controller doesn't tell the site"),)
    else:
        daemon.domain.sets_up(problems=[Problem("policy", "it can't be read")], logins=())
    daemon.follow()
    assert daemon.names() == ["policy-eno1-pc", "policy-eno1-users"]
    if which == "site":
        assert [each.message() for each in daemon.service.policy_state(SOMEONE).problems] == ["the domain controller doesn't tell the site"]  # fmt: skip
    else:
        assert daemon.why() == ["policy: it can't be read"] * 2


def test_a_part_that_cant_be_used_leaves_the_other(daemon):
    daemon.domain.sets_up(given={Scope.USER: {"problems": [Problem("template", "none fits")]}})
    assert daemon.follow() == [("unusable", ""), ("created", "policy-eno1-pc")]
    assert daemon.why() == ["template: none fits"]


def test_a_part_that_cant_be_used_keeps_what_somebody_made(daemon):
    """Otherwise the PC would lose the login that still works there."""
    daemon.add()
    daemon.domain.sets_up(given={Scope.MACHINE: {"problems": [Problem("template", "none fits")]}})
    assert daemon.follow() == [("unusable", ""), ("unusable", "")]
    assert daemon.names() == ["office"]
    assert daemon.backend.in_use == {CABLE: MINE}
    assert "stay in use" in daemon.why()[1]


@pytest.mark.parametrize("by_hand", [False, True])
def test_an_earlier_part_stays_while_it_cant_be_used(daemon, by_hand):
    if by_hand:
        daemon.add(ANYONE)
    daemon.domain.sets_up()
    daemon.follow()
    daemon.domain.sets_up(given={Scope.USER: {"problems": [Problem("template", "none fits")]}})
    assert daemon.follow() == [("unusable", "policy-eno1-users"), ("same", "policy-eno1-pc")]
    assert set(daemon.names()) >= {"policy-eno1-pc", "policy-eno1-users"}


def test_a_locked_setting_that_differs(daemon):
    write_settings("[defaults]\nidentity = kiosk\n[locked]\nsettings = identity\n")
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    assert daemon.follow() == [("unusable", "")]
    assert daemon.why()[0].startswith("identity: an administrator locked this setting")


def test_a_default_fills_in_what_the_policy_doesnt_say(daemon):
    write_settings("[defaults]\nretries = 7\nidentity = kiosk\ncheck_server = no\n")
    daemon.domain.sets_up(logins=(Scope.MACHINE,))
    daemon.follow()
    settings = daemon.profiles.load("policy-eno1-pc").settings
    assert (settings["retries"], settings["identity"], settings["check_server"]) == (7, "pc1", True)


def test_an_administrator_can_switch_it_off(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.follow()
    write_settings("[group_policy]\nfollow = no\n")
    asked = len(daemon.domain.asked)
    assert [action for action, _ in daemon.follow()] == ["removed", "removed", "back"]
    assert daemon.backend.in_use == {CABLE: MINE}
    assert not daemon.service.policy_state(SOMEONE).follows
    assert len(daemon.domain.asked) == asked
    assert daemon.service._policies.known.records == {}


def test_what_was_refused_is_forgotten_with_the_policy(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.backend.errors[CABLE, PC] = REJECTED
    daemon.follow()
    daemon.domain.networks = []
    daemon.follow()
    daemon.backend.errors.clear()
    daemon.domain.sets_up()
    assert daemon.follow() == [*CREATED, ("aside", "office")]


def test_a_pc_where_it_was_always_off_was_never_told_anything(daemon):
    write_settings("[group_policy]\nfollow = no\n")
    assert daemon.follow() == []
    assert daemon.service.policy_state(SOMEONE).read == ""


def test_the_longest_name_is_a_good_one(daemon):
    daemon.domain.sets_up(TargetKind.WIFI, "x" * 31 + " ")
    daemon.follow()
    assert len(daemon.names()) == 2 and all(utils.Checker.is_profile_name(name) for name in daemon.names())


def test_a_damaged_settings_file_changes_nothing(daemon):
    """It may say that no policy is to be followed."""
    daemon.domain.sets_up()
    write_settings("follow = no\n")
    assert not daemon.service.follow_policies()
    assert daemon.names() == []
    assert str(utils.SETTINGS_FILE) in daemon.service.policy_state(SOMEONE).problem.message()


@pytest.mark.parametrize("text", ["", "{", "[]", '{"networks": 3}'])
def test_a_damaged_state_file(daemon, text):
    daemon.domain.sets_up()
    daemon.follow()
    utils.POLICY_STATE_FILE.write_text(text)
    daemon.restart()
    daemon.backend.logins.clear()
    assert daemon.follow() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    assert daemon.backend.logins == []
    assert daemon.service._policies.known.records[CABLE].worked is not None


def test_what_is_kept_is_for_root_only(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    assert utils.POLICY_STATE_FILE.stat().st_mode & 0o077 == 0
    assert json.loads(utils.POLICY_STATE_FILE.read_text())["controller"] == DC


# --- certificates ----------------------------------------------------------------------------------------------------


def certificate(daemon, **settings):
    """What a policy with a certificate for the machine has."""
    issuer = daemon.domain.ca
    values = {"controller": DC, "ca_host": "ca1.example.org", "ca_name": "Example CA", "template": "Machine", "server_name": "radius.example.org"}  # fmt: skip
    return {"connector": EnrolledCertificateSSO.name, "certificates": {"issuer": (issuer,), "ca_cert": (issuer,)}} | values | settings


def test_a_policy_with_a_certificate(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    assert daemon.follow() == [("created", "policy-eno1-pc")]
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.world.requests == 1
    daemon.follow()
    assert daemon.world.requests == 1


def test_without_its_certificate_a_policy_waits(daemon):
    daemon.add()
    daemon.world.outcome = Outcome.WAITING
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    assert daemon.follow() == [("unusable", "policy-eno1-pc")]
    assert daemon.backend.in_use == {CABLE: MINE}
    assert daemon.backend.aside == set()
    assert (CABLE, PC) not in daemon.backend.profiles
    assert [each.profiles for each in daemon.service.certificates(ROOT)] == [("policy-eno1-pc",)]
    assert daemon.world.requests == 1

    daemon.world.outcome = Outcome.ISSUED
    daemon.service.renew(ROOT, due=True)
    assert daemon.backend.in_use == {CABLE: PC}
    assert daemon.backend.aside == {(CABLE, MINE)}
    assert daemon.did() == [("created", "policy-eno1-pc"), ("aside", "office")]


def test_the_pcs_name_in_the_domain_is_corrected_for_a_certificate(daemon):
    daemon.wrong_name = True
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    assert daemon.follow() == [("created", "policy-eno1-pc")]
    assert daemon.fixed == [DC]


def test_a_name_that_cant_be_corrected(daemon):
    daemon.wrong_name, daemon.fixes = True, False
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    assert daemon.follow() == [("unusable", "policy-eno1-pc")]
    assert daemon.fixed == [DC]  # once


def test_pcs_that_dont_request_certificates_by_themselves(daemon):
    daemon.domain.enrollment = False
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    assert daemon.follow() == [("unusable", "")]
    assert daemon.world.requests == 0
    assert "Certificates" in daemon.why()[0]


def test_a_certificate_isnt_renewed_either_then(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.domain.enrollment = False
    assert daemon.follow() == [("unusable", "policy-eno1-pc")]
    daemon.world.day = 80
    daemon.service.renew(ROOT, due=True)
    assert daemon.world.requests == 1
    daemon.service.renew(ROOT, due=False)  # somebody asked for it
    assert daemon.world.requests == 2


def test_a_certificate_that_isnt_issued_is_requested_once_for_all_networks(daemon):
    asked, connectors = [], daemon.profiles.connectors
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.domain.sets_up(TargetKind.WIFI, "Corp", given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))

    class Refusing(connectors[EnrolledCertificateSSO.name]):
        def prepare(self, settings):
            asked.append(settings["template"])
            raise EnrollmentFailed(source="ca1", reason="not allowed")

    connectors[EnrolledCertificateSSO.name] = Refusing
    assert daemon.follow() == [("unusable", "policy-eno1-pc"), ("unusable", "policy-wifi-Corp-pc")]
    assert len(asked) == 1


def test_a_certificate_that_somebodys_profile_uses_too_is_renewed(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.domain.enrollment = False
    daemon.follow()
    assert not daemon.service._policies.may_renew(["policy-eno1-pc"])
    assert daemon.service._policies.may_renew(["policy-eno1-pc", "office"])


def test_another_controller_is_no_change(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon, controller="dc2.example.org")}, logins=(Scope.MACHINE,))
    assert daemon.update(only_look=True) == [("same", "policy-eno1-pc")]


def test_the_daily_renewal_corrects_the_pcs_name_too(daemon):
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    daemon.wrong_name, daemon.world.day = True, 80
    daemon.service.renew(ROOT, due=True)
    assert daemon.fixed == [DC]
    assert daemon.world.requests == 2


def add_with_certificate(daemon):
    """An administrator's profile with the certificate that the policy uses too."""
    values = {name: value for name, value in certificate(daemon).items() if name not in ("connector", "certificates")}
    profile = Profile(name="office", target=CABLE, scope=Scope.MACHINE, connector=EnrolledCertificateSSO.name, settings=values)
    with daemon.world.ca.file.open("rb") as file:
        opened = OpenFile("ca.pem", file.fileno())
        daemon.service.save(ROOT, profile, {"issuer": opened, "ca_cert": opened})


def test_a_profile_that_comes_back_has_the_certificate_that_the_policy_got_meanwhile(daemon):
    add_with_certificate(daemon)
    old = daemon.backend.profiles[CABLE, MINE].client_cert
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    shutil.rmtree(utils.CERTIFICATES_DIR)  # as if it had expired
    daemon.follow()
    assert daemon.backend.profiles[CABLE, PC].client_cert != old
    daemon.backend.logins.clear()
    daemon.domain.networks = []
    daemon.follow()
    assert daemon.backend.profiles[CABLE, MINE].client_cert.is_file()
    assert daemon.backend.logins == [(CABLE, MINE)]


def test_a_certificate_of_a_profile_that_is_set_aside_is_renewed_without_connecting(daemon):
    add_with_certificate(daemon)
    daemon.domain.sets_up()
    daemon.follow()
    assert daemon.backend.aside == {(CABLE, MINE)}
    requests, daemon.world.day = daemon.world.requests, 80
    daemon.backend.logins.clear()
    daemon.service.renew(ROOT, due=True)
    assert daemon.world.requests == requests + 1
    assert daemon.backend.logins == []
    assert daemon.backend.in_use == {CABLE: PC}
    daemon.domain.networks = []
    daemon.follow()
    assert daemon.backend.in_use == {CABLE: MINE}


def test_a_certificate_that_a_port_without_a_login_never_saw_is_untested(daemon):
    daemon.backend.without_login.add(CABLE)
    daemon.domain.sets_up(given={Scope.MACHINE: certificate(daemon)}, logins=(Scope.MACHINE,))
    daemon.follow()
    (enrolled,) = daemon.service._enrolled()
    assert enrolled.certificate.untested() == ("policy-eno1-pc",)
    daemon.settle()
    assert enrolled.certificate.untested() == ("policy-eno1-pc",)
    daemon.service._put_to_use(daemon.profiles.load("policy-eno1-pc"), lambda: True)
    assert enrolled.certificate.untested() == ("policy-eno1-pc",)
    daemon.backend.without_login.clear()
    daemon.settle()
    assert enrolled.certificate.untested() == ()


# --- what people can do -------------------------------------------------------------------------------------------------


def test_nobody_changes_or_deletes_a_policys_profile_on_the_pc(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    mine = daemon.profiles.load("policy-eno1-pc")
    for caller in (ROOT, SOMEONE):  # nobody is asked for a password first
        with pytest.raises(FromGroupPolicy, match="Office"):
            daemon.service.delete(caller, "policy-eno1-pc")
    for profile in (mine, dataclasses.replace(mine, policy=None, target=WIFI)):
        with pytest.raises(FromGroupPolicy):
            daemon.service.save(ROOT, profile, {})
    with pytest.raises(FromGroupPolicy):  # nor makes one
        daemon.service.save(ROOT, dataclasses.replace(mine, name="other", target=WIFI), {})
    assert daemon.service.connect(ROOT, "policy-eno1-pc")


def test_what_is_set_aside_cant_be_used_but_deleted(daemon):
    daemon.add()
    daemon.domain.sets_up()
    daemon.follow()
    for do in (daemon.service.connect, daemon.service.apply):
        with pytest.raises(SetAside, match="Office"):
            do(ROOT, "office")
    assert daemon.service.delete(ROOT, "office")


def test_no_other_profile_for_a_network_that_a_policy_sets_up(daemon):
    daemon.domain.sets_up()
    daemon.follow()
    with pytest.raises(InvalidProfile) as error:
        daemon.add()
    assert [(each.field, "Office" in each.message()) for each in error.value.problems] == [("target", True)]
    made = Profile(name="office", target=CABLE, scope=Scope.MACHINE, connector="dummy", settings={"identity": "x", "password": "x"})
    assert [each.field for each in daemon.service.check(ROOT, made, {})] == ["target"]  # the forms say it before that


def test_only_administrators_ask_for_it(daemon):
    with pytest.raises(AccessDenied):
        daemon.service.update_policies(SOMEONE, "", True)
    assert daemon.domain.asked == []


def test_a_look_at_what_would_change(daemon):
    daemon.add()
    daemon.add(ANYONE)

    def looks_and_does():
        profiles, calls = dict(daemon.backend.profiles), [c for c in daemon.backend.calls if c[0] != "set_aside"]
        expected = daemon.update(only_look=True)
        assert daemon.backend.profiles == profiles
        assert [c for c in daemon.backend.calls if c[0] != "set_aside"] == calls
        assert sorted(daemon.update()) == sorted(expected)
        return expected

    assert looks_and_does() == []
    daemon.domain.sets_up()
    assert looks_and_does() == [*CREATED, ("aside", "office"), ("aside", "wired-users")]
    assert looks_and_does() == [("same", "policy-eno1-pc"), ("same", "policy-eno1-users")]
    daemon.domain.sets_up(given={Scope.MACHINE: {"identity": "pc2"}}, logins=(Scope.MACHINE,))
    assert looks_and_does() == [("changed", "policy-eno1-pc"), ("removed", "policy-eno1-users")]
    daemon.domain.networks = []
    assert looks_and_does() == [("removed", "policy-eno1-pc"), ("back", "office"), ("back", "wired-users")]


def test_a_look_doesnt_count_as_reading_the_policies(daemon):
    daemon.domain.sets_up()
    daemon.update(only_look=True)
    assert daemon.service.policy_state(SOMEONE).read == ""


def test_networkmanager_doesnt_run_yet(daemon):
    daemon.domain.sets_up()

    def cables():
        raise CommandFailed(command="nmcli", status=8, output="NetworkManager is not running")

    daemon.backend.cables = cables
    assert not daemon.service.follow_policies()
    assert "not running" in daemon.service.policy_state(SOMEONE).problem.message()


# --- the plan --------------------------------------------------------------------------------------------------------------


def plan_of(domain, defaults=Defaults()):  # noqa: B008 - it never changes
    connectors = {each.name: each for each in (Dummy, DomainLoginSSO, EnrolledCertificateSSO)}
    return make_plan(domain("", None), connectors, lambda connector, kind: defaults)


def test_a_policy_that_clearly_has_nothing_removes_the_profiles():
    domain = Domain()
    domain.sets_up(logins=(), nothing=True, problems=[Problem("login", "802.1X is off")])
    plan = plan_of(domain)
    assert (plan.networks, plan.unknown) == ((), frozenset())


def test_a_policy_that_cant_be_read_leaves_them():
    domain = Domain()
    domain.sets_up(TargetKind.WIFI, logins=(), problems=[Problem("policy", "damaged")])
    assert plan_of(domain).unknown == {TargetKind.WIFI}


def test_only_the_first_policy_for_a_network_counts():
    domain = Domain()
    domain.sets_up(TargetKind.WIFI, "Corp", name="first")
    domain.sets_up(TargetKind.WIFI, "Corp", "Guest", name="second")
    assert [(each.ssid, each.policy) for each in plan_of(domain).networks] == [("Corp", "first"), ("Guest", "second")]


def test_a_connector_that_isnt_installed():
    domain = Domain()
    domain.sets_up(given={Scope.MACHINE: {"connector": "other"}}, logins=(Scope.MACHINE,))
    (network,) = plan_of(domain).networks
    assert (network.parts, [each.field for each in network.unusable[Scope.MACHINE]]) == ((), ["connector"])


def test_another_controller_or_name_isnt_another_policy():
    domain, ids = Domain(), []
    for name, controller, identity in (("a", DC, "x"), ("b", DC2, "x"), ("a", DC, "y")):
        domain.sets_up(name=name, given={Scope.MACHINE: {"controller": controller, "identity": identity}})
        ids.append(plan_of(domain).networks[0].id)
    assert ids[0] == ids[1] != ids[2]


# --- when -------------------------------------------------------------------------------------------------------------------


@pytest.fixture
def follower(monkeypatch):
    monkeypatch.setattr("pardus_connector.daemon.following.random.uniform", lambda low, high: high)
    world = SimpleNamespace(now=1000.0, answers=True, looks=0)

    def follow():
        world.looks += 1
        if isinstance(world.answers, Exception):
            raise world.answers
        return world.answers

    world.follower = Follower(follow, lambda: world.now)
    return world


def test_as_often_as_windows(follower):
    assert follower.follower.turn() == 120 * 60
    follower.now += 60
    assert follower.follower.turn(woken=True) == 119 * 60  # another cable is no reason to look
    assert follower.looks == 1
    follower.now += 119 * 60
    follower.follower.turn()
    assert follower.looks == 2


def test_a_domain_that_doesnt_answer_is_asked_again_soon(follower):
    follower.answers, waits = False, []
    for _ in range(7):
        waits.append(follower.follower.turn())
        follower.now += waits[-1]
    assert waits == [30, 60, 300, 900, 1800, 1800, 1800]
    follower.answers = True
    assert follower.follower.turn() == 120 * 60


def test_a_change_of_the_network_asks_at_once_but_not_all_the_time(follower):
    follower.answers = False
    for _ in range(4):
        follower.now += follower.follower.turn()
    follower.follower.turn()
    looks = follower.looks
    follower.now += 1
    assert follower.follower.turn(woken=True) == daemon_utils.POLICY_PAUSE - 1
    assert follower.follower.turn() == daemon_utils.POLICY_PAUSE - 1
    assert follower.looks == looks
    follower.now += 20
    follower.follower.turn(woken=True)
    assert follower.looks == looks + 1


def test_a_mistake_doesnt_end_it(follower, caplog):
    follower.answers = RuntimeError("oops")
    assert follower.follower.turn() == 30
    assert "oops" in caplog.text


def test_joining_a_domain_is_noticed(follower):
    follower.follower.turn()
    follower.now += 5
    follower.follower.hurry()
    follower.follower.turn(woken=True)
    assert follower.looks == 2


def test_its_thread_starts_with_the_first_event(monkeypatch):
    import threading

    looked = threading.Event()
    follower = Follower(lambda: looked.set() or True)
    follower.start()
    assert not looked.wait(0.05)
    follower.wake()
    assert looked.wait(5)


def test_every_action_can_travel():
    from pardus_connector.daemon.wire import PolicyChange, PolicyState, pack_policy_state, unpack_policy_state

    problem = Problem("template", "no {what}", {"what": "template"})
    changes = tuple(PolicyChange(action, "a", target, Scope.USER, "Office", (problem,)) for action in Action for target in (CABLE, WIFI))
    for state in (PolicyState(True), PolicyState(False, "2026-12-28T10:00:00+00:00", problem, changes, (problem,))):
        assert unpack_policy_state(json.loads(json.dumps(pack_policy_state(state)))) == state


def test_policy_profiles_say_what_they_do():
    assert "Group Policy" in PolicyProfiles.__doc__
