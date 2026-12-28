"""Following Group Policy: the profiles that the daemon creates, changes and removes by itself (#129, todo.md 1.6).

``pardus_connector.group_policy`` tells what the domain wants, as a ``Plan``. Here
it is done, one network after the other, so that the PC keeps a network all along:

1. what the policy needs is made first: the machine's certificate, and a check of every setting. If that doesn't work,
   nothing changes, and ``PolicyChange.problems`` say why;
2. then the machine logs in with the new settings. The profiles that somebody made are set aside only now (Q109);
3. if the network refuses that, what worked before comes back: the policy's settings from before, or else the profiles
   that somebody made. The same settings aren't tried again until the policy changes or an administrator asks for it.
   If nothing was there before, the new profile stays, and its status says why it doesn't work;
4. a profile that couldn't log in at once, such as with the cable out, is followed until it has.

How each network does is kept in ``utils.POLICY_STATE_FILE``. If that is lost,
the next look at the policies finds the profiles and goes on with them.
"""

import json
import logging
import random
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.backends import Target
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.connectors import Connector, Problem
from pardus_connector.connectors.enrolled import RequestedCertificate
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.daemon import utils
from pardus_connector.daemon.switching import Switcher
from pardus_connector.daemon.utils import Action, Fixer
from pardus_connector.daemon.wire import PolicyChange, PolicyState, pack_changes, pack_problem, unpack_changes, unpack_problem
from pardus_connector.enrollment.dns_name import DnsHostName
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.errors import (
    AuthenticationFailed,
    AuthenticationTimeout,
    DnsHostNameWrong,
    InvalidProfile,
    MachineAccountMissing,
    PardusConnectorError,
)
from pardus_connector.files import write_file
from pardus_connector.group_policy.plan import NetworkPlan, Part, Plan
from pardus_connector.i18n import N_
from pardus_connector.presets import Presets
from pardus_connector.profiles import Profile, Profiles, one_per_field

log = logging.getLogger(__name__)

_NOT_ALONE = N_("the profiles that somebody made for this network stay in use, because the policy's other login can't be used yet")


# --- what is kept ------------------------------------------------------------------------------------


@dataclass
class _Record:
    """How a network does with its policy."""

    current: NetworkPlan | None = None  # the one that its profiles are from
    tested: bool = False  # whether the PC has logged in with it
    worked: NetworkPlan | None = None  # the last one that it logged in with
    refused: str = ""  # the ``id`` of one that didn't work
    reason: Problem | None = None  # why


@dataclass
class _Known:
    """What was found out so far."""

    read: str = ""  # when the domain last answered (ISO 8601, in UTC)
    problem: Problem | None = None  # why it didn't since
    controller: str = ""  # which domain controller answered
    requests: bool = True  # False if a policy says that PCs don't request certificates by themselves (Q111)
    cable: NetworkPlan | None = None  # for a socket that comes later, such as with a dock
    records: dict[Target, _Record] = field(default_factory=dict)
    changes: tuple[PolicyChange, ...] = ()  # what the last look at the policies led to
    problems: tuple[Problem, ...] = ()  # what isn't known


def _load() -> _Known:
    """What was kept. A file that is missing or damaged counts as empty."""
    try:
        plain = json.loads(Path(root_utils.POLICY_STATE_FILE).read_bytes())
        records = {}
        for each in plain["networks"]:
            records[Target(TargetKind(each["kind"]), each["name"])] = _Record(
                _unpack_plan(each["current"]), bool(each["tested"]), _unpack_plan(each["worked"]), str(each["refused"]),
                unpack_problem(each["reason"]) if each["reason"] else None,
            )  # fmt: skip
        return _Known(
            str(plain["read"]), unpack_problem(plain["problem"]) if plain["problem"] else None, str(plain["controller"]),
            bool(plain["requests"]), _unpack_plan(plain["cable"]), records, unpack_changes(plain["changes"]),
            tuple(unpack_problem(each) for each in plain["problems"]),
        )  # fmt: skip
    except FileNotFoundError:
        return _Known()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        log.error("can't read what is known about Group Policy, so it is looked up again: %s", error)
        return _Known()


def _store(known: _Known) -> None:
    networks = [
        {
            "kind": target.kind.value, "name": target.name, "current": _pack_plan(each.current), "tested": each.tested,
            "worked": _pack_plan(each.worked), "refused": each.refused,
            "reason": pack_problem(each.reason) if each.reason is not None else None,
        }
        for target, each in sorted(known.records.items(), key=lambda item: str(item[0]))
    ]  # fmt: skip
    plain = {
        "read": known.read, "problem": pack_problem(known.problem) if known.problem is not None else None,
        "controller": known.controller, "requests": known.requests, "cable": _pack_plan(known.cable), "networks": networks,
        "changes": pack_changes(known.changes), "problems": [pack_problem(each) for each in known.problems],
    }  # fmt: skip
    try:
        write_file(Path(root_utils.POLICY_STATE_FILE), json.dumps(plain, ensure_ascii=False, indent=2).encode())
    except OSError as error:
        log.error("can't store what is known about Group Policy: %s", error)


def _pack_plan(plan: NetworkPlan | None) -> object:
    if plan is None:
        return None
    parts = [
        {"scope": p.scope.value, "connector": p.connector, "settings": dict(p.settings), "files": dict(p.files)} for p in plan.parts
    ]  # fmt: skip
    return {"kind": plan.kind.value, "ssid": plan.ssid, "policy": plan.policy, "optional": plan.optional, "parts": parts}


def _unpack_plan(plain: Mapping | None) -> NetworkPlan | None:  # type: ignore[type-arg]
    if plain is None:
        return None
    parts = tuple(Part(Scope(p["scope"]), p["connector"], p["settings"], p["files"]) for p in plain["parts"])
    return NetworkPlan(TargetKind(plain["kind"]), plain["ssid"], plain["policy"], plain["optional"], parts)


def _problem(error: PardusConnectorError) -> Problem:
    values = {key: v if isinstance(v, (bool, int, float)) else str(v) for key, v in error.values.items()}
    return Problem("", error.template, values, error.domain)


def _problems(error: PardusConnectorError) -> tuple[Problem, ...]:
    return error.problems if isinstance(error, InvalidProfile) and error.problems else (_problem(error),)


# --- doing it ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Look:
    """What can be done for one network."""

    usable: tuple[Part, ...]
    changes: tuple[PolicyChange, ...]  # what can't be done, and why
    mine: Mapping[Scope, Profile]  # the policy's profiles that are there
    own: tuple[Profile, ...]  # those that somebody made


class PolicyProfiles:
    """The profiles that are from Group Policy.

    ``put_to_use`` does a piece of work that applies a profile and notes how
    that went with its certificate, as ``Service`` does. Whoever calls
    ``preview``, ``update``, ``finish`` and ``settle`` makes sure that no other
    change is being made. ``prepare`` can take long, so it is called before that.
    """

    def __init__(
        self,
        profiles: Profiles,
        presets: Presets,
        switcher: Switcher,
        put_to_use: Callable[[Profile, Callable[[], bool]], bool],
        dns_host_name: Callable[[str], DnsHostName] = DnsHostName,
    ) -> None:
        self._profiles = profiles
        self._presets = presets
        self._switcher = switcher
        self._put_to_use = put_to_use
        self._dns_host_name = dns_host_name
        self._known: _Known | None = None  # read when it is first needed
        self._reading = threading.Lock()  # more than one thread may need it first
        self._missing: dict[str, PardusConnectorError] = {}  # by certificate: why there is none

    @property
    def known(self) -> _Known:
        with self._reading:
            if self._known is None:
                self._known = _load()
            return self._known

    def state(self, follows: bool) -> PolicyState:
        known = self.known
        return PolicyState(follows, known.read, known.problem, known.changes, known.problems)

    def failed(self, error: PardusConnectorError) -> bool:
        """The domain couldn't be asked. Nothing changes. Return whether that is news."""
        known, problem = self.known, _problem(error)
        if type(error) is MachineAccountMissing and not known.read:
            return False  # it was never in a domain, so nobody expects a policy
        is_news = known.problem != problem
        if is_news:
            known.problem = problem
            _store(known)
        return is_news

    # --- what a certificate needs ---------------------------------------------------------------------

    def prepare(self, plan: Plan) -> None:
        """Get the machine's certificates that a plan needs. What doesn't work is noted, for ``update``."""
        self._missing = {}
        for network in plan.networks:
            for part in network.parts:
                connector = self._certificate_connector(part.connector)
                if connector is None:
                    continue
                with self._settings(part) as settings:
                    if connector.validate(settings):
                        continue  # ``update`` says what is wrong
                    certificate = connector.certificate(settings)
                    if certificate.id in self._missing:
                        continue
                    try:
                        self._get_certificate(lambda: connector.prepare(settings), settings)
                    except PardusConnectorError as error:
                        log.error("no certificate from %s for the Group Policy %s: %s", certificate.source.name, network.policy, error)  # fmt: skip
                        self._missing[certificate.id] = error

    def renew(self, certificate: MachineCertificate, names: Iterable[str], share: float | None) -> bool:
        """Renew a certificate that the profiles with these ``names`` use, as ``MachineCertificate.renew`` does."""
        profile = next((p for p in self._profiles.stored() if p.policy is not None and p.name in names), None)
        request = lambda: certificate.renew(share)  # noqa: E731
        return self._get_certificate(request, profile.settings) if profile is not None else request()

    def _get_certificate[T](self, request: Callable[[], T], settings: Mapping[str, object]) -> T:
        """Request a certificate for a policy's profile. The PC's short name in Active Directory is corrected for it (Q110)."""
        try:
            return request()
        except DnsHostNameWrong as error:
            controller = str(settings.get("controller") or "")
            if not controller:
                raise
            log.warning("%s. A Group Policy's profile needs the certificate, so pardus-connector corrects the name", error)
            self._dns_host_name(controller).fix()
            return request()

    def _certificate_connector(self, name: str) -> RequestedCertificate | None:
        cls = self._profiles.connectors.get(name)
        return cls() if cls is not None and issubclass(cls, RequestedCertificate) else None

    def _error_for(self, part: Part, profile: Profile) -> PardusConnectorError | None:
        """Why ``prepare`` got no certificate for a part, if it needs one."""
        connector = self._certificate_connector(part.connector)
        return self._missing.get(connector.certificate(profile.settings).id) if connector is not None else None

    def may_renew(self, names: Iterable[str]) -> bool:
        """Whether the certificate that these profiles use may be renewed by itself (Q111)."""
        if self.known.requests:
            return True
        from_policies = {profile.name for profile in self._profiles.stored() if profile.policy is not None}
        return not set(names) <= from_policies

    # --- looking -----------------------------------------------------------------------------------------

    def _targets(self, plan: Plan, stored: Iterable[Profile]) -> dict[Target, NetworkPlan]:
        """The networks that the plan is about. A policy for cable is for every socket, also one that is unplugged now."""
        targets = {}
        cables = self._profiles.cables() if any(each.kind is TargetKind.WIRED for each in plan.networks) else {}
        for network in plan.networks:
            if network.kind is TargetKind.WIFI:
                targets[Target.wifi(network.ssid)] = network
                continue
            away = {p.target for p in stored if p.policy is not None and p.target.kind is TargetKind.WIRED} - set(cables)
            targets |= {target: network for target in sorted({t for t, real in cables.items() if real} | away, key=str)}
        return targets

    def _look(self, target: Target, network: NetworkPlan, stored: Iterable[Profile]) -> _Look:
        """Which of the policy's logins can be used for a network now."""
        here = [profile for profile in stored if profile.target == target]
        mine = {profile.scope: profile for profile in here if profile.policy is not None}
        own = tuple(profile for profile in here if profile.policy is None)
        usable, changes = [], []

        def unusable(scope: Scope, problems: Iterable[Problem]) -> None:
            name = mine[scope].name if scope in mine else ""
            changes.append(PolicyChange(Action.UNUSABLE, name, target, scope, network.policy, tuple(problems)))

        for scope, problems in network.unusable.items():
            unusable(scope, problems)
        for part in network.parts:
            with self._made(target, network, part, mine.get(part.scope)) as profile:
                cls = self._profiles.connectors.get(part.connector)
                locks = self._presets.problems(cls, target.kind, profile.settings) if cls is not None else []
                problems = one_per_field([*self._profiles.check(profile), *locks])
            if problems:
                unusable(part.scope, problems)
            else:
                usable.append(part)
        # Without the machine's login, for example, the profile that somebody made for the machine still has to work.
        left = {each.scope for each in changes} - set(mine)
        if usable and any(profile.scope in left for profile in own):
            for part in usable:
                unusable(part.scope, [Problem("network", _NOT_ALONE)])
            usable = []
        return _Look(tuple(usable), tuple(changes), mine, own)

    def preview(self, plan: Plan) -> list[PolicyChange]:
        """What ``update`` would do, as far as that can be told beforehand."""
        stored = self._profiles.stored()
        targets, changes, covered = self._targets(plan, stored), [], set()
        for target, network in targets.items():
            look = self._look(target, network, stored)
            changes += look.changes
            for part in look.usable:
                with self._made(target, network, part, look.mine.get(part.scope)) as profile:
                    old = look.mine.get(part.scope)
                    if old is None:
                        action = Action.CREATED
                    else:
                        action = Action.SAME if self._is_same(old, profile) else Action.CHANGED
                    changes.append(PolicyChange(action, profile.name, target, part.scope, network.policy))
            if look.usable:
                covered.add(target)
            changes += [self._removed(profile) for profile in self._left_out(look, network)] if look.usable else []
        gone = self._gone(plan, targets, stored)
        changes += [self._removed(profile) for profile in gone]
        left = [profile for profile in stored if profile not in gone]
        covered |= {target for target in {p.target for p in left} if self._profiles.covering(target, left) is not None}
        for profile in stored:
            if profile.policy is not None:
                continue
            policy, will_be = self._profiles.set_aside_by(profile, stored), profile.target in covered
            if (policy is not None) is not will_be:
                changes.append(self._aside(profile, will_be, targets[profile.target].policy if will_be else policy or ""))
        return changes

    def _is_same(self, old: Profile, new: Profile) -> bool:
        """Whether a stored profile already has these settings. Files are compared by what is in them."""
        cls = self._profiles.connectors.get(new.connector)
        if cls is None or (old.connector, old.policy, old.optional) != (new.connector, new.policy, new.optional):
            return False
        before, after = (cls().with_defaults(profile.settings) for profile in (old, new))
        for each in cls.fields:
            if each.secret or each.name == "controller":  # any of them will do
                continue
            values = (before[each.name], after[each.name])
            if each.kind is FieldKind.FILE:
                values = tuple(_content(value) for value in values)  # type: ignore[assignment]
            if values[0] != values[1]:
                return False
        return self._profiles.status(old).state is not State.NOT_CONFIGURED

    @staticmethod
    def _left_out(look: _Look, network: NetworkPlan) -> list[Profile]:
        """The policy's profiles for a login that it doesn't have any more."""
        there = {part.scope for part in network.parts} | set(network.unusable)
        return [profile for scope, profile in look.mine.items() if scope not in there]

    @staticmethod
    def _gone(plan: Plan, targets: Mapping[Target, NetworkPlan], stored: Iterable[Profile]) -> list[Profile]:
        """The profiles of networks that no policy sets up any more, as far as that is clear."""
        return [
            profile for profile in stored
            if profile.policy is not None and profile.target not in targets and profile.target.kind not in plan.unknown
        ]  # fmt: skip

    @staticmethod
    def _removed(profile: Profile) -> PolicyChange:
        return PolicyChange(Action.REMOVED, profile.name, profile.target, profile.scope, profile.policy or "")

    def _asides(self, target: Target, own: Iterable[Profile], was_aside: bool, policy: str) -> list[PolicyChange]:
        """What became of the profiles that somebody made for a network."""
        aside = self._profiles.covering(target) is not None
        return [self._aside(profile, aside, policy) for profile in own] if aside is not was_aside else []

    @staticmethod
    def _aside(profile: Profile, aside: bool, policy: str) -> PolicyChange:
        action = Action.ASIDE if aside else Action.BACK
        return PolicyChange(action, profile.name, profile.target, profile.scope, policy)

    # --- changing ----------------------------------------------------------------------------------------

    def update(self, plan: Plan, asked: bool = False, controller: str = "", requests: bool = True) -> list[PolicyChange]:
        """Make the profiles what the plan wants. What an administrator ``asked`` for is tried again, though it was refused."""
        known, stored, changes = self.known, self._profiles.stored(), []
        targets = self._targets(plan, stored)
        try:
            for target, network in targets.items():
                changes += self._bring(target, network, stored, asked)
            gone = self._gone(plan, targets, stored)
            for target in sorted({profile.target for profile in gone}, key=str):
                changes += self._remove(target, [profile for profile in stored if profile.target == target])
        except PardusConnectorError:
            _store(known)  # what was done up to here
            raise
        for target in [each for each in known.records if each not in targets and each.kind not in plan.unknown]:
            del known.records[target]  # another policy for it, later, has nothing to do with it
        if TargetKind.WIRED not in plan.unknown or any(each.kind is TargetKind.WIRED for each in plan.networks):
            known.cable = next((each for each in plan.networks if each.kind is TargetKind.WIRED), None)
        if controller:  # otherwise an administrator switched it off, and nobody was asked
            known.read = datetime.now(UTC).isoformat(timespec="seconds")
        known.problem, known.controller, known.requests = None, controller, requests
        known.changes, known.problems = tuple(changes), plan.problems
        _store(known)
        return changes

    def finish(self, name: str) -> bool:
        """The certificate that a policy's new profile was waiting for is there now. Return whether the profile is used now."""
        stored = self._profiles.stored()
        profile = next((each for each in stored if each.name == name and each.policy is not None), None)
        record = self.known.records.get(profile.target) if profile is not None else None
        if profile is None or record is None or record.current is None:
            return False
        self._missing = {}
        changes = self._bring(profile.target, record.current, stored, asked=False)
        kept = [each for each in self.known.changes if each.target != profile.target]
        self.known.changes = (*kept, *changes)
        _store(self.known)
        return any(each.action is Action.CREATED for each in changes)

    def is_waiting(self, name: str) -> bool:
        """Whether a policy's profile has no connection yet, because its certificate was missing."""
        profile = next((each for each in self._profiles.stored() if each.name == name), None)
        if profile is None or profile.policy is None or profile.scope is not Scope.MACHINE:
            return False
        return self._profiles.status(profile).state is State.NOT_CONFIGURED

    def _bring(self, target: Target, network: NetworkPlan, stored: Iterable[Profile], asked: bool) -> list[PolicyChange]:
        """Set up one network as its policy says."""
        look, record = self._look(target, network, stored), self.known.records.setdefault(target, _Record())
        changes = list(look.changes)

        def change(action: Action, part: Part, name: str, *problems: Problem) -> None:
            changes.append(PolicyChange(action, name, target, part.scope, network.policy, problems))

        if not look.usable:
            return changes
        if record.refused == network.id and not asked:
            for part in look.usable:
                name = look.mine[part.scope].name if part.scope in look.mine else ""
                change(Action.REFUSED, part, name, *([record.reason] if record.reason is not None else []))
            return changes

        parts = {part.scope: part for part in look.usable}
        machine, users, new = parts.get(Scope.MACHINE), parts.get(Scope.USER), None
        was_aside = self._profiles.covering(target, stored) is not None
        before = next((p for p in stored if p.target == target and self._is_connected(p)), None)
        # There must be a login, and nobody has one here now: the PC is waiting for an answer, or the cable has worked without
        # a login so far. No answer says nothing about new settings then, and those from before mustn't come back for it.
        waits = not network.optional and (before is None or not self._profiles.status(before).has_used_login)
        earlier, was_tested = record.current, record.tested
        if machine is not None:
            old = look.mine.get(Scope.MACHINE)
            had = old is not None and self._profiles.status(old).state is not State.NOT_CONFIGURED
            with self._made(target, network, machine, old) as profile:
                missing = self._error_for(machine, profile)
                try:
                    if missing is not None:
                        if not had:  # so that the certificate is listed, and requested again in the daily run
                            self._profiles.save(profile, connect=False, build=lambda _connector, _settings: None)
                            record.current, record.tested = network, False
                        raise missing
                    changed = self._put_to_use(profile, lambda: self._profiles.save(profile, connect=had and not waits))
                    if had and not changed and record.refused == network.id:  # an administrator asked for another try
                        error = self._log_in(old, record)
                        if error is not None:
                            raise error
                except PardusConnectorError as error:
                    was_in_use = before is not None and had and before.name == profile.name
                    if had and self._is_wrong(error, was_in_use):  # its previous settings are back (Q39)
                        self._refuse(target, record, network, error)
                        change(Action.REFUSED, machine, profile.name, *_problems(error))
                        return changes
                    if not had and self._profiles.status(profile).state is not State.NOT_CONFIGURED:
                        self._profiles.delete(profile.name)  # half of a connection helps nobody
                    log.error("the Group Policy %s can't be used for %s yet: %s", network.policy, target, error)
                    change(Action.UNUSABLE, machine, profile.name, *_problems(error))
                    return changes
                if not had or (waits and changed):
                    new = replace(profile, settings=self._profiles.load(profile.name).settings)
                change((Action.CHANGED if changed else Action.SAME) if had else Action.CREATED, machine, profile.name)
                if not had:
                    record.tested = False
                elif record.current is None or record.current.id != network.id:
                    record.tested = self._profiles.status(profile).is_logged_in
        elif record.current is None or record.current.id != network.id:
            record.tested = False
        record.current = network
        if record.tested:
            self._worked(record)

        for profile in self._left_out(look, network):
            self._profiles.delete(profile.name)
            changes.append(self._removed(profile))
        if users is not None:
            old = look.mine.get(Scope.USER)
            with self._made(target, network, users, old) as profile:
                try:
                    changed = self._profiles.save(profile, connect=False)
                except PardusConnectorError as error:
                    log.error("the Group Policy %s can't be used for people on %s: %s", network.policy, target, error)
                    change(Action.UNUSABLE, users, profile.name, *_problems(error))
                else:
                    if changed:
                        self._switcher.changed(profile)
                        if waits:
                            self._switcher.disconnect(profile)  # who is at the screen has to log in now too, or again
                    change((Action.CHANGED if changed else Action.SAME) if old else Action.CREATED, users, profile.name)

        if new is not None:
            error = self._log_in(new, record)
            if error is not None:
                if self._is_wrong(error, before is not None, waits) and self._go_back(
                    target, record, network, error, earlier if had else None, was_tested
                ):
                    brought = (Action.CREATED, Action.CHANGED)
                    return [
                        replace(each, action=Action.REFUSED, problems=_problems(error)) if each.action in brought else each
                        for each in changes
                    ]
                changes = [
                    replace(each, problems=_problems(error)) if each.scope is Scope.MACHINE and each.name == new.name else each
                    for each in changes
                ]
        self._switcher.set_aside()
        return changes + self._asides(target, look.own, was_aside, network.policy)

    def _is_connected(self, profile: Profile) -> bool:
        return self._profiles.status(profile).state is State.CONNECTED

    def _log_in(self, profile: Profile, record: _Record) -> PardusConnectorError | None:
        """Connect with the machine's new profile, if it is its turn. Return why that doesn't work."""
        if not self._switcher.connects(profile.target, profile.owner):
            return None  # somebody is at the screen with their own login
        try:
            self._switcher.connect(profile)
        except PardusConnectorError as error:
            return error
        status = self._profiles.status(profile)
        if status.is_logged_in:
            self._worked(record)
        elif status.refused:  # the port is open for everyone, so the cable works all the same
            return AuthenticationFailed(interface=profile.target.name, reason=status.reason or backends_utils.REFUSED)
        return None

    @staticmethod
    def _worked(record: _Record) -> None:
        record.tested, record.worked, record.refused, record.reason = True, record.current, "", None

    @staticmethod
    def _is_wrong(error: PardusConnectorError, worked_before: bool, without_login: bool = False) -> bool:
        """Whether the settings are to blame for a login that failed.

        They are if the network refused it, or this PC the server, and also if the same network worked just before. Where
        nothing worked, or it worked ``without_login``, no answer says nothing about them.
        """
        if without_login and isinstance(error, AuthenticationTimeout):
            return False
        return isinstance(error, AuthenticationFailed) or (worked_before and isinstance(error, backends_utils.LOGIN_ERRORS))

    def _refuse(self, target: Target, record: _Record, network: NetworkPlan, error: PardusConnectorError) -> None:
        log.error("the settings of the Group Policy %s don't work on %s, so they aren't tried again until they change: %s", network.policy, target, error)  # fmt: skip
        record.refused, record.reason = network.id, _problem(error)

    def _go_back(
        self,
        target: Target,
        record: _Record,
        network: NetworkPlan,
        error: PardusConnectorError,
        earlier: NetworkPlan | None = None,
        was_tested: bool = True,
    ) -> bool:
        """The policy's new settings don't work: use what worked before them. Return ``False`` if there is nothing.

        That is what logged in last. ``earlier`` is for settings that were in use without a login.
        """
        self._refuse(target, record, network, error)
        if earlier is None:
            earlier, was_tested = record.worked, True
        here = [profile for profile in self._profiles.stored() if profile.target == target]
        mine = {profile.scope: profile for profile in here if profile.policy is not None}
        if earlier is not None and earlier.id != network.id:
            log.warning("%s: going back to the settings that the Group Policy %s had before", target, earlier.policy)
            record.current, record.tested = earlier, was_tested
            for part in earlier.parts:
                with self._made(target, earlier, part, mine.pop(part.scope, None)) as profile:
                    try:
                        # First only stored: they are better than the wrong ones, also if nobody answers now.
                        self._put_to_use(profile, lambda each=profile: self._profiles.save(each, connect=False))
                        if part.scope is Scope.MACHINE and self._switcher.connects(target, profile.owner):
                            self._switcher.connect(profile)
                    except PardusConnectorError as problem:
                        log.error("%s: the settings from before don't work either: %s", target, problem)
            for profile in mine.values():
                self._profiles.delete(profile.name)
            return True
        if any(profile.policy is None for profile in here):
            log.warning("%s: going back to the profiles that somebody made", target)
            record.current, record.tested = None, False
            self._delete(mine.values())
            return True
        record.tested = False
        return False

    def _remove(self, target: Target, here: list[Profile]) -> list[PolicyChange]:
        """No policy sets up this network any more: remove its profiles, and use those from before them again (Q109)."""
        mine, own = [p for p in here if p.policy is not None], [p for p in here if p.policy is None]
        log.info("%s: no Group Policy sets it up any more", target)
        was_aside, policy = self._profiles.covering(target, here) is not None, mine[0].policy or ""
        self.known.records.pop(target, None)
        self._delete(mine)
        return [*(self._removed(profile) for profile in mine), *self._asides(target, own, was_aside, policy)]

    def _delete(self, mine: Iterable[Profile]) -> None:
        """Delete the policy's profiles for a network, and connect with the machine's from before."""
        targets = set()
        for profile in mine:
            targets.add(profile.target)
            self._profiles.delete(profile.name)
        self._switcher.set_aside()
        for profile in self._profiles.stored():
            if profile.target not in targets or profile.policy is not None or profile.scope is not Scope.MACHINE:
                continue
            if self._profiles.status(profile).state is State.NOT_CONFIGURED or not self._switcher.connects(profile.target, profile.owner):  # fmt: skip
                continue
            try:
                # The policy may have got a new certificate that this one uses too, and it still has the old one.
                if not self._put_to_use(profile, lambda each=profile: self._profiles.apply(each)):
                    self._switcher.connect(profile)
            except PardusConnectorError as error:
                log.error("profile %s doesn't connect: %s", profile.name, error)

    def settle(self) -> bool:
        """See how the profiles do that haven't logged in yet, and set up a socket that is new. Return whether anything changed."""
        known, changed = self.known, False
        if known.cable is not None and known.cable.parts:
            changed |= self._set_up_new_sockets(known.cable)
        for target, record in list(known.records.items()):
            if record.current is None or (record.tested and not record.refused):
                continue
            mine = {p.scope: p for p in self._profiles.stored() if p.target == target and p.policy is not None}
            profile = mine.get(Scope.MACHINE) or mine.get(Scope.USER)
            if profile is None:
                continue
            status, is_current = self._profiles.status(profile), record.refused != record.current.id
            if status.is_logged_in and (not record.tested or not is_current):
                log.info("%s: logged in with the settings of the Group Policy %s", target, record.current.policy)
                self._worked(record)
                self._note(target, None)
                changed = True
            elif not record.tested and is_current and _is_to_blame(profile, status):
                error = AuthenticationFailed(interface=target.name, reason=status.reason or backends_utils.REFUSED)
                self._go_back(target, record, record.current, error)
                self._note(target, error)
                changed = True
        if changed:
            _store(known)
        return changed

    def _note(self, target: Target, error: PardusConnectorError | None) -> None:
        """The settings that are listed for a network turned out to be wrong, or right if there is no ``error``."""
        changes = []
        for each in self.known.changes:
            if each.target == target and error is not None and each.action in (Action.CREATED, Action.CHANGED, Action.SAME):
                each = replace(each, action=Action.REFUSED, problems=(_problem(error),))
            elif each.target == target and error is None and each.action is not Action.UNUSABLE:
                each = replace(each, action=Action.SAME if each.action is Action.REFUSED else each.action, problems=())
            changes.append(each)
        self.known.changes = tuple(changes)

    def _set_up_new_sockets(self, network: NetworkPlan) -> bool:
        stored = self._profiles.stored()
        there = {profile.target for profile in stored if profile.policy is not None} | set(self.known.records)
        new = [target for target, real in self._profiles.cables().items() if real and target not in there]
        for target in new:
            log.info("%s is new, and the Group Policy %s is for every socket", target, network.policy)
            self.known.changes = (*self.known.changes, *self._bring(target, network, stored, asked=False))
        return bool(new)

    # --- a profile from a part ---------------------------------------------------------------------------------

    @contextmanager
    def _made(self, target: Target, network: NetworkPlan, part: Part, old: Profile | None = None) -> Iterator[Profile]:
        """The profile for a part. Its files are there for as long as the block runs."""
        with self._settings(part) as settings:
            yield Profile(
                name=old.name if old is not None else self._name(target, part.scope), target=target, scope=part.scope,
                connector=part.connector, settings=settings, policy=network.policy, optional=network.optional,
            )  # fmt: skip

    @staticmethod
    @contextmanager
    def _settings(part: Part) -> Iterator[dict[str, object]]:
        """A part's settings, with its certificates in files that only root can read, for as long as the block runs."""
        Path(root_utils.RUNTIME_DIR).mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root_utils.RUNTIME_DIR, prefix=utils.RECEIVED_FILES) as directory:
            settings = dict(part.settings)
            for name, pem in part.files.items():
                path = Path(directory, name).with_suffix(".pem")
                path.write_text(pem, encoding="ascii")
                settings[name] = str(path)
            yield settings

    def _name(self, target: Target, scope: Scope) -> str:
        """A name that no other profile has, such as ``policy-eno1-pc`` or ``policy-wifi-Corp-users``."""
        network = Fixer.to_name_part(target.name)
        if target.kind is TargetKind.WIFI:
            network = f"wifi-{network}"
        name = f"policy-{network}-{'pc' if scope is Scope.MACHINE else 'users'}"
        names, number, found = set(self._profiles.names()), 2, name
        while found in names:
            found, number = f"{name}-{number}", number + 1
        return found


def _is_to_blame(profile: Profile, status) -> bool:  # type: ignore[no-untyped-def]
    """Whether a login that failed later says something about the policy's settings. A person's refused login doesn't."""
    if profile.scope is Scope.MACHINE:
        return status.is_wrong
    return status.is_wrong and not status.refused


def _content(path: object) -> bytes | None:
    if Connector.is_missing(path):
        return None
    try:
        return Path(str(path)).read_bytes()
    except OSError:
        return b""


# --- when ----------------------------------------------------------------------------------------------


class Follower:
    """Looks at the policies in a thread of its own: when the daemon starts, and then as often as Windows does.

    ``follow`` does it, and returns whether the domain has answered. If it
    hasn't, that is repeated, at the latest when something about the network
    has changed (``wake``).
    """

    def __init__(self, follow: Callable[[], bool], clock: Callable[[], float] = time.monotonic) -> None:
        self._follow = follow
        self._clock = clock
        self._woken = threading.Event()
        self._tries = 0  # that failed one after another
        self._last = 0.0  # when it was last tried
        self._due = 0.0

    def start(self) -> None:
        threading.Thread(target=self._run, name="group policy", daemon=True).start()

    def wake(self) -> None:
        self._woken.set()

    def hurry(self) -> None:
        """The PC may have joined a domain just now, or left it."""
        self._due = 0.0
        self._tries = 0
        self._woken.set()

    def _run(self) -> None:
        woken = self._woken.wait()  # until NetworkManager is there
        while True:
            self._woken.clear()
            woken = self._woken.wait(self.turn(woken))

    def turn(self, woken: bool = False) -> float:
        """Look at the policies if it is time. Return in how many seconds it is next."""
        now = self._clock()
        if woken and self._tries:  # the domain didn't answer, but may now
            self._due = min(self._due, self._last + utils.POLICY_PAUSE)
        if now >= self._due:
            self._last = now
            try:
                answered = self._follow()
            except Exception:
                log.exception("following Group Policy failed")
                answered = False
            now = self._clock()
            if answered:
                self._tries, self._due = 0, now + utils.POLICY_REFRESH + random.uniform(0, utils.POLICY_REFRESH_SPREAD)
            else:
                self._due = now + utils.POLICY_RETRY[min(self._tries, len(utils.POLICY_RETRY) - 1)]
                self._tries += 1
        return max(self._due - self._clock(), 0)
