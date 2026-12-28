"""What to do about the policies that ``reader`` found: which networks get which profiles, and what stays as it is (#129).

As on Windows, a network that a policy sets up gets the policy's profiles, and
loses them once the policy is gone. The difference matters between a domain
that clearly has nothing for this PC, and one of which that isn't known. In the
second case everything stays: a policy that can't be understood must never take
a PC off its network.

Nothing here changes the PC. ``pardus_connector.daemon.following`` does.
"""

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from pardus_connector.backends import Target
from pardus_connector.backends.utils import TargetKind
from pardus_connector.connectors import Connector, Problem
from pardus_connector.connectors.enrolled import RequestedCertificate
from pardus_connector.connectors.utils import Scope
from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork, PolicyReport
from pardus_connector.i18n import N_
from pardus_connector.presets import Defaults

CHECK_SERVER = "check_server"


@dataclass(frozen=True)
class Part:
    """A profile that a policy gives, for the machine or for any user."""

    scope: Scope
    connector: str
    settings: Mapping[str, object] = field(default_factory=dict, hash=False)
    files: Mapping[str, str] = field(default_factory=dict, hash=False)  # certificates in PEM, by setting


@dataclass(frozen=True)
class NetworkPlan:
    """What a policy makes of one network."""

    kind: TargetKind
    ssid: str  # empty for the cable, which is every socket of the PC
    policy: str  # its name
    optional: bool = False  # the cable also works where nothing asks for 802.1X (Q108)
    parts: tuple[Part, ...] = ()  # the machine's first
    # The logins that the policy has too, but that can't be made now, and why. An earlier profile for them stays.
    unusable: Mapping[Scope, tuple[Problem, ...]] = field(default_factory=dict, hash=False)

    @property
    def id(self) -> str:
        """Another one means that the settings are others, so what didn't work before may work now."""
        parts = [[p.scope.value, p.connector, dict(p.settings), dict(p.files)] for p in self.parts]
        # Which domain controller has answered says nothing about the network.
        for part in parts:
            part[2].pop("controller", None)  # type: ignore[union-attr]
        text = json.dumps([self.kind.value, self.ssid, self.optional, parts], sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def covers(self, target: Target) -> bool:
        return target.kind is self.kind and (self.kind is TargetKind.WIRED or target.name == self.ssid)


@dataclass(frozen=True)
class Plan:
    """What the policies make of this PC's networks. Without anything, they clearly don't set up any."""

    networks: tuple[NetworkPlan, ...] = ()
    unknown: frozenset[TargetKind] = frozenset()  # it isn't known which networks there are, so no profile is removed
    problems: tuple[Problem, ...] = ()  # what isn't known

    def of(self, target: Target) -> NetworkPlan | None:
        return next((network for network in self.networks if network.covers(target)), None)


def make_plan(
    report: PolicyReport,
    connectors: Mapping[str, type[Connector]],
    defaults: Callable[[type[Connector], TargetKind], Defaults],
) -> Plan:
    """What to do about a report. An administrator's ``defaults`` (#128) fill in what the policies don't say."""
    if report.site is None:  # a policy for the site could count more
        return Plan(unknown=frozenset(TargetKind), problems=report.problems)
    networks, unknown = [], set()
    for each in report.networks:
        settings = each.settings
        if settings.nothing:
            continue
        ssids = ("",) if settings.kind is TargetKind.WIRED else settings.ssids
        if settings.problems and not (settings.kind is TargetKind.WIFI and ssids):
            unknown.add(settings.kind)  # also when it isn't told which Wi-Fi network it is
        for ssid in ssids:
            if not any(n.kind is settings.kind and n.ssid == ssid for n in networks):  # the first one counts
                networks.append(_network(each, ssid, report, connectors, defaults))
    return Plan(tuple(networks), frozenset(unknown), report.problems)


def _network(
    network: PolicyNetwork,
    ssid: str,
    report: PolicyReport,
    connectors: Mapping[str, type[Connector]],
    defaults: Callable[[type[Connector], TargetKind], Defaults],
) -> NetworkPlan:
    settings, parts, unusable = network.settings, [], {}
    for scope in settings.logins or tuple(Scope):
        planned = next((each for each in network.profiles if each.scope is scope), None)
        cls = connectors.get(planned.connector) if planned is not None else None
        problems = [*settings.problems, *(planned.problems if planned is not None else ())]
        if planned is not None and cls is None:
            problems.append(Problem("connector", N_("no connector named {connector} is installed"), {"connector": planned.connector}))
        given = defaults(cls, settings.kind) if cls is not None else Defaults()
        problems += [*given.problems, *(_enrollment_problems(report) if cls and issubclass(cls, RequestedCertificate) else ())]
        if problems or planned is None or cls is None:
            unusable[scope] = tuple(problems)
        else:
            parts.append(_part(planned, cls, given))
    name = network.policy.name or network.policy.guid
    optional = settings.kind is TargetKind.WIRED and not settings.enforced
    return NetworkPlan(settings.kind, ssid, name, optional, tuple(parts), unusable)


def _part(planned: PlannedProfile, cls: type[Connector], given: Defaults) -> Part:
    files = {name: "".join(each.pem for each in certificates) for name, certificates in planned.certificates.items()}
    settings = {name: value for name, value in given.values.items() if name not in files} | dict(planned.settings)
    if any(each.name == CHECK_SERVER for each in cls.fields):
        settings[CHECK_SERVER] = True  # never off because of a policy, nor in a policy's profile because of a default
    return Part(planned.scope, planned.connector, settings, files)


def _enrollment_problems(report: PolicyReport) -> list[Problem]:
    """Why no certificate is requested for this PC (Q111). A policy has to switch that off; without one it is on."""
    if report.enrollment is False:
        message = N_("it needs a certificate, but the policy {policy} says that PCs don't request certificates by themselves")
        return [Problem("certificate", message, {"policy": report.enrollment_policy})]
    if report.enrollment is None:
        return [problem for problem in report.problems if problem.field == "files"]
    return []
