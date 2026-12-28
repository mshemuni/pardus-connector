"""What people read about the 802.1X settings in Group Policy (#125): what the policies say, and which profile each gives."""

from collections.abc import Iterable, Mapping

from pardus_connector.backends.utils import TargetKind
from pardus_connector.client import Action, ConnectorInfo, PolicyChange, PolicyReport, PolicyState
from pardus_connector.connectors import Problem
from pardus_connector.connectors.utils import EapMethod, Scope
from pardus_connector.frontends import authorities
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork
from pardus_connector.group_policy.scope import GroupPolicy
from pardus_connector.group_policy.utils import Reason
from pardus_connector.i18n import N_

_REASONS = {
    Reason.BLOCKED: N_("an organizational unit of this PC takes no policies from above"),
    Reason.OTHER_DOMAIN: N_("it is from another domain, which pardus-connector doesn't read"),
    Reason.UNREADABLE: N_("this PC may not read it, or it doesn't exist any more"),
    Reason.DISABLED: N_("its settings for computers are switched off"),
    Reason.EMPTY: N_("it has no settings for computers"),
    Reason.NOT_ALLOWED: N_("it isn't meant for this PC, because of the groups it is limited to"),
    Reason.UNCLEAR: N_("its permissions can't be understood, so it counts as not meant for this PC"),
    Reason.OVERRIDDEN: N_("another policy with the same kind of settings counts more"),
}
# What became of a profile, or would (#129).
_ACTIONS = {
    Action.CREATED: N_("new"),
    Action.CHANGED: N_("changed"),
    Action.SAME: N_("as before"),
    Action.REMOVED: N_("removed, because no policy sets it up any more"),
    Action.ASIDE: N_("set aside, because the policy's profile is used"),
    Action.BACK: N_("in use again"),
    Action.REFUSED: N_("not used, because it didn't work; it is tried again once the policy changes, or with `pardus-connector policy update`"),
    Action.UNUSABLE: N_("can't be used as it is"),
}
_METHODS = {EapMethod.TLS: N_("a certificate (EAP-TLS)"), EapMethod.PEAP: N_("a password (PEAP with MSCHAPv2)")}


def summary(texts: Texts, report: PolicyReport) -> list[str]:
    """Who was asked, and what that knows about this PC."""
    _ = texts.text
    site = N_("it has none") if report.site == "" else N_("unknown")
    lines = [
        _(N_("Domain controller: {controller}"), controller=report.controller),
        _(N_("This PC in Active Directory: {place}"), place=report.computer),
        _(N_("Site: {site}"), site=report.site or _(site)),
    ]
    if report.enrollment is not None:
        does = N_("PCs request certificates by themselves: yes, says the policy {policy}")
        does_not = N_("PCs request certificates by themselves: no, says the policy {policy}")
        lines.append(_(does if report.enrollment else does_not, policy=report.enrollment_policy))
    return [*lines, *_problems(texts, N_("Not known: {reason}"), report.problems)]


def network(texts: Texts, item: PolicyNetwork) -> tuple[str, list[str]]:
    """A network's heading, and what the policy says about it."""
    _, settings = texts.text, item.settings
    if settings.kind is TargetKind.WIRED:
        title = _(N_("Cable"))
    else:
        title = _(N_("Wi-Fi: {names}"), names=", ".join(settings.ssids) or settings.label or "?")
    lines = [_(N_("Policy: {policy}"), policy=policy(texts, item.policy))]
    if settings.method is not None:
        lines.append(_(N_("Login with: {method}"), method=_(_METHODS[settings.method])))
    if settings.anonymous_identity:
        lines.append(_(N_("Name before the encryption: {name}"), name=settings.anonymous_identity))
    if settings.server_names:
        lines.append(_(N_("Names of the RADIUS server: {names}"), names=", ".join(settings.server_names)))
    if settings.enforced:
        lines.append(_(N_("Where the switch doesn't ask for a login, the cable doesn't work")))
    lines += [_(N_("Trusted CA for it, SHA-1: {fingerprint}"), fingerprint=each) for each in settings.roots]
    lines += _problems(texts, N_("Can't be used as it is: {reason}"), settings.problems)
    if settings.unused:
        lines.append(_(N_("Settings that pardus-connector doesn't use: {settings}"), settings="; ".join(settings.unused)))
    return title, lines


def profile(texts: Texts, item: PlannedProfile, connectors: Mapping[str, ConnectorInfo]) -> tuple[str, list[str]]:
    """A profile's heading, and its settings."""
    _, info = texts.text, connectors.get(item.connector)
    owner = _(N_("the machine")) if item.scope is Scope.MACHINE else _(N_("any user"))
    fields = {field.name: field for field in info.fields} if info is not None else {}

    def line(name: str, value: str) -> str:
        field = fields.get(name)
        return f"{info.text(field.label, texts.language)} ({name}): {value}" if info and field else f"{name}: {value}"

    lines = [line(name, texts.value(value)) for name, value in item.settings.items()]
    lines += [line(name, authorities.certificate(texts, each)) for name, items in item.certificates.items() for each in items]
    lines += _problems(texts, N_("Missing: {reason}"), item.problems)
    return _(N_("Profile for {owner}, connector {connector}"), owner=owner, connector=item.connector), lines


def policy(texts: Texts, item: GroupPolicy) -> str:
    """A policy's name with where it is linked, such as ``802.1X (linked to OU=Lab,DC=example,DC=org)``."""
    enforced = N_("{policy} (linked to {place}, enforced)")
    return texts.text(enforced if item.enforced else N_("{policy} (linked to {place})"), policy=item.name, place=item.place)


def others(texts: Texts, report: PolicyReport, everything: bool = False) -> list[str]:
    """The policies that aren't used, each with the reason.

    Without ``everything``, only those that are about cable or Wi-Fi, or could
    be: what is in one that this PC can't read isn't known.
    """
    _, lines = texts.text, []
    for each in report.policies:
        unknown = each.reason in (Reason.OTHER_DOMAIN, Reason.UNREADABLE)
        if each.reason is not None and (each.kinds or unknown or everything):
            reason = _REASONS[each.reason]
        elif everything and not each.kinds:
            reason = N_("it has no settings for cable or Wi-Fi")
        else:
            continue
        lines.append(f"{policy(texts, each)}: {_(reason)}")
    return lines


def change(texts: Texts, item: PolicyChange) -> tuple[str, list[str]]:
    """What following Group Policy did to a profile, or would do, and why (#129)."""
    _ = texts.text
    owner = _(N_("the machine")) if item.scope is Scope.MACHINE else _(N_("any user"))
    lines = [_(N_("Network: {network}"), network=texts.network(item.target)), _(N_("For: {owner}"), owner=owner)]
    if item.policy:
        lines.append(_(N_("Policy: {policy}"), policy=item.policy))
    lines += [_(N_("Reason: {reason}"), reason=reason) for reason in dict.fromkeys(each.message(texts.language) for each in item.problems)]
    name = item.name or _(N_("A profile"))
    return f"{name}: {_(_ACTIONS[item.action])}", lines


def state(texts: Texts, item: PolicyState) -> list[str]:
    """When the policies were read, and what isn't known about them."""
    if not item.follows:
        return [texts.text(N_("An administrator switched off that networks are set up from Group Policy."))]
    lines = [texts.text(N_("Group Policy was last read on {time}."), time=Fixer.to_local_time(item.read))] if item.read else []
    if item.problem is not None:
        lines.append(texts.text(N_("Group Policy can't be read now: {reason}"), reason=item.problem.message(texts.language)))
    return [*lines, *_problems(texts, N_("Not known: {reason}"), item.problems)]


def warnings(texts: Texts, item: PolicyState) -> list[str]:
    """What an administrator should know about networks that a policy sets up, for ``check``."""
    if not item.follows:
        return []
    found = []
    if item.problem is not None:
        since = Fixer.to_local_time(item.read) if item.read else texts.text(N_("never"))
        found.append(texts.text(N_("Warning: Group Policy can't be read, so profiles from it stay as they are: {reason} (last read: {time})"), reason=item.problem.message(texts.language), time=since))  # fmt: skip
    found += _problems(texts, N_("Warning: not everything about Group Policy is known: {reason}"), item.problems)
    for each in item.changes:
        reason = "; ".join(dict.fromkeys(problem.message(texts.language) for problem in each.problems))
        if not reason:
            continue
        owner = texts.text(N_("the machine")) if each.scope is Scope.MACHINE else texts.text(N_("any user"))
        found.append(texts.text(N_("Warning: the Group Policy {policy} can't be used for {network}, {owner}: {reason}"), policy=each.policy, network=texts.network(each.target), owner=owner, reason=reason))  # fmt: skip
    return found


def _problems(texts: Texts, template: str, problems: Iterable[Problem]) -> list[str]:
    return [texts.text(template, reason=problem.message(texts.language)) for problem in problems]
