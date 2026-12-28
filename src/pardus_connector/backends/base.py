"""The supplicant backend base class (todo.md 2.2).

A backend applies ``EapSettings`` from a connector to the system and reports
status. It knows nothing about how the settings were obtained.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass

from pardus_connector.backends import utils
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.connectors import EapSettings, Login
from pardus_connector.connectors.utils import Scope
from pardus_connector.utils import Checker


@dataclass(frozen=True)
class Target:
    """What a profile is for: a wired interface or a Wi-Fi network (todo.md 1.7)."""

    kind: TargetKind
    name: str  # the interface for wired, the SSID for Wi-Fi

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", TargetKind(self.kind))
        if not self.name or any(c in self.name for c in "\n\r\0"):
            raise ValueError("a target needs a name without line breaks")
        if self.kind is TargetKind.WIFI and len(self.name.encode()) > 32:
            raise ValueError("an SSID is at most 32 bytes")

    @classmethod
    def wired(cls, interface: str) -> "Target":
        return cls(TargetKind.WIRED, interface)

    @classmethod
    def wifi(cls, ssid: str) -> "Target":
        return cls(TargetKind.WIFI, ssid)

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass(frozen=True)
class Owner:
    """Who a profile is for (Q45, Q46): the machine, one named user, or any user.

    Each owner of a target gets its own profile in the backend, with its own
    settings and secrets, so switching between machine and user never
    overwrites a secret (Q45). For the same reason a profile from a Group
    ``policy`` (#129) is another one than the profile that somebody made, which
    comes back as it was when the policy is gone (Q109).
    """

    scope: Scope
    user: str | None = None  # a user profile's account; None means any user
    policy: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "scope", Scope(self.scope))
        if self.scope is Scope.MACHINE and self.user is not None:
            raise ValueError("a machine profile has no user")
        if self.policy and self.user is not None:
            raise ValueError("a Group Policy names no user")
        if self.user is not None and not Checker.is_user_name(self.user):
            raise ValueError("a user name can't be empty or hold ':', '/', spaces or control characters")

    @classmethod
    def machine(cls) -> "Owner":
        return cls(Scope.MACHINE)

    @classmethod
    def for_user(cls, user: str | None = None) -> "Owner":
        """A named user's profile, or with ``None`` the profile for any user."""
        return cls(Scope.USER, user)

    def __str__(self) -> str:
        whose = "machine" if self.scope is Scope.MACHINE else f"user:{self.user or '*'}"
        return f"{whose}+policy" if self.policy else whose


@dataclass(frozen=True)
class Status:
    state: State
    reason: str = ""
    refused: bool = False  # the last login failed because the network refused it, not because nobody answered

    @property
    def has_used_login(self) -> bool:
        """Whether it is connected, and with a login. A cable may also work without one (Q108)."""
        return self.state is State.CONNECTED and self.reason not in (utils.NO_LOGIN, utils.LOGIN_REFUSED)

    @property
    def is_logged_in(self) -> bool:
        """Whether the network let this PC in by its login, and hasn't refused it since."""
        return self.has_used_login and not self.reason and not self.refused

    @property
    def is_wrong(self) -> bool:
        """Whether the last login failed for a reason that stays: the network refused it, or this PC the server."""
        return self.refused or self.reason.startswith(utils.SERVER_NOT_ACCEPTED)


@dataclass(frozen=True)
class Network:
    """A network that a profile can be for, as the PC sees it now (#117)."""

    target: Target
    available: bool  # False while the cable is out
    is_8021x: bool | None = None  # of a Wi-Fi network. A switch doesn't tell beforehand, so None for a cable


class Backend(ABC):
    """Base class of every supplicant backend.

    A target has one backend profile per owner (Q45): the machine's, and one
    for each user profile.
    """

    @abstractmethod
    def apply(
        self, target: Target, owner: Owner, settings: EapSettings, connect: bool = True, aside: bool = False
    ) -> bool:
        """Create or update the profile of ``owner`` for ``target``, and connect with it. Return whether anything changed.

        Running it again with the same settings changes nothing. With
        ``connect=False`` the settings are only stored, for example while
        another owner's profile is in use. A mistake in them then shows only
        when they are used, and the previous settings aren't put back.

        With ``aside``, which goes with ``connect=False``, the profile is set
        aside, or stays so (``set_aside``).

        Settings with a ``person`` hold the password of their login to the PC,
        or their certificate: only they may use the profile, and it is never backed up.
        """

    @abstractmethod
    def remove(self, target: Target, owner: Owner, back_up: bool = True) -> bool:
        """Delete the profile of ``owner`` for ``target``, leaving the connection to the system. Return whether one existed.

        ``back_up=False`` is for one that is from a login to the PC.
        """

    @abstractmethod
    def connect(self, target: Target, owner: Owner, after_refusal: bool = False) -> bool:
        """Connect with the stored profile of ``owner``, whatever ``target`` is connected with now.

        ``after_refusal`` says that the network has just refused another login.
        A switch may ignore the PC for a while then, so it takes more asking.

        Return ``False`` if ``target`` isn't there: the cable is out or the
        network is out of range. Raises the 802.1X error if it fails.
        """

    @abstractmethod
    def disconnect(self, target: Target, owner: Owner) -> None:
        """Stop using the profile of ``owner``, if it is in use. What is used instead is left to the system."""

    @abstractmethod
    def set_aside(self, target: Target, owner: Owner, aside: bool) -> bool:
        """Keep the profile of ``owner`` from being used, or let it be used again. Return whether anything changed.

        Its settings and secrets stay, for when the Group Policy that came
        before it is gone (Q109). It is disconnected if it is in use.

        One that somebody made also gets what an earlier version didn't set,
        without connecting it again.
        """

    @abstractmethod
    def cables(self) -> dict[Target, bool]:
        """The PC's cable interfaces, and for each whether a Group Policy for cable is about it (#129).

        It isn't about those of virtual devices, nor about one that belongs to something bigger, such as a bridge.
        One that NetworkManager doesn't manage is missing, as if it were unplugged: that can last only a moment.
        """

    @abstractmethod
    def can_connect(self, target: Target) -> bool:
        """Whether ``target`` is there and connecting to it takes the device from no other network."""

    @abstractmethod
    def status(self, target: Target, owner: Owner) -> Status:
        """Report the state of the profile of ``owner`` for ``target``."""

    @abstractmethod
    def networks(self) -> list[Network]:
        """The networks to choose from for a profile: the cable interfaces, then the Wi-Fi networks in range, the strongest first.

        It may look for Wi-Fi networks first, which takes some seconds. A
        network without a name (a hidden one) is left out.
        """

    @abstractmethod
    def stored_secrets(self, target: Target, owner: Owner) -> dict[str, str]:
        """The secrets stored in that profile, by ``EapSettings`` field name (``password``, ``private_key_password``).

        Secrets live only in the backend's profile (Q44), so a later ``apply``
        without them, such as the daily run, gets them from here. Secrets that
        aren't stored are left out; no profile gives an empty dict.
        """

    @abstractmethod
    def stored_login(self, target: Target, owner: Owner) -> Login | None:
        """The login to the PC that profile was made from, with its password or certificate, or ``None`` if there is no such profile.

        Only asked about a profile that was made from a login: another one doesn't say whose password it has.
        """

    def checks_private_files(self) -> bool | None:
        """Whether a named user's profile works only with files that user can read (CVE-2025-9615, #83).

        ``None`` when it can't be told. A backend without such a check keeps this.
        """
        return None
