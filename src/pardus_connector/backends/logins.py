"""The last 802.1X result of each NetworkManager profile (Q58).

NetworkManager clears the reason as soon as a connection fails, so asking it
afterwards is too late (#29). Its D-Bus signals do carry the reason. The daemon
listens to them with ``LoginWatcher``, which notes each result in ``Logins``,
and the NetworkManager backend's ``status()`` reads it from there. Logins that
NetworkManager starts by itself count too, not only those from ``apply``. A
login that the backend ends itself, because the network refused it, is no
failure to NetworkManager, so the backend notes that one.

A switch may ask a PC that is connected to log in again. If it refuses that, NetworkManager doesn't notice and
says "connected" for ever (seen on 1.52, #108). Only wpa_supplicant's signal tells, so ``LoginWatcher`` follows
that too.

wpa_supplicant 2.10 ignores a refusal that comes after the TLS handshake, and calls the login a success when the switch
then says nothing for 60 seconds (#150). NetworkManager believes that. The signal comes for each answer of the network,
so the last one counts: after a refusal, no login has worked, whatever NetworkManager and wpa_supplicant say.
The backend also ends a person's login with it (#153).

A cable that a Group Policy sets up may work without a login (Q108). NetworkManager then goes on when nobody has let
the PC in for a while, refused or not, so for such a cable an address says nothing about the login. wpa_supplicant knows.

On a cable that must have a login, NetworkManager waits for ever (``utils.NO_TIME_LIMIT``), so no signal says that it
failed. ``LoginWatcher`` then looks itself, as often as NetworkManager would otherwise start anew.

Results are kept in memory: after a restart, a profile has none until its next login.
"""

import logging
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial

from pardus_connector import utils as root_utils
from pardus_connector.backends import utils
from pardus_connector.backends.supplicant import SupplicantLog, is_logged_in, read_supplicant_log, refusal, refuses_us

log = logging.getLogger(__name__)

class _Failure:
    """One failed login. Its reason, and whether the network refused it, may be filled in a moment later.

    ``let_in`` is whether an earlier login of the same connection worked.
    """

    def __init__(self, reason: str, refused: bool = False, let_in: bool = False) -> None:
        self.reason = reason
        self.refused = refused
        self.let_in = let_in


class Logins:
    """The last result by profile UUID. Any thread may use it.

    ``changed`` is called after each result that is another one than before: a status has it (#117).
    """

    def __init__(self, changed: Callable[[], None] = lambda: None) -> None:
        self._changed = changed
        self._lock = threading.Lock()
        self._failures: dict[str, _Failure] = {}
        self._refusals: dict[str, _Failure] = {}  # the network's last answer, which NetworkManager may not know of
        # Whom to tell that the network refused a login, and the refusal that was known before that login.
        self._waiting: dict[str, tuple[Callable[[str], None], _Failure | None]] = {}

    def failed(self, uid: str, reason: str, refused: bool = False) -> _Failure:
        failure = _Failure(reason, refused)
        with self._lock:
            self._failures[uid] = failure
        self._changed()
        return failure

    def explain(self, failure: _Failure, reason: str, refused: bool) -> None:
        """Fill in why a login failed."""
        with self._lock:
            failure.reason, failure.refused = reason, refused
        self._changed()

    def worked(self, uid: str) -> None:
        with self._lock:
            known = [self._failures.pop(uid, None), self._refusals.pop(uid, None)]
        if any(known):
            self._changed()

    def answered(self, uid: str, refused: bool, let_in: bool = True, reason: str = "") -> _Failure | None:
        """The network answered a login of a profile, and NetworkManager may not know it. Return the refusal, if it is one.

        ``let_in`` is whether an earlier login of the same connection worked.
        """
        refusal = _Failure(reason, refuses_us(reason), let_in) if refused else None
        with self._lock:
            before = self._refusals.pop(uid, None)
            if refusal is not None:
                self._refusals[uid] = refusal
        if (before is None) is refused or (before and refusal and before.let_in is not let_in):
            self._changed()
        return refusal

    def refused_again(self, uid: str) -> bool:
        """Whether the network refused the profile's last login, even if NetworkManager says it is connected."""
        with self._lock:
            return uid in self._refusals

    def kept_out(self, uid: str) -> str | None:
        """Why the network refused the profile's last login, if no login of this connection worked. Else ``None``.

        NetworkManager may say that it is connected all the same (#150).
        """
        with self._lock:
            refusal = self._refusals.get(uid)
            return None if refusal is None or refusal.let_in else refusal.reason or utils.REFUSED

    @contextmanager
    def telling(self, uid: str, tell: Callable[[str], None]) -> Iterator[None]:
        """Meanwhile, call ``tell`` with the reason when the network refuses the profile, if no login of the connection worked."""
        with self._lock:
            self._waiting[uid] = tell, self._refusals.get(uid)
        try:
            yield
        finally:
            with self._lock:
                self._waiting.pop(uid, None)

    def explained(self, uid: str, refusal: _Failure) -> None:
        """As much is known about a refusal as can be. Tell it to whoever waits for that, if it is still the last answer."""
        with self._lock:
            tell, before = self._waiting.get(uid, (None, None))
            counts = self._refusals.get(uid) is refusal and refusal is not before and not refusal.let_in
            reason = refusal.reason or utils.REFUSED
        if tell is not None and counts:
            tell(reason)

    def forget(self, uid: str) -> None:
        """Drop a result that no longer counts, because the profile changed or is gone."""
        self.worked(uid)

    def failure(self, uid: str) -> str | None:
        """Why the last login failed, or ``None`` if it worked or isn't known."""
        with self._lock:
            failure = self._failures.get(uid)
            return failure.reason if failure is not None else None

    def refused(self, uid: str) -> bool:
        """Whether the last login failed because the network refused it (#73)."""
        with self._lock:
            failure = self._failures.get(uid)
            return failure is not None and failure.refused


@dataclass(eq=False)
class _Attempt:
    uid: str
    since: float  # time.time()
    started: float  # time.monotonic()
    answered: float  # when the network last answered a login, or ``since``
    let_in: bool = False  # a login worked
    refusal: _Failure | None = None  # the network's last answer, if that was one


def _in_background(work: Callable[[], None]) -> None:
    threading.Thread(target=work, daemon=True).start()


def _later(seconds: float, work: Callable[[], None]) -> None:
    timer = threading.Timer(seconds, work)
    timer.daemon = True
    timer.start()


class LoginWatcher:
    """Follows NetworkManager's signals and notes each login's result in ``logins``.

    Everything comes from the signals themselves and in their order. Looking a
    device up after a signal could find its next connection instead.

    ``changed`` is called whenever a device has connected or disconnected,
    looked for Wi-Fi networks, or NetworkManager has started.

    ``status_changed`` is called whenever the status of a profile may be
    another one (#117), also in the middle of a login: a device has another
    state or connection, a connection was added or deleted, or NetworkManager
    has started or stopped. Looking which profile it is would take nmcli.
    """

    def __init__(
        self,
        logins: Logins,
        supplicant_log: SupplicantLog = read_supplicant_log,
        in_background: Callable[[Callable[[], None]], None] = _in_background,
        changed: Callable[[], None] = lambda: None,
        status_changed: Callable[[], None] = lambda: None,
        logged_in: Callable[[str], bool | None] = is_logged_in,
        later: Callable[[float, Callable[[], None]], None] = _later,
    ) -> None:
        self._logged_in = logged_in
        self._later = later
        self._changed = changed
        self._status_changed = status_changed
        self._logins = logins
        self._supplicant_log = supplicant_log
        self._in_background = in_background
        self._interfaces: dict[str, str] = {}  # device path -> interface name
        self._uuids: dict[str, str] = {}  # active connection path -> profile UUID
        self._attempts: dict[str, _Attempt] = {}  # device path -> what it is connecting with
        self._states: dict[str, int] = {}  # device path -> NMDeviceState

    # --- listening ---------------------------------------------------------------

    def start(self, connection) -> None:  # type: ignore[no-untyped-def]
        """Listen on ``connection``, a ``Gio.DBusConnection``. NetworkManager may start, stop or restart at any time."""
        from gi.repository import Gio, GLib

        def subscribe(interface: str, signal: str, path: str | None, handler: Callable[..., None]) -> None:
            def receive(_connection, _sender, object_path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
                handler(object_path, *parameters.unpack())

            connection.signal_subscribe(utils.NM, interface, signal, path, None, Gio.DBusSignalFlags.NONE, receive)

        subscribe(utils.DBUS_OBJECT_MANAGER, "InterfacesAdded", utils.NM_ROOT, lambda _path, *args: self.added(*args))
        subscribe(utils.DBUS_OBJECT_MANAGER, "InterfacesRemoved", utils.NM_ROOT, lambda _path, *args: self.removed(*args))
        subscribe(root_utils.DBUS_PROPERTIES, "PropertiesChanged", None, self.properties_changed)
        subscribe(utils.NM_DEVICE, "StateChanged", None, self.state_changed)

        def eap(_connection, _sender, path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
            step, result = parameters.unpack()
            if step != utils.EAP_ENDED:
                return

            def named(source, reply):  # type: ignore[no-untyped-def]
                try:
                    (name,) = source.call_finish(reply).unpack()
                except GLib.Error as error:
                    log.debug("the interface of a login is gone: %s", error.message)
                    return
                self.login_ended(name, refused=result == utils.EAP_REFUSED)

            connection.call(
                utils.SUPPLICANT, path, root_utils.DBUS_PROPERTIES, "Get",
                GLib.Variant("(ss)", (utils.SUPPLICANT_INTERFACE, "Ifname")), None,
                Gio.DBusCallFlags.NO_AUTO_START, -1, None, named,
            )  # fmt: skip

        connection.signal_subscribe(
            utils.SUPPLICANT, utils.SUPPLICANT_INTERFACE, "EAP", None, None, Gio.DBusSignalFlags.NONE, eap
        )

        def received(source, result):  # type: ignore[no-untyped-def]
            try:
                (objects,) = source.call_finish(result).unpack()
            except GLib.Error as error:
                log.error("can't read NetworkManager's connections: %s", error.message)
                return
            self.snapshot(objects)

        def appeared(*_args):  # type: ignore[no-untyped-def]
            self.reset()
            connection.call(
                utils.NM, utils.NM_ROOT, utils.DBUS_OBJECT_MANAGER, "GetManagedObjects", None, None,
                Gio.DBusCallFlags.NONE, -1, None, received,
            )  # fmt: skip

        Gio.bus_watch_name_on_connection(
            connection, utils.NM, Gio.BusNameWatcherFlags.NONE, appeared, lambda *_args: self.reset()
        )

    # --- what the signals say ------------------------------------------------------

    def reset(self) -> None:
        """NetworkManager started or stopped: its objects are new. Past results still count."""
        for known in (self._interfaces, self._uuids, self._attempts, self._states):
            known.clear()
        self._status_changed()

    def snapshot(self, objects: dict[str, dict[str, dict[str, object]]]) -> None:
        """What was there before the first signal, connections already starting included."""
        for path, interfaces in objects.items():
            self.added(path, interfaces)
        for path, interfaces in objects.items():
            active = interfaces.get(utils.NM_DEVICE, {}).get("ActiveConnection")
            if active is not None:
                # Its start wasn't seen. It can't be older than the timeout. In use, it can only be taken for logged in.
                in_use = self._states.get(path) == utils.DEVICE_ACTIVATED
                self._connecting(path, str(active), age=utils.AUTH_TIMEOUT, let_in=in_use)
        self._changed()
        self._status_changed()

    def added(self, path: str, interfaces: dict[str, dict[str, object]]) -> None:
        if utils.NM_DEVICE in interfaces:
            self._interfaces[path] = str(interfaces[utils.NM_DEVICE].get("Interface", ""))
            self._states[path] = int(str(interfaces[utils.NM_DEVICE].get("State", 0)))
        if utils.NM_ACTIVE in interfaces:
            self._uuids[path] = str(interfaces[utils.NM_ACTIVE].get("Uuid", ""))
        if utils.NM_CONNECTION in interfaces:
            self._status_changed()

    def removed(self, path: str, interfaces: list[str]) -> None:
        if utils.NM_DEVICE in interfaces:
            for known in (self._interfaces, self._attempts, self._states):
                known.pop(path, None)
        if utils.NM_DEVICE in interfaces or utils.NM_CONNECTION in interfaces:
            self._status_changed()
        if utils.NM_ACTIVE in interfaces:
            self._uuids.pop(path, None)

    def properties_changed(self, path: str, interface: str, changed: dict[str, object], _invalidated: object = None) -> None:
        if interface == utils.NM_DEVICE:
            if "Interface" in changed:
                self._interfaces[path] = str(changed["Interface"])
            if "ActiveConnection" in changed:
                self._connecting(path, str(changed["ActiveConnection"]))
                if path in self._attempts:
                    self._logins.answered(self._attempts[path].uid, refused=False)  # nobody has refused this one yet
                self._status_changed()
        elif interface == f"{utils.NM_DEVICE}.Wireless" and "LastScan" in changed:
            self._changed()  # a network may have come into range
        elif interface == utils.NM_ACTIVE and changed.get("Uuid"):
            self._uuids[path] = str(changed["Uuid"])

    def login_ended(self, interface: str, refused: bool) -> None:
        """The network's answer to a login, which NetworkManager may not have started."""
        for device, attempt in self._attempts.items():
            if self._interfaces.get(device) == interface:
                since, attempt.answered = attempt.answered, time.time()
                attempt.let_in = attempt.let_in or not refused
                attempt.refusal = self._logins.answered(attempt.uid, refused, attempt.let_in)
                if attempt.refusal is not None:
                    self._in_background(partial(self._explain, interface, attempt.uid, attempt.refusal, since, attempt.answered))
                    self._changed()
                elif self._states.get(device, 0) in utils.DEVICE_LET_IN:
                    self._logins.worked(attempt.uid)  # NetworkManager was faster

    def _explain(self, interface: str, uid: str, refused: _Failure, since: float, ended: float) -> None:
        """Fill in why the network refused a login. Later, wpa_supplicant may say that it worked (#150)."""
        reason = refusal(self._supplicant_log(since, ended).split("\n"), interface, ended=True)
        if reason is not None:
            self._logins.explain(refused, reason, refuses_us(reason))
        self._logins.explained(uid, refused)

    def _refusal(self, interface: str, attempt: _Attempt, ended: float) -> str | None:
        """Why the network refused the last login, or ``None`` if it didn't."""
        if attempt.refusal is not None:
            return attempt.refusal.reason or utils.REFUSED
        return refusal(self._supplicant_log(attempt.since, ended).split("\n"), interface, ended=True)

    def _failed(self, interface: str, attempt: _Attempt, reason: str) -> None:
        """Note a failed login that NetworkManager doesn't call one."""
        if (reason, refuses_us(reason)) == (self._logins.failure(attempt.uid), self._logins.refused(attempt.uid)):
            return
        self._logins.failed(attempt.uid, reason, refuses_us(reason))
        log.warning("802.1X on %s with profile %s failed: %s", interface, attempt.uid, reason)
        self._changed()

    def _let_in(self, device: str, attempt: _Attempt, in_use: bool) -> None:
        """NetworkManager went on after a login, or without one. Note that it worked, unless it was refused."""
        interface, ended, known = self._interfaces.get(device, ""), time.time(), attempt.refusal
        without = self._logged_in(interface) is False
        if self._attempts.get(device) is not attempt or (without and not in_use):
            return  # it is at the next one already, or an address has to show whether the cable works without a login
        refused = self._refusal(interface, attempt, ended) if without or known is not None else None
        if refused is None:
            self._logins.worked(attempt.uid)
        elif not in_use:
            self._failed(interface, attempt, refused)  # to wpa_supplicant it worked, but the port may stay shut (#150)
        else:
            if known is None:  # only the journal says so
                attempt.refusal = self._logins.answered(attempt.uid, True, attempt.let_in, refused)
            log.warning("the network refused profile %s on %s, but the cable works without a login: %s", attempt.uid, interface, refused)  # fmt: skip
            self._changed()  # the daemon may go back to a policy's earlier settings (#129), or an older certificate (#73)

    def _connecting(self, device: str, active: str, age: float = 0, let_in: bool = False) -> None:
        uid = self._uuids.get(active)
        if uid:
            since = time.time() - age
            attempt = self._attempts[device] = _Attempt(uid, since, time.monotonic() - age, since, let_in)
            self._look_later(device, attempt, attempt.since, utils.AUTH_TIMEOUT + utils.LOGIN_DURATION)
        else:
            self._attempts.pop(device, None)

    def _look_later(self, device: str, attempt: _Attempt, since: float, seconds: float) -> None:
        self._later(seconds, lambda: self._look(device, attempt, since))

    def _look(self, device: str, attempt: _Attempt, since: float) -> None:
        """Note that a login has failed which NetworkManager lets go on, by the messages since then. Then look again.

        A login that began a moment ago and is still going on would look like a refused one, so only those messages
        count that are older. If it works, NetworkManager has gone on by now.
        """
        interface, now = self._interfaces.get(device, ""), time.time()
        if not self._is_waiting(device, attempt) or self._logged_in(interface) is not False:
            return  # it is over, or it isn't a login
        refused = refusal(self._supplicant_log(since, now - utils.LOGIN_DURATION).split("\n"), interface, ended=True)
        reason, refuses = refused or _no_answer(utils.AUTH_TIMEOUT), refuses_us(refused)
        if not self._is_waiting(device, attempt):
            return  # reading the journal takes a moment
        if (reason, refuses) != (self._logins.failure(attempt.uid), self._logins.refused(attempt.uid)):
            self._logins.failed(attempt.uid, reason, refuses)
            log.warning("802.1X on %s with profile %s failed, and goes on: %s", interface, attempt.uid, reason)
            if refuses:
                self._changed()  # the daemon may put an older certificate back (#73)
        # From the look before this one on: a login that this one cut in two is in the next one as a whole.
        self._look_later(device, attempt, max(attempt.since, now - utils.AUTH_TIMEOUT), utils.AUTH_TIMEOUT)

    def _is_waiting(self, device: str, attempt: _Attempt) -> bool:
        return self._attempts.get(device) is attempt and self._states.get(device) == utils.DEVICE_CONFIG

    def state_changed(self, device: str, new: int, old: int, reason: int) -> None:
        self._states[device] = new
        if new in utils.DEVICE_AT_REST:
            self._changed()
        if max(new, old) > utils.DEVICE_UNMANAGED:  # otherwise a new device that NetworkManager leaves alone
            self._status_changed()
        attempt = self._attempts.get(device)
        if attempt is None:
            return
        if new in utils.DEVICE_LET_IN:
            in_use = new == utils.DEVICE_ACTIVATED
            if in_use or attempt.refusal is not None or self._logins.failure(attempt.uid) is not None:
                self._in_background(lambda: self._let_in(device, attempt, in_use))
        elif new == utils.DEVICE_FAILED and (reason == utils.REASON_NO_SECRETS or reason in utils.REASON_TEXTS):
            interface = self._interfaces.get(device, "")
            failure = self._logins.failed(attempt.uid, utils.REASON_TEXTS.get(reason, ""))
            seconds, ended = time.monotonic() - attempt.started, time.time()

            def explain() -> None:  # reading the journal takes a moment, and signals must not wait
                if reason == utils.REASON_NO_SECRETS:
                    # Only until it ended: NetworkManager may be at the next login already.
                    refused = refusal(self._supplicant_log(attempt.since, ended).split("\n"), interface, ended=True)
                    self._logins.explain(failure, _explanation(refused, seconds), refuses_us(refused))
                log.warning("802.1X on %s with profile %s failed: %s", interface, attempt.uid, failure.reason)
                if failure.refused:
                    self._changed()  # the daemon may put an older certificate back (#73)

            self._in_background(explain)
        elif new == utils.DEVICE_FAILED and reason == utils.REASON_NO_ADDRESS:
            interface, ended = self._interfaces.get(device, ""), time.time()

            def look() -> None:
                refused = self._refusal(interface, attempt, ended)
                if refused is not None:  # otherwise the login has nothing to do with it
                    self._failed(interface, attempt, refused)

            self._in_background(look)


def _explanation(refused: str | None, seconds: float) -> str:
    if refused:
        return refused
    for timeout in (utils.AUTH_TIMEOUT, utils.USER_AUTH_TIMEOUT):
        if utils.Checker.is_full_timeout(seconds, timeout):
            return _no_answer(timeout)
    return utils.NO_SECRETS


def _no_answer(seconds: int) -> str:
    return f"no answer within {seconds} seconds"
