"""Who is at the PC's own screen, from systemd's login service, logind (#41, Q57)."""

import contextlib
import logging
import os
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from pardus_connector import utils as root_utils
from pardus_connector.daemon import utils

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Session:
    """One of logind's sessions."""

    id: str
    uid: int
    kind: str = "user"  # logind's class
    seat: str = utils.SEAT  # empty for a login over the network
    remote: bool = False
    active: bool = False  # in the foreground of its seat
    state: str = "online"  # "closing" when the user has logged out but some program of theirs still runs
    since: int = 0


@dataclass(frozen=True)
class Person:
    """Whoever the network should be used as. Each login is another ``session``."""

    uid: int
    session: str


def _is_logged_in(session: Session) -> bool:
    """Whether it is someone who hasn't logged out, wherever they are."""
    return session.kind in utils.PERSON_CLASSES and session.state != "closing"


def _is_person(session: Session) -> bool:
    """Whether it is someone logged in at the PC itself, who hasn't logged out."""
    return _is_logged_in(session) and session.seat == utils.SEAT and not session.remote


def person_at(sessions: Iterable[Session], before: Person | None, first: bool = False) -> tuple[Person | None, bool]:
    """Who is at the screen, and whether they are really in the foreground.

    While the login screen or an empty console is shown, the person who was
    there before still counts as long as they are logged in: some desktops lock
    the screen that way. When the daemon has just started, nobody was there
    before, and the latest login counts.
    """
    people = [s for s in sessions if _is_person(s)]
    for s in people:
        if s.active:
            return Person(s.uid, s.id), True
    for s in people:
        if before is not None and s.id == before.session:
            return before, False
    if first and people:
        latest = max(people, key=lambda s: s.since)
        return Person(latest.uid, latest.id), False
    return None, False


class Screen:
    """Asks logind who is at the screen, and calls ``changed`` when that may be someone else.

    ``sessions`` lists the sessions; tests pass a fake. Any thread may ask.
    """

    def __init__(self, sessions: Callable[[], Iterable[Session]]) -> None:
        self._sessions = sessions
        self._lock = threading.Lock()
        self._before: Person | None = None
        self._first = True
        self.in_front = True  # False while whoever was there before still counts

    def person(self) -> Person | None:
        with self._lock:
            try:
                sessions = list(self._sessions())
            except OSError as error:
                log.error("can't ask who is logged in: %s", error)
                return self._before
            person, in_front = person_at(sessions, self._before, self._first)
            if person != self._before:
                log.info("at the screen now: %s", f"user ID {person.uid}" if person is not None else "nobody")
            self._before, self._first, self.in_front = person, False, in_front or person is None
            return person


    def is_logged_in(self, belongs: Callable[[int], bool], anywhere: bool = False) -> bool:
        """Whether someone whose user ID ``belongs`` accepts is logged in at the PC, in the foreground or not.

        With ``anywhere``, a login over the network counts too, such as with SSH.
        ``True`` if logind doesn't answer: nothing is taken from anybody then.
        """
        try:
            sessions = list(self._sessions())
        except OSError as error:
            log.error("can't ask who is logged in: %s", error)
            return True
        return any(belongs(s.uid) for s in sessions if (_is_logged_in(s) if anywhere else _is_person(s)))


class Logind:
    """logind's sessions, over D-Bus. ``connection`` is a ``Gio.DBusConnection``."""

    def __init__(self, connection) -> None:  # type: ignore[no-untyped-def]
        self._connection = connection
        self._delays: list[int] = []  # an open file: a shutdown waits until it is closed

    def start(self, changed: Callable[[], None], shutting_down: Callable[[bool], None]) -> None:
        """Call ``changed`` when a session starts, ends, or moves to the foreground or away from it.

        ``shutting_down`` is called with ``True`` before a shutdown or restart of the PC ends anything, and
        with ``False`` if it is called off. The shutdown then waits for ``let_shut_down``, but at most
        5 seconds, which is logind's own limit.
        """
        from gi.repository import Gio

        def receive(_connection, _sender, path, _interface, signal, _parameters, *_data):  # type: ignore[no-untyped-def]
            # logind's own properties aren't about a session. One changes right before a shutdown is announced (#156).
            if signal != "PropertiesChanged" or path != utils.LOGIND_MANAGER[0]:
                changed()

        for interface, signal in ((utils.LOGIND_MANAGER[1], "SessionNew"), (utils.LOGIND_MANAGER[1], "SessionRemoved"), (root_utils.DBUS_PROPERTIES, "PropertiesChanged")):  # fmt: skip
            self._connection.signal_subscribe(
                utils.LOGIND, interface, signal, None, None, Gio.DBusSignalFlags.NONE, receive
            )

        def prepare(_connection, _sender, _path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
            (begins,) = parameters.unpack()
            shutting_down(begins)
            if not begins:
                self._delay_shutdown()

        self._connection.signal_subscribe(
            utils.LOGIND, utils.LOGIND_MANAGER[1], "PrepareForShutdown", None, None, Gio.DBusSignalFlags.NONE, prepare
        )
        self._delay_shutdown()

    def let_shut_down(self) -> None:
        """Nothing is going on any more, so a shutdown that has begun needn't wait."""
        with contextlib.suppress(IndexError):  # the worker's thread and the main one may both be here
            while True:
                os.close(self._delays.pop())

    def _delay_shutdown(self) -> None:
        """Ask logind to wait for ``let_shut_down`` at the next shutdown. Doesn't wait for the answer, as logind may start later."""
        from gi.repository import Gio, GLib

        def answered(connection, result, *_data):  # type: ignore[no-untyped-def]
            try:
                _, files = connection.call_with_unix_fd_list_finish(result)
            except GLib.Error as error:
                log.warning("a shutdown won't wait until the connections are changed: %s", error.message)
                return
            self.let_shut_down()  # the one from before, if there still is one
            self._delays.extend(files.steal_fds())

        self._connection.call_with_unix_fd_list(
            utils.LOGIND, *utils.LOGIND_MANAGER, "Inhibit", GLib.Variant("(ssss)", utils.SHUTDOWN_DELAY),
            GLib.VariantType("(h)"), Gio.DBusCallFlags.NONE, -1, None, None, answered,
        )  # fmt: skip

    def sessions(self) -> list[Session]:
        """Raises ``OSError`` if logind doesn't answer."""
        from gi.repository import GLib

        found = []
        try:
            (listed,) = self._call(*utils.LOGIND_MANAGER, "ListSessions")
        except GLib.Error as error:
            raise OSError(error.message) from None
        for name, _uid, _user, _seat, path in listed:
            try:
                (values,) = self._call(path, root_utils.DBUS_PROPERTIES, "GetAll", GLib.Variant("(s)", (utils.LOGIND_SESSION,)))
            except GLib.Error:
                continue  # it ended meanwhile
            found.append(
                Session(
                    id=name,
                    uid=values["User"][0],
                    kind=values["Class"],
                    seat=values["Seat"][0],
                    remote=values["Remote"],
                    active=values["Active"],
                    state=values["State"],
                    since=values["Timestamp"],
                )
            )
        return found

    def _call(self, path: str, interface: str, method: str, arguments=None):  # type: ignore[no-untyped-def]
        from gi.repository import Gio

        return self._connection.call_sync(
            utils.LOGIND, path, interface, method, arguments, None, Gio.DBusCallFlags.NONE, -1, None
        ).unpack()
