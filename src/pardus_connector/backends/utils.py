"""Utilities of the backends package. See CONTRIBUTING.md for the convention."""

import enum
import re
from pathlib import Path

from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed
from pardus_connector.i18n import N_
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer


class TargetKind(enum.StrEnum):
    WIRED = "wired"
    WIFI = "wifi"


class State(enum.StrEnum):
    """A target's state. Each value is an English text that clients translate (Q41)."""

    NOT_CONFIGURED = N_("not configured")  # pardus-connector has no profile for the target
    DISCONNECTED = N_("disconnected")  # the profile exists but isn't in use, e.g. cable out or Wi-Fi out of range
    CONNECTING = N_("connecting")
    CONNECTED = N_("connected")
    FAILED = N_("failed")  # 802.1X authentication failed or timed out


# The states of a profile that is in use.
IN_USE = (State.CONNECTED, State.CONNECTING)

# What a login that failed raises. The backend is then back at the profile's previous settings (Q39),
# and a new profile stays stored.
LOGIN_ERRORS = (AuthenticationFailed, AuthenticationTimeout, CommandFailed)

# Seconds wpa_supplicant waits for the switch or access point, as in the pilot.
AUTH_TIMEOUT = 75

# The same for a user's login. pardus-connector ends that at the first refusal (Q61), so this is for a network
# that doesn't answer. It is shorter in case the journal can't be read: on cable, wpa_supplicant sends
# a refused password again after 60 seconds, and each try counts towards locking an account. On Wi-Fi
# it does so after 14 (both seen on Pardus 25), too soon for any useful limit.
USER_AUTH_TIMEOUT = 45

# The same where a cable also works without 802.1X (Q108): NetworkManager then goes on without a login, so this is how
# long a PC waits for its network where nothing asks for one. A login that takes longer still counts when it is done.
OPTIONAL_AUTH_TIMEOUT = 15

# What NetworkManager gets instead of AUTH_TIMEOUT for the machine's login on a cable that must have one: its longest,
# so none. After a login that ran into the limit, it doesn't try that connection again and takes another one for the
# socket, such as a plain one, whatever its settings for retries are (seen on 1.52). The PC would then stay on that
# without 802.1X, also when the switch asks for it. So the login goes on until somebody answers.
NO_TIME_LIMIT = 2**31 - 1

# Seconds a login may take from the first answer to its end. One that is still going on isn't a refused one.
LOGIN_DURATION = 3

# Seconds between two requests for the machine's login after the network refused a person's (Q112). A switch ignores the
# PC for a while then, and wpa_supplicant asks once in that time and again only after 30 seconds. Each request starts
# the login anew, and wpa_supplicant needs one or two seconds for that, so they can't be much closer together.
ASK_AGAIN = 5

# Seconds `nmcli connection up` waits for the connection, as in the pilot's install guide.
UP_WAIT = 100

# nmcli's exit status when that is over. The connection goes on.
WAIT_IS_OVER = 3

# What NetworkManager says when a login failed and it has no other secret to try. It waits the whole
# 802.1X timeout whether the login is refused or nobody answers, then asks for new secrets, and
# `connection up` fails with this. It fails with it at once when a stored secret is wrong, such as a
# key's password. By then the device's own reason is gone: it is reset at once (seen on 1.52).
NO_SECRETS = N_("Secrets were required, but not provided")

# Its timer can end a little early: 9.8 of 10 seconds was seen.
TIMER_MARGIN = 2

# NetworkManager's helper program, by where Debian and upstream install it. Since the fix for CVE-2025-9615
# (1.52.2, 1.54.3, 1.56 and later), NetworkManager reads a named user's certificates and keys through it as
# that user (#83). The helper takes its command on standard input, each argument ended by a NUL byte, and
# exits with HELPER_MISSING_ARGUMENTS for a command it knows but got no arguments for, or with
# HELPER_UNKNOWN_COMMAND for one it doesn't know. Without arguments, it reads no file.
NM_DAEMON_HELPERS = (Path("/usr/lib/NetworkManager/nm-daemon-helper"), Path("/usr/libexec/nm-daemon-helper"))
HELPER_READ_AS_USER = "read-file-as-user"
HELPER_UNKNOWN_COMMAND = 1
HELPER_MISSING_ARGUMENTS = 2

# pardus-connector's profiles win over NetworkManager's automatic ones, as in the pilot.
AUTOCONNECT_PRIORITY = 50

# Profile UUIDs are derived from this machine's ID, so repeated runs find the same profile.
MACHINE_ID_FILE = Path("/etc/machine-id")

# Where NetworkManager keeps the profiles that aren't on the disk: /run is in memory.
IN_MEMORY = Path("/run/NetworkManager")

# nmcli's exit status when a connection or device doesn't exist.
NOT_FOUND = 10

# What a Group Policy's new connection takes over from the one that the socket had, so that a PC with a fixed address
# keeps it (#129): NetworkManager's properties that start like this. The rest is the policy's.
CARRIED_OVER = (
    "ipv4.", "ipv6.", "802-3-ethernet.", "proxy.", "connection.zone", "connection.mdns", "connection.llmnr",
    "connection.dns-over-tls", "connection.metered",
)  # fmt: skip
# What nmcli calls a cable connection.
ETHERNET = "802-3-ethernet"

# Where the kernel has the network interfaces, as links to their devices, and where those lead that no hardware has.
INTERFACES_DIR = Path("/sys/class/net")
VIRTUAL_DEVICES_DIR = Path("/sys/devices/virtual")

# What nmcli calls a Wi-Fi network's security if it uses 802.1X, such as "WPA2 802.1X".
WIFI_8021X = "802.1X"

# How the states start of devices that can't connect now: the cable is out, or NetworkManager leaves the device alone.
UNAVAILABLE = "unavailable"
UNMANAGED = "unmanaged"

# NetworkManager's D-Bus names, and where its object manager is.
NM = "org.freedesktop.NetworkManager"
NM_DEVICE = f"{NM}.Device"
NM_ACTIVE = f"{NM}.Connection.Active"
NM_CONNECTION = f"{NM}.Settings.Connection"
NM_ROOT = "/org/freedesktop"

# wpa_supplicant's own D-Bus service. Its signal "EAP" says how a login ended: "completion", then the result.
SUPPLICANT = "fi.w1.wpa_supplicant1"
SUPPLICANT_INTERFACE = f"{SUPPLICANT}.Interface"
SUPPLICANT_ROOT = "/fi/w1/wpa_supplicant1"
SUPPLICANT_LOGGED_IN = "completed"  # an interface's state after a login. Without one, a cable is only "associated"
EAP_ENDED = "completion"
EAP_REFUSED = "failure"
DBUS_OBJECT_MANAGER = "org.freedesktop.DBus.ObjectManager"

# NMDeviceState. From DEVICE_DISCONNECTED on, a device can connect: below it, the cable is out, for
# example. From DEVICE_IP_CONFIG to DEVICE_ACTIVATED, 802.1X is done and only the address is missing.
DEVICE_UNMANAGED = 10
DEVICE_DISCONNECTED = 30
DEVICE_CONFIG = 50  # on a cable, it waits for the login
DEVICE_IP_CONFIG = 70
DEVICE_ACTIVATED = 100
DEVICE_FAILED = 120
DEVICE_LET_IN = range(DEVICE_IP_CONFIG, DEVICE_ACTIVATED + 1)
# Where a device stays until something happens: unmanaged, unavailable, disconnected, activated or failed.
DEVICE_AT_REST = {DEVICE_UNMANAGED, 20, DEVICE_DISCONNECTED, DEVICE_ACTIVATED, DEVICE_FAILED}

# NMDeviceStateReason values that mean 802.1X failed: no secrets (refused, no answer, or a stored secret
# is wrong), the others with what they mean, and the one for a supplicant that took too long.
REASON_NO_SECRETS = 7
# The one for no address. Where a cable also works without 802.1X, a refused login ends in this: the port stays shut.
REASON_NO_ADDRESS = 5
REASON_TEXTS = {
    8: N_("802.1X supplicant disconnected"),
    9: N_("802.1X supplicant configuration failed"),
    10: N_("802.1X supplicant failed"),
    11: N_("802.1X supplicant took too long to authenticate"),
}
REASON_AUTH_FAILED = {REASON_NO_SECRETS, 8, 9, 10}
REASON_AUTH_TIMEOUT = 11

# What it says once a cable was pulled out or plugged in. It is here only to be translated: in NetworkManager's own
# Turkish, the carrier is a telephone company.
CARRIER_CHANGED = N_("Carrier/link changed")

# What a status says about a cable that works without a login (Q108): nobody asked for one, or it was refused.
NO_LOGIN = N_("without an 802.1X login")
LOGIN_REFUSED = N_("the login was refused, but the cable works without it")

# What a status says when its device isn't there.
NO_DEVICE = N_("the device doesn't exist")

# The name people see of a NetworkManager profile.
CONNECTION_NAME = "connection.id"

# Whether NetworkManager connects with a profile by itself, and whether a cable also works without a login (Q108).
AUTOCONNECT = "connection.autoconnect"
TIME_LIMIT = "802-1x.auth-timeout"
OPTIONAL = "802-1x.optional"

# Who may use a NetworkManager profile: user:NAME, or empty for everyone.
PERMISSIONS = "connection.permissions"

# What the system calls itself when nobody has named it.
NO_HOST_NAME = {"", "localhost", "(none)"}

# NetworkManager's properties that point at a certificate or key file.
CERTIFICATE_PROPERTIES = ("802-1x.ca-cert", "802-1x.client-cert", "802-1x.private-key")

# NetworkManager's secret properties, and the EapSettings fields they hold.
SECRET_FIELDS = {"802-1x.password": "password", "802-1x.private-key-password": "private_key_password"}

# A password that nmcli's editor can't take as text, such as a computer account's with a control character, is
# stored as bytes instead (#108), in hexadecimal. NetworkManager uses the text if a profile has both. nmcli
# doesn't clear the bytes when asked to, and says nothing (seen on 1.52); saying that they aren't needed does.
RAW_PASSWORD = "802-1x.password-raw"
RAW_PASSWORD_FLAGS = "802-1x.password-raw-flags"
FLAG_STORED = "0"
FLAG_NOT_NEEDED = "4"

# What ``supplicant.refusal`` says when the network refused the login.
REFUSED = N_("the login was refused")

# The start of what it says when it was this machine that didn't accept the server.
SERVER_NOT_ACCEPTED = N_("the server's certificate was not accepted")

# What it says when the server's certificate was accepted, but the login ended without a success (Q80).
NO_SUCCESS = N_("the login was refused: no success after the server's certificate was accepted")

# Seconds wpa_supplicant's last messages of a login may take to reach the journal. NetworkManager can start
# the next login at once, but that takes longer to get to the server's certificate: 0.3 seconds was seen.
JOURNAL_DELAY = 0.1


class Fixer(_Fixer):
    """Backend-specific fixers."""

    @staticmethod
    def to_plain_number(value: str) -> str:
        """nmcli shows some numbers with their meaning, such as ``2 (yes)``, and takes them only without it."""
        return re.sub(r"^(-?[0-9]+) \([^()]*\)$", r"\1", value)


class Checker(_Checker):
    """Backend-specific checkers."""

    @staticmethod
    def is_full_timeout(seconds: object, timeout: float) -> bool:
        """``True`` when a login that failed after ``seconds`` ran into the 802.1X ``timeout``."""
        return Checker.is_number(seconds) and seconds >= timeout - TIMER_MARGIN  # type: ignore[operator]

    @staticmethod
    def is_real_interface(name: str) -> bool:
        """``True`` for one that hardware has and that belongs to nothing bigger, such as a bridge."""
        path = Path(INTERFACES_DIR) / name
        try:
            device = path.resolve(strict=True)
        except OSError:
            return False  # unplugged meanwhile
        return not device.is_relative_to(VIRTUAL_DEVICES_DIR) and not (path / "master").exists()
