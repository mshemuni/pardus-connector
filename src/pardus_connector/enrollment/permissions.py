"""Who may do what in Active Directory: permission lists, and the groups that the machine is in (MS-DTYP 2.4).

A Group Policy object says there which PCs it is meant for (#125), and a
certificate template who may request a certificate from it (#146).
"""

import struct
import uuid
from collections.abc import Collection
from dataclasses import dataclass

from pardus_connector.enrollment import utils
from pardus_connector.enrollment.kerberos import Entry, Runner, read_entries, run_tool
from pardus_connector.errors import DirectoryNotRead


@dataclass(frozen=True)
class Identity:
    """The machine's account as permission lists name it: by security identifiers (SIDs)."""

    sid: bytes
    groups: frozenset[bytes]  # also those that its groups are in

    @property
    def machine(self) -> frozenset[bytes]:
        """Everything that stands for this machine."""
        return self.groups | {self.sid, *utils.WELL_KNOWN_GROUPS}

    @property
    def any_user(self) -> frozenset[bytes]:
        """What stands for a user of the machine's domain, whoever it is."""
        return frozenset({self.sid[:-4] + utils.DOMAIN_USERS, *utils.WELL_KNOWN_GROUPS})


def read_identity(name: str, dn: str, controller: str, cache: str, run: Runner = run_tool) -> Identity:
    """Ask ``controller`` about the account ``name``, which is at ``dn``. Raises ``CommandFailed`` or ``DirectoryNotRead``."""
    (entry, *_) = [
        *read_entries(dn, "(objectClass=*)", ["objectSid", "tokenGroups"], controller, cache, run, scope="base"),
        Entry({}),
    ]
    sids, groups = entry.values("objectSid"), entry.values("tokenGroups")
    if not groups or not sids:  # every computer is in one at least
        raise DirectoryNotRead(controller=controller, reason=f"it doesn't tell which groups {name} is in")
    return Identity(sids[0], frozenset(groups))


def has_right(descriptor: bytes, right: str, members: Collection[bytes]) -> bool:
    """Whether an account has an extended right, such as "Apply Group Policy", by its and its groups' SIDs.

    As in every permission list of Windows, the first entry about it decides,
    and without one it hasn't. Raises ``ValueError`` if that can't be told.
    """
    wanted = uuid.UUID(right).bytes_le
    for each in _permissions(descriptor):
        if each.flags & utils.INHERIT_ONLY or each.who not in members:
            continue
        if each.kind in utils.OTHER_ENTRIES:
            raise ValueError("it has an entry with a condition")
        if each.mask & utils.CONTROL_ACCESS and each.right in (None, wanted):
            return each.kind in utils.ALLOWING_ENTRIES
    return False


@dataclass(frozen=True)
class _Permission:
    kind: int
    flags: int
    mask: int
    right: bytes | None  # None for every right in the mask
    who: bytes


def _permissions(descriptor: bytes) -> list[_Permission]:
    """The entries of a security descriptor's permission list (MS-DTYP 2.4.4 to 2.4.6). Raises ``ValueError``.

    impacket can read it too, but it never runs in the daemon itself.
    """
    permissions = []
    try:
        control, start = struct.unpack_from("<H12xI", descriptor, 2)
        if not control & utils.HAS_PERMISSIONS or not start:
            raise ValueError("there is no permission list")
        size, count = struct.unpack_from("<HH", descriptor, start + 2)
        end, offset = start + size, start + 8
        for _ in range(count):
            kind, flags, length, mask = struct.unpack_from("<BBHI", descriptor, offset)
            position, offset = offset + 8, offset + length
            right = None
            if kind in utils.RIGHT_ENTRIES:
                (present,) = struct.unpack_from("<I", descriptor, position)
                position += 4
                if present & utils.HAS_RIGHT:
                    right = descriptor[position : position + 16]
                position += 16 * (bool(present & utils.HAS_RIGHT) + bool(present & utils.HAS_HEIR))
            elif kind not in (*utils.ALLOWING_ENTRIES, *utils.DENYING_ENTRIES, *utils.OTHER_ENTRIES):
                raise ValueError(f"unknown kind of entry {kind}")
            who_ends = position + 8 + 4 * descriptor[position + 1]
            if not who_ends <= offset <= end <= len(descriptor):
                raise ValueError("it is damaged")
            permissions.append(_Permission(kind, flags, mask, right, descriptor[position:who_ends]))
    except (struct.error, IndexError):
        raise ValueError("it is damaged") from None
    return permissions
