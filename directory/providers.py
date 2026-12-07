from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class OrgUnitRecord:
    id: str
    path: str
    parent_id: str | None = None


@dataclass(frozen=True)
class GroupRecord:
    id: str
    email: str
    name: str = ""


@dataclass(frozen=True)
class UserRecord:
    id: str
    email: str
    name: str
    ou_id: str
    suspended: bool = False


@dataclass(frozen=True)
class DirectorySnapshot:
    org_units: tuple[OrgUnitRecord, ...]
    groups: tuple[GroupRecord, ...]
    users: tuple[UserRecord, ...]
    memberships: tuple[tuple[str, str], ...]


class DirectoryProvider(Protocol):
    def fetch_snapshot(self) -> DirectorySnapshot:
        """Return a complete snapshot or raise an exception."""


class DirectoryImportError(Exception):
    """An import error with an operator-safe message."""


class MockWorkspace:
    def fetch_snapshot(self):
        return DirectorySnapshot(
            org_units=(
                OrgUnitRecord("root", "/"),
                OrgUnitRecord("employees", "/Employees", "root"),
                OrgUnitRecord("engineering", "/Employees/Engineering", "employees"),
                OrgUnitRecord("contractors", "/Contractors", "root"),
            ),
            groups=(
                GroupRecord("wifi", "wifi-eligible@example.test"),
                GroupRecord("engineering", "engineering@example.test"),
            ),
            users=(
                UserRecord("alex", "alex@example.test", "Alex Rivera", "engineering"),
                UserRecord("sam", "sam@example.test", "Sam Chen", "employees"),
                UserRecord("jordan", "jordan@example.test", "Jordan Patel", "contractors"),
                UserRecord("morgan", "morgan@example.test", "Morgan Ellis", "engineering", True),
                UserRecord("casey", "casey@example.test", "Casey Brooks", "employees"),
            ),
            memberships=(
                ("alex", "wifi"), ("alex", "engineering"), ("jordan", "wifi"),
                ("morgan", "wifi"), ("morgan", "engineering"),
            ),
        )
