from collections import defaultdict
from dataclasses import dataclass, field
from uuid import UUID

from django.db.models import Exists, OuterRef

from credentials.models import LocalPsk, RemotePsk
from directory.models import Identity, RemoteGroupMember, SyncRun


@dataclass(frozen=True)
class Person:
    name: str
    identifier: str
    source: str
    state: str
    local_id: int | None = None
    connection_id: UUID | None = None
    external_id: str = ""

    @property
    def key_reference(self):
        if self.local_id is not None:
            return ("local", self.local_id)
        return (str(self.connection_id), self.external_id)


@dataclass
class Eligibility:
    person: Person
    matches: list = field(default_factory=list)
    winner: object | None = None
    status: str = ""


def remote_state(connection, group_ids):
    recent = SyncRun.objects.filter(source=connection.source).order_by("-pk").first()
    if not connection.enabled or not recent or recent.status != SyncRun.Status.SUCCEEDED:
        return None
    applied_ids = RemoteGroupMember.objects.filter(group_id__in=group_ids).values("identity__external_id")
    return {
        person.external_id: person
        for person in Identity.objects.filter(run=recent, external_id__in=applied_ids).annotate(
            has_psk=Exists(RemotePsk.objects.filter(connection=connection, external_id=OuterRef("external_id"))),
        ).only(
            "external_id", "display_name", "email", "suspended",
        )
    }


def policy_people(policy, remote_states, group_ids):
    if policy.local_group_id:
        members = policy.local_group.identities.annotate(
            has_psk=Exists(LocalPsk.objects.filter(identity_id=OuterRef("pk")))
        ).only("display_name", "username", "enabled")
        for identity in members:
            state = "Local PSK available" if identity.has_psk else "Needs a PSK"
            if not identity.enabled:
                state = "Local user disabled"
            yield ("local", identity.pk), Person(identity.display_name, identity.username, "Local", state, local_id=identity.pk)
        return

    group = policy.remote_group
    connection = group.connection
    if connection.pk not in remote_states:
        remote_states[connection.pk] = remote_state(connection, group_ids[connection.pk])
    current = remote_states[connection.pk]
    for membership in group.members.select_related("identity"):
        identity = membership.identity
        latest = current.get(identity.external_id) if current is not None else None
        if current is None:
            state = "Source needs a successful sync"
        elif latest is None:
            state = "Missing from latest sync"
        elif latest.suspended:
            state = "Remote user suspended or archived"
        else:
            state = "Remote PSK available" if latest.has_psk else "Remote PSK issuance pending"
        person = latest or identity
        yield (connection.pk, identity.external_id), Person(
            person.display_name, person.email, connection.name, state,
            connection_id=connection.pk, external_id=identity.external_id,
        )


def evaluate_policies(policies):
    policies = list(policies)
    rows = {}
    remote_states = {}
    group_ids = defaultdict(set)
    for policy in policies:
        if policy.remote_group_id:
            group_ids[policy.remote_group.connection_id].add(policy.remote_group_id)
    for policy in policies:
        for key, person in policy_people(policy, remote_states, group_ids):
            if key not in rows:
                rows[key] = Eligibility(person)
            rows[key].matches.append(policy)

    for row in rows.values():
        row.matches.sort(key=lambda policy: (policy.priority, policy.name, policy.pk))
        first = row.matches[0]
        if len(row.matches) > 1 and first.priority == row.matches[1].priority:
            row.status = "Priority conflict"
        else:
            row.winner = first
            row.status = row.person.state

    return sorted(rows.values(), key=lambda row: (
        row.person.name.casefold(), row.person.source.casefold(), row.person.identifier,
    ))
