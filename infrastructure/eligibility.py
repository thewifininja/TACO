from dataclasses import dataclass, field

from django.db.models import Exists, OuterRef

from credentials.models import LocalPsk
from directory.models import Identity, SyncRun


@dataclass(frozen=True)
class Person:
    name: str
    identifier: str
    source: str
    state: str


@dataclass
class Eligibility:
    person: Person
    matches: list = field(default_factory=list)
    winner: object | None = None
    status: str = ""


def remote_state(connection):
    recent = SyncRun.objects.filter(source=connection.source).order_by("-pk").first()
    if not connection.enabled or not recent or recent.status != SyncRun.Status.SUCCEEDED:
        return None
    return {
        person.external_id: person
        for person in Identity.objects.filter(run=recent).only(
            "external_id", "display_name", "email", "suspended",
        )
    }


def policy_people(policy, remote_states):
    if policy.local_group_id:
        members = policy.local_group.identities.annotate(
            has_psk=Exists(LocalPsk.objects.filter(identity_id=OuterRef("pk")))
        ).only("display_name", "username", "enabled")
        for identity in members:
            state = "Local PSK available" if identity.has_psk else "Needs a PSK"
            if not identity.enabled:
                state = "Local user disabled"
            yield ("local", identity.pk), Person(identity.display_name, identity.username, "Local", state)
        return

    group = policy.remote_group
    connection = group.connection
    if connection.pk not in remote_states:
        remote_states[connection.pk] = remote_state(connection)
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
            state = "Remote PSK issuance pending"
        person = latest or identity
        yield (connection.pk, identity.external_id), Person(
            person.display_name, person.email, connection.name, state,
        )


def evaluate_policies(policies):
    rows = {}
    remote_states = {}
    for policy in policies:
        for key, person in policy_people(policy, remote_states):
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
