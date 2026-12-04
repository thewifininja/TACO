from dataclasses import dataclass


@dataclass(frozen=True)
class ExistingGroup:
    name: str
    vlan: int | None
    used: int


@dataclass(frozen=True)
class Placement:
    name: str
    existing: int
    add: int
    create: bool


@dataclass(frozen=True)
class PlacementPlan:
    groups: list[Placement]
    unplaced: int


def plan_placement(
    groups, *, approved_names, vlan, requested, prefix, group_limit, group_headroom,
    max_profile_groups, max_profile_keys, allow_create,
):
    """Plan additional entries only. Allocations already on the target stay in place."""
    group_capacity = group_limit - group_headroom
    available_keys = max(0, max_profile_keys - sum(group.used for group in groups))
    remaining = min(requested, available_keys)
    placements = []

    for group in sorted(groups, key=lambda item: item.name):
        if not remaining:
            break
        if group.name not in approved_names or group.vlan != vlan:
            continue
        added = min(remaining, max(0, group_capacity - group.used))
        if added:
            placements.append(Placement(group.name, group.used, added, False))
            remaining -= added

    if allow_create:
        used_names = {group.name.casefold() for group in groups}
        available_groups = max(0, max_profile_groups - len(groups))
        number = 1
        while remaining and available_groups:
            name = f"{prefix}-{number:03d}"
            number += 1
            if name.casefold() in used_names:
                continue
            added = min(group_capacity, remaining)
            placements.append(Placement(name, 0, added, True))
            remaining -= added
            available_groups -= 1

    return PlacementPlan(placements, requested - sum(item.add for item in placements))
