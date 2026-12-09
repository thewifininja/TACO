import json
import re
from urllib.parse import quote, urlsplit

import requests
from django.views.decorators.debug import sensitive_variables


MPSK_PROFILES_PATH = "/api/v2/cmdb/wireless-controller/mpsk-profile"
MAX_RESPONSE_BYTES = 32 * 1024 * 1024


class DiscoveryError(Exception):
    pass


def fortigate_origin(value):
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        raise DiscoveryError("Enter a valid HTTPS management URL.") from None
    if (
        url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
        or url.path not in {"", "/"} or url.query or url.fragment or port == 0
    ):
        raise DiscoveryError("Use an HTTPS management origin with an optional port and no path.")
    return f"https://{url.netloc}"


def summarize_profiles(payload, *, include_key_names=False):
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise DiscoveryError("FortiGate did not report a successful profile lookup.")
    results = payload.get("results")
    matched = payload.get("matched_count")
    if (
        payload.get("limit_reached") or not isinstance(results, list)
        or (type(matched) is int and matched > len(results))
    ):
        raise DiscoveryError("FortiGate returned incomplete profile inventory.")

    profiles = []
    try:
        for profile in results:
            name = profile["name"]
            if not isinstance(name, str) or not name:
                raise ValueError
            groups = profile.get("mpsk-group")
            if groups is None:
                profiles.append({"name": name, "groups": None})
                continue
            if not isinstance(groups, list):
                raise ValueError
            entries = []
            for group in groups:
                keys = group.get("mpsk-key")
                if keys is not None and not isinstance(keys, list):
                    raise ValueError
                label = group["name"]
                vlan = group.get("vlan-id") if group.get("vlan-type") == "fixed-vlan" else None
                if not isinstance(label, str) or not label or (vlan is not None and type(vlan) is not int):
                    raise ValueError
                entry = {"name": label, "vlan": vlan, "key_count": len(keys) if keys is not None else None}
                if include_key_names and keys is not None:
                    names = [key.get("name") if isinstance(key, dict) else None for key in keys]
                    if all(isinstance(name, str) and name for name in names):
                        entry["key_names"] = names
                        limits = {}
                        for key in keys:
                            mode = key.get("concurrent-client-limit-type")
                            maximum = key.get("concurrent-clients")
                            limits[key["name"]] = {
                                "mode": mode if mode in ("default", "unlimited", "specified") else None,
                                "maximum": maximum if type(maximum) is int and 1 <= maximum <= 65535 else None,
                            }
                        entry["key_client_limits"] = limits
                        schedules = {}
                        for key in keys:
                            references = key.get("mpsk-schedules", [])
                            if not isinstance(references, list):
                                raise ValueError
                            if references:
                                values = [reference["name"] for reference in references]
                                if not all(isinstance(value, str) and value for value in values):
                                    raise ValueError
                                schedules[key["name"]] = sorted(set(values))
                        if schedules:
                            entry["key_schedules"] = schedules
                        revisions = {}
                        for key in keys:
                            comment = key.get("comment")
                            match = re.fullmatch(r"TACO PSK revision ([1-9][0-9]{0,9})", comment) if isinstance(comment, str) else None
                            if match:
                                revisions[key["name"]] = int(match[1])
                        if revisions:
                            entry["key_revisions"] = revisions
                entries.append(entry)
            profiles.append({"name": name, "groups": entries})
    except (AttributeError, KeyError, TypeError, ValueError):
        raise DiscoveryError("FortiGate returned an unsupported MPSK inventory format.") from None

    version = payload.get("version")
    return {
        "format": "taco-fortigate-inventory-v1",
        "version": version if isinstance(version, str) else "",
        "profiles": profiles,
    }


def request_profiles(origin, vdom, token, ca_file=None, *, create=None, skip_certificate_validation=False):
    return request_mpsk_json(
        origin, vdom, token, ca_file, MPSK_PROFILES_PATH,
        data={"name": create} if create is not None else None,
        skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "data", "body", "response", "raw", "payload")
def request_mpsk_json(origin, vdom, token, ca_file, path, *, data=None, delete=False, skip_certificate_validation=False):
    endpoint = fortigate_origin(origin) + path
    verify = False if skip_certificate_validation else str(ca_file) if ca_file else True
    try:
        with requests.Session() as session:
            session.trust_env = False
            request = session.delete if delete else session.get if data is None else session.post
            body = {} if data is None else {"json": data}
            with request(
                endpoint, params={"vdom": vdom} if vdom else {},
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                timeout=(5, 20), verify=verify,
                allow_redirects=False, stream=True, **body,
            ) as response:
                if delete and response.status_code == 204:
                    return {"status": "success"}
                if response.status_code not in ({200} if data is None else {200, 201}):
                    error = f"FortiGate returned HTTP {response.status_code}."
                    if response.status_code in {401, 403}:
                        error += " Check API permissions and VDOM."
                    raise DiscoveryError(error)
                raw = bytearray()
                for chunk in response.iter_content(chunk_size=65536):
                    raw.extend(chunk)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise DiscoveryError("FortiGate inventory exceeds the discovery size limit.")
                payload = json.loads(raw)
    except requests.exceptions.SSLError:
        raise DiscoveryError("FortiGate TLS validation failed. Check the hostname and trusted CA.") from None
    except (OSError, requests.RequestException):
        raise DiscoveryError("Could not reach the FortiGate management API.") from None
    except (ValueError, UnicodeError):
        raise DiscoveryError("FortiGate returned invalid inventory JSON.") from None
    return payload


def discover(origin, vdom, token, ca_file=None, *, skip_certificate_validation=False, include_key_names=False):
    return summarize_profiles(
        request_profiles(origin, vdom, token, ca_file, skip_certificate_validation=skip_certificate_validation),
        include_key_names=include_key_names,
    )


def valid_schedule_name(name):
    return isinstance(name, str) and bool(re.fullmatch(r'[ -~]{1,35}', name)) and not any(
        char in name for char in ('"', "\\", "$", "`", "?", "#")
    )


def discover_schedules(origin, vdom, token, ca_file=None, *, skip_certificate_validation=False):
    schedules = {}
    for resource, label in (("recurring", "Recurring"), ("onetime", "One-time"), ("group", "Schedule group")):
        payload = request_mpsk_json(
            origin, vdom, token, ca_file, f"/api/v2/cmdb/firewall.schedule/{resource}",
            skip_certificate_validation=skip_certificate_validation,
        )
        rows = payload.get("results") if isinstance(payload, dict) else None
        if (
            not isinstance(rows, list) or payload.get("status") != "success" or payload.get("limit_reached")
            or (type(payload.get("matched_count")) is int and payload["matched_count"] > len(rows))
        ):
            raise DiscoveryError(f"FortiGate returned an incomplete {label.lower()} schedule list.")
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(name, str) or not name:
                raise DiscoveryError("FortiGate returned an invalid schedule name.")
            if valid_schedule_name(name) and name != "always":
                schedules[name] = label
    return schedules


def schedule_commands(schedule):
    if schedule == "":
        return ["unset mpsk-schedules"]
    if not valid_schedule_name(schedule):
        raise DiscoveryError("This schedule name cannot be used in a targeted FortiOS script.")
    return [f'set mpsk-schedules "{schedule}"']


def create_profile(origin, vdom, token, name, ca_file=None, *, skip_certificate_validation=False):
    options = {"skip_certificate_validation": skip_certificate_validation}
    inventory = discover(origin, vdom, token, ca_file, **options)
    if any(profile["name"].casefold() == name.casefold() for profile in inventory["profiles"]):
        raise DiscoveryError("A profile with that name already exists. Scan and select it.")
    try:
        payload = request_profiles(origin, vdom, token, ca_file, create=name, **options)
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise DiscoveryError("FortiGate did not confirm profile creation.")
    except DiscoveryError as error:
        raise DiscoveryError(f"{error} Scan before retrying creation.") from None


@sensitive_variables("token", "passphrase", "payload", "key")
def create_group_with_key(origin, vdom, token, ca_file, profile, addition, passphrase, *, skip_certificate_validation=False):
    key = (addition.entry, passphrase, addition.client_limit_mode, addition.max_key_clients)
    if addition.psk_schedule:
        key += (addition.psk_schedule,)
    return create_group_with_keys(
        origin, vdom, token, ca_file, profile, addition.group, addition.vlan, [key],
        skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "keys", "key_data", "passphrase", "key", "payload")
def create_group_with_keys(origin, vdom, token, ca_file, profile, group, vlan, keys, *, skip_certificate_validation=False):
    path = f"{MPSK_PROFILES_PATH}/{quote(profile, safe='')}/mpsk-group"
    key_data = []
    for entry, passphrase, limit_mode, max_clients, *schedules in keys:
        key = {"name": entry, "passphrase": passphrase, "key-type": "wpa2-personal"}
        if schedules:
            if not valid_schedule_name(schedules[0]):
                raise DiscoveryError("The selected Wi-Fi key schedule is invalid.")
            key["mpsk-schedules"] = [{"name": schedules[0]}]
        if limit_mode != "default":
            key["concurrent-client-limit-type"] = limit_mode
        if max_clients is not None:
            key["concurrent-clients"] = max_clients
        key_data.append(key)
    try:
        payload = request_mpsk_json(origin, vdom, token, ca_file, path, data={
            "name": group, "vlan-type": "fixed-vlan", "vlan-id": vlan, "mpsk-key": key_data,
        }, skip_certificate_validation=skip_certificate_validation)
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise DiscoveryError("FortiGate did not confirm MPSK group creation.")
    except DiscoveryError as error:
        raise DiscoveryError(f"{error} Check live inventory before retrying.") from None


def key_edit_commands(profile, group, entry, mode, maximum):
    from re import fullmatch

    if any(not fullmatch(r"[A-Za-z0-9_.-]{1,35}", name) for name in (profile, group, entry)):
        raise DiscoveryError("The profile, group, or key name cannot be used in a targeted FortiOS script.")
    if mode not in {"default", "unlimited", "specified"} or (
        mode == "specified" and (type(maximum) is not int or not 1 <= maximum <= 65535)
    ):
        raise DiscoveryError("Invalid key client limit.")
    commands = [
        "config wireless-controller mpsk-profile", f'edit "{profile}"',
        "config mpsk-group", f'edit "{group}"', "config mpsk-key", f'edit "{entry}"',
        f"set concurrent-client-limit-type {mode}",
    ]
    if mode == "specified":
        commands.append(f"set concurrent-clients {maximum}")
    return commands


@sensitive_variables("token", "commands", "script", "payload")
def upload_key_script(origin, vdom, token, ca_file, commands, *, skip_certificate_validation):
    upload_config_script(
        origin, vdom, token, ca_file, [*commands, "next", "end", "next", "end", "next", "end", ""],
        skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "commands", "script", "payload")
def upload_config_script(origin, vdom, token, ca_file, commands, *, skip_certificate_validation):
    from base64 import b64encode

    script = "\n".join(commands)
    try:
        payload = request_mpsk_json(
            origin, vdom, token, ca_file, "/api/v2/monitor/system/config-script/upload",
            data={"filename": "taco-key-change.conf", "file_content": b64encode(script.encode()).decode()},
            skip_certificate_validation=skip_certificate_validation,
        )
    except DiscoveryError as error:
        if "HTTP 403" in str(error):
            raise DiscoveryError("FortiGate denied configuration-script upload for this API account (HTTP 403).") from None
        raise
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise DiscoveryError("FortiGate did not confirm the targeted key change.")


@sensitive_variables("token")
def update_key_client_limit(origin, vdom, token, ca_file, profile, group, entry, mode, maximum,
                            *, skip_certificate_validation=False, schedule=None):
    commands = key_edit_commands(profile, group, entry, mode, maximum)
    if schedule is not None:
        commands.extend(schedule_commands(schedule))
    upload_key_script(
        origin, vdom, token, ca_file, commands,
        skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("passphrase")
def script_passphrase(passphrase):
    if not re.fullmatch(r"[ -~]{8,64}", passphrase) or any(char in passphrase for char in ('"', "\\", "$", "`", "?", "#")):
        raise DiscoveryError("This PSK contains characters the targeted FortiOS script cannot safely encode.")
    return passphrase


@sensitive_variables("token", "passphrase", "commands")
def add_key_to_group(origin, vdom, token, ca_file, profile, group, entry, passphrase, mode, maximum,
                     schedule=None, *, skip_certificate_validation=False):
    passphrase = script_passphrase(passphrase)
    commands = key_edit_commands(profile, group, entry, mode, maximum)
    commands.extend(["set key-type wpa2-personal", f'set passphrase "{passphrase}"'])
    if schedule:
        commands.extend(schedule_commands(schedule))
    upload_key_script(
        origin, vdom, token, ca_file, commands, skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "keys", "passphrase", "commands")
def add_keys_to_group(origin, vdom, token, ca_file, profile, group, keys, *, skip_certificate_validation=False):
    commands = []
    for entry, passphrase, mode, maximum, *schedules in keys:
        edit = key_edit_commands(profile, group, entry, mode, maximum)
        if not commands:
            commands.extend(edit[:5])
        commands.extend(edit[5:])
        commands.extend(["set key-type wpa2-personal", f'set passphrase "{script_passphrase(passphrase)}"'])
        if schedules:
            commands.extend(schedule_commands(schedules[0]))
        commands.append("next")
    commands.extend(["end", "next", "end", "next", "end", ""])
    upload_config_script(origin, vdom, token, ca_file, commands, skip_certificate_validation=skip_certificate_validation)


@sensitive_variables("token")
def remove_key_from_group(origin, vdom, token, ca_file, profile, group, entry, *, skip_certificate_validation=False):
    remove_keys_from_profile(
        origin, vdom, token, ca_file, profile, [(group, entry)],
        skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "payload")
def delete_mpsk_key(origin, vdom, token, ca_file, profile, group, entry, *, skip_certificate_validation=False):
    profile, group, entry = (quote(name, safe="") for name in (profile, group, entry))
    path = f"{MPSK_PROFILES_PATH}/{profile}/mpsk-group/{group}/mpsk-key/{entry}"
    payload = request_mpsk_json(
        origin, vdom, token, ca_file, path, delete=True,
        skip_certificate_validation=skip_certificate_validation,
    )
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise DiscoveryError("FortiGate did not confirm deletion of the individual MPSK entry.")


@sensitive_variables("token")
def remove_keys_from_profile(origin, vdom, token, ca_file, profile, entries, *, skip_certificate_validation=False):
    commands = ["config wireless-controller mpsk-profile", f'edit "{profile}"', "config mpsk-group"]
    for group, entry in entries:
        key_edit_commands(profile, group, entry, "default", None)  # Validate all interpolated names.
        commands.extend([f'edit "{group}"', "config mpsk-key", f'delete "{entry}"', "end", "next"])
    commands.extend(["end", "next", "end", ""])
    upload_config_script(
        origin, vdom, token, ca_file, commands, skip_certificate_validation=skip_certificate_validation,
    )


@sensitive_variables("token", "passphrase", "commands")
def replace_key_passphrase(origin, vdom, token, ca_file, profile, group, entry, passphrase, revision,
                           *, skip_certificate_validation=False):
    if type(revision) is not int or not 1 <= revision <= 2147483647:
        raise DiscoveryError("Invalid PSK revision.")
    passphrase = script_passphrase(passphrase)
    commands = key_edit_commands(profile, group, entry, "default", None)[:-1]
    commands.extend([f'set passphrase "{passphrase}"', f'set comment "TACO PSK revision {revision}"'])
    upload_key_script(
        origin, vdom, token, ca_file, commands, skip_certificate_validation=skip_certificate_validation,
    )
