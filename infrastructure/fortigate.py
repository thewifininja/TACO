import json
from urllib.parse import urlsplit

import requests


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


def summarize_profiles(payload):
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
                entries.append({
                    "name": label, "vlan": vlan, "key_count": len(keys) if keys is not None else None,
                })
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
    endpoint = fortigate_origin(origin) + MPSK_PROFILES_PATH
    verify = False if skip_certificate_validation else str(ca_file) if ca_file else True
    try:
        with requests.Session() as session:
            session.trust_env = False
            request = session.get if create is None else session.post
            body = {} if create is None else {"json": {"name": create}}
            with request(
                endpoint, params={"vdom": vdom} if vdom else {},
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                timeout=(5, 20), verify=verify,
                allow_redirects=False, stream=True, **body,
            ) as response:
                if response.status_code not in ({200} if create is None else {200, 201}):
                    raise DiscoveryError(f"FortiGate returned HTTP {response.status_code}. Check API permissions and VDOM.")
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


def discover(origin, vdom, token, ca_file=None, *, skip_certificate_validation=False):
    return summarize_profiles(request_profiles(
        origin, vdom, token, ca_file, skip_certificate_validation=skip_certificate_validation,
    ))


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
