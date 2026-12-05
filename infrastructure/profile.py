from contextlib import contextmanager
from tempfile import NamedTemporaryFile

from django.views.decorators.debug import sensitive_variables

from .fortigate import create_profile, discover
from .token import decrypt_token


@contextmanager
@sensitive_variables("token")
def fortigate_access(target):
    token = decrypt_token(target)
    with NamedTemporaryFile(mode="w", encoding="ascii") as ca:
        if target.ca_pem:
            ca.write(target.ca_pem)
            ca.flush()
        yield token, ca.name if target.ca_pem else None


@sensitive_variables("token")
def read_inventory(target, *, include_key_names=False):
    with fortigate_access(target) as (token, ca_path):
        options = {"skip_certificate_validation": target.skip_certificate_validation}
        if include_key_names:
            options["include_key_names"] = True
        return discover(target.origin, target.vdom, token, ca_path, **options)


@sensitive_variables("token")
def profile_request(target, name=None, *, include_key_names=False):
    if name is None:
        return read_inventory(target, include_key_names=include_key_names)
    with fortigate_access(target) as (token, ca_path):
        return create_profile(
            target.origin, target.vdom, token, name, ca_path,
            skip_certificate_validation=target.skip_certificate_validation,
        )


def policies_for(target):
    return target.policies.filter(
        origin=target.origin, vdom=target.vdom, profile=target.profile,
    ).select_related("local_group", "remote_group__connection").defer(
        "remote_group__connection__encrypted_key",
    )

