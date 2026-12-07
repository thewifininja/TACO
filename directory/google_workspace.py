import json
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import quote

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import AuthorizedSession
from google.oauth2.service_account import Credentials
from requests import RequestException

from .providers import (
    DirectoryImportError,
    DirectorySnapshot,
    GroupRecord,
    OrgUnitRecord,
    UserRecord,
)


BASE_URL = "https://admin.googleapis.com/admin/directory/v1"
IMPORT_WINDOW = 1800
SCOPES = tuple(
    f"https://www.googleapis.com/auth/admin.directory.{resource}.readonly"
    for resource in ("user", "group", "group.member", "orgunit")
)


def workspace_credentials(data, subject):
    try:
        key = json.loads(data)
        if (
            key.get("type") != "service_account"
            or key.get("token_uri") != "https://oauth2.googleapis.com/token"
            or key.get("universe_domain", "googleapis.com") != "googleapis.com"
        ):
            raise ValueError("Unexpected Google service account configuration")
        return Credentials.from_service_account_info(key, scopes=SCOPES, subject=subject)
    except (TypeError, ValueError, AttributeError, GoogleAuthError):
        raise DirectoryImportError("Upload a valid Google Cloud service account JSON key.") from None


class WorkspaceDirectory:
    def __init__(self, customer, subject, key_file=None, *, key_data=None):
        self.customer = customer
        self.subject = subject
        self.key_file = key_file
        self.key_data = key_data

    def fetch_snapshot(self):
        if not self.subject or not (self.key_file or self.key_data):
            raise DirectoryImportError("Configure the Workspace delegated account and key file.")
        try:
            key = self.key_data if self.key_data is not None else Path(self.key_file).read_bytes()
        except OSError:
            raise DirectoryImportError("The Google service account key file could not be read.") from None
        credentials = workspace_credentials(key, self.subject)

        try:
            with AuthorizedSession(credentials, refresh_timeout=15) as session:
                return self.read_directory(DirectoryAPI(session))
        except GoogleAuthError as error:
            raise DirectoryImportError("Google authentication failed. Check delegation and the key.") from error
        except RequestException as error:
            raise DirectoryImportError("Could not reach the Google Directory API.") from error
        except (KeyError, TypeError, ValueError) as error:
            raise DirectoryImportError("Google returned an incomplete or inconsistent directory.") from error

    def read_directory(self, api):
        units = list(api.list_records(
            f"customer/{self.customer}/orgunits", "organizationUnits", "orgUnits",
            type="ALL_INCLUDING_PARENT",
            fields="kind,organizationUnits(orgUnitId,orgUnitPath,parentOrgUnitPath)",
        ))
        unit_ids = {record["orgUnitPath"]: record["orgUnitId"] for record in units}
        org_units = tuple(
            OrgUnitRecord(
                record["orgUnitId"],
                record["orgUnitPath"],
                None if record["orgUnitPath"] == "/" else unit_ids[record["parentOrgUnitPath"]],
            )
            for record in units
        )

        users = tuple(
            UserRecord(
                record["id"], record["primaryEmail"], record["name"]["fullName"],
                unit_ids[record["orgUnitPath"]],
                record["suspended"] or record.get("archived", False),
            )
            for record in api.list_records(
                "users", "users", "users", customer=self.customer, maxResults=500,
                fields="kind,nextPageToken,users(id,primaryEmail,name/fullName,orgUnitPath,suspended,archived)",
            )
        )
        user_ids = {user.id for user in users}
        groups = tuple(
            GroupRecord(record["id"], record["email"])
            for record in api.list_records(
                "groups", "groups", "groups", customer=self.customer, maxResults=200,
                fields="kind,nextPageToken,groups(id,email)",
            )
        )
        memberships = set()
        for group in groups:
            for member in api.list_records(
                f"groups/{quote(group.id, safe='')}/members", "members", "members",
                maxResults=200, includeDerivedMembership="false",
                fields="kind,nextPageToken,members(id,type)",
            ):
                if member["type"] == "USER" and member["id"] in user_ids:
                    memberships.add((member["id"], group.id))

        return DirectorySnapshot(org_units, groups, users, tuple(sorted(memberships)))


class DirectoryAPI:
    def __init__(self, session):
        self.session = session
        self.deadline = monotonic() + IMPORT_WINDOW

    def page(self, path, params):
        for attempt in range(5):
            remaining = self.deadline - monotonic()
            if remaining <= 0:
                raise DirectoryImportError("Google sync exceeded the import window.")
            with self.session.get(
                f"{BASE_URL}/{path}", params=params, timeout=min(15, remaining),
                max_allowed_time=remaining, allow_redirects=False,
            ) as response:
                status = response.status_code
                if status == 200:
                    return response.json()
                if status not in {429, 500, 502, 503, 504} or attempt == 4:
                    raise DirectoryImportError(
                        f"Google Directory API returned HTTP {status}. Check the Workspace connection and try again."
                    )
                retry_after = response.headers.get("Retry-After", "")
            delay = max(2 ** attempt, int(retry_after) if retry_after.isdecimal() and len(retry_after) < 8 else 0)
            if delay >= self.deadline - monotonic():
                raise DirectoryImportError("Google requested a retry beyond the import window.")
            sleep(delay)

    def list_records(self, path, collection, kind, **params):
        seen_tokens = set()
        while True:
            page = self.page(path, params)
            expected_kinds = (f"directory#{kind}", f"admin#directory#{kind}")
            if not isinstance(page, dict) or page.get("kind") not in expected_kinds:
                raise DirectoryImportError("Google returned an unexpected directory response.")
            records = page.get(collection, [])
            if not isinstance(records, list):
                raise DirectoryImportError("Google returned an unexpected directory collection.")
            yield from records
            token = page.get("nextPageToken")
            if token is None:
                return
            if not isinstance(token, str) or not token or token in seen_tokens:
                raise DirectoryImportError("Google returned an invalid directory continuation token.")
            seen_tokens.add(token)
            params["pageToken"] = token
