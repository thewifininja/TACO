from collections import deque
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import UUID

import requests
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.views.decorators.debug import sensitive_variables

from .providers import DirectoryImportError, DirectorySnapshot, GroupRecord, OrgUnitRecord, UserRecord


GRAPH = "https://graph.microsoft.com"
ROOT = "root"
RETRYABLE = {429, 500, 502, 503, 504}


def object_id(record):
    try:
        return str(UUID(record["id"]))
    except (KeyError, ValueError, TypeError, AttributeError):
        raise DirectoryImportError("Microsoft Graph returned an invalid directory object ID.") from None


def address(record):
    value = record.get("mail")
    if not isinstance(value, str) or len(value) > 254:
        return ""
    try:
        validate_email(value)
    except ValidationError:
        return ""
    return value


class EntraDirectory:
    def __init__(self, tenant_id, client_id, secret):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.secret = secret

    @sensitive_variables("request", "response")
    def json(self, session, method, url, **request):
        for attempt in range(5):
            remaining = self.deadline - monotonic()
            if remaining <= 0:
                raise DirectoryImportError("Microsoft Graph exceeded the directory sync time limit.")
            try:
                response = session.request(
                    method, url, timeout=min(30, remaining), allow_redirects=False, **request,
                )
            except requests.RequestException:
                raise DirectoryImportError("Couldn't connect to Microsoft Entra ID.") from None
            if response.status_code not in RETRYABLE:
                break
            self.backoff(self.retry_delay(response.headers.get("Retry-After"), attempt), attempt)
        if response.status_code != 200:
            if url.startswith("https://login.microsoftonline.com/"):
                raise DirectoryImportError("Microsoft Entra ID rejected authentication. Check the tenant, app ID, and client secret.")
            if response.status_code == 403:
                raise DirectoryImportError("Microsoft Graph denied access. Check application permissions and tenant admin consent.")
            raise DirectoryImportError(f"Microsoft Graph couldn't complete the directory read (HTTP {response.status_code}).")
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise DirectoryImportError("Microsoft Graph returned an invalid response.")
        return data

    @staticmethod
    def retry_delay(retry_after, attempt):
        value = str(retry_after or "")
        return int(value) if value.isascii() and value.isdecimal() and len(value) < 8 else 2**attempt

    def backoff(self, delay, attempt):
        if attempt >= 4 or monotonic() + delay >= self.deadline:
            raise DirectoryImportError("Microsoft Graph is busy or throttled. Try syncing again later.")
        sleep(delay)

    @staticmethod
    def page_url(url, path, seen):
        try:
            link = urlsplit(url)
        except ValueError:
            raise DirectoryImportError("Microsoft Graph returned an invalid pagination link.") from None
        if link.scheme != "https" or link.netloc != "graph.microsoft.com" or link.path != f"/v1.0/{path}" or url in seen:
            raise DirectoryImportError("Microsoft Graph returned an invalid pagination link.")
        seen.add(url)
        return url

    @staticmethod
    def page_data(page):
        if not isinstance(page, dict):
            raise DirectoryImportError("Microsoft Graph returned an invalid directory page.")
        rows = page.get("value")
        next_url = page.get("@odata.nextLink", "")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows) or not isinstance(next_url, str):
            raise DirectoryImportError("Microsoft Graph returned an incomplete directory page.")
        return rows, next_url

    def pages(self, session, path, fields):
        url = f"{GRAPH}/v1.0/{path}?$select={fields}&$top=999"
        seen = set()
        while url:
            rows, url = self.page_data(self.json(session, "GET", self.page_url(url, path, seen)))
            yield from rows

    def memberships(self, session, groups, user_ids):
        pending = deque((group.id, f"{GRAPH}/v1.0/groups/{group.id}/members", 0) for group in groups)
        seen = set()
        while pending:
            batch = [pending.popleft() for _ in range(min(20, len(pending)))]
            requests_data = [
                {"id": group_id, "method": "GET", "url": url.removeprefix(f"{GRAPH}/v1.0")}
                for group_id, url, _ in batch
            ]
            responses = self.json(session, "POST", f"{GRAPH}/v1.0/$batch", json={"requests": requests_data}).get("responses")
            if not isinstance(responses, list) or not all(isinstance(response, dict) for response in responses):
                raise DirectoryImportError("Microsoft Graph returned an incomplete membership batch.")
            by_id = {response.get("id"): response for response in responses}
            if len(responses) != len(batch) or by_id.keys() != {group_id for group_id, _, _ in batch}:
                raise DirectoryImportError("Microsoft Graph returned an incomplete membership batch.")
            retries = []
            for group_id, url, attempt in batch:
                response = by_id[group_id]
                status = response.get("status")
                if status in RETRYABLE:
                    headers = {name.lower(): value for name, value in response.get("headers", {}).items()}
                    retries.append((group_id, url, attempt, headers.get("retry-after")))
                    continue
                if status == 403:
                    raise DirectoryImportError("Microsoft Graph denied a membership read. Check permissions for hidden groups.")
                if status != 200:
                    raise DirectoryImportError("Microsoft Graph couldn't complete a group membership read.")
                rows, next_url = self.page_data(response.get("body"))
                seen.add(url)
                if next_url:
                    self.page_url(next_url, f"groups/{group_id}/members", seen)
                    pending.append((group_id, next_url, 0))
                for member in rows:
                    member_id = object_id(member)
                    if member_id in user_ids:
                        yield member_id, group_id
            if retries:
                # Graph throttles individual operations in a successful batch response.
                delays = [self.retry_delay(value, attempt) for _, _, attempt, value in retries]
                self.backoff(max(delays), max(attempt for _, _, attempt, _ in retries))
                pending.extend((group_id, url, attempt + 1) for group_id, url, attempt, _ in retries)

    @sensitive_variables("token", "session")
    def fetch_snapshot(self):
        # Finish within the existing 35-minute directory sync lease.
        self.deadline = monotonic() + 30 * 60
        with requests.Session() as session:
            token = self.json(
                session, "POST", f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token",
                data={"client_id": str(self.client_id), "client_secret": self.secret,
                      "grant_type": "client_credentials", "scope": f"{GRAPH}/.default"},
            ).get("access_token")
            if not isinstance(token, str) or not token:
                raise DirectoryImportError("Microsoft Entra ID didn't return a Graph access token.")
            session.headers["Authorization"] = f"Bearer {token}"

            users = []
            for row in self.pages(session, "users", "id,displayName,mail,accountEnabled"):
                key = object_id(row)
                name = row.get("displayName")
                enabled = row.get("accountEnabled")
                if not isinstance(name, str) or not isinstance(enabled, bool):
                    raise DirectoryImportError("Microsoft Graph didn't return the name or status of an imported user.")
                users.append(UserRecord(key, address(row), name[:255] or key, ROOT, not enabled))
            user_ids = {user.id for user in users}

            groups = []
            for row in self.pages(session, "groups", "id,displayName,mail"):
                key = object_id(row)
                name = row.get("displayName")
                if not isinstance(name, str):
                    raise DirectoryImportError("Microsoft Graph didn't return the name of an imported group.")
                groups.append(GroupRecord(key, address(row), name[:255] or key))
            memberships = set(self.memberships(session, groups, user_ids))

        return DirectorySnapshot((OrgUnitRecord(ROOT, "/"),), tuple(groups), tuple(users), tuple(memberships))
