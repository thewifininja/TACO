from contextlib import nullcontext
from unittest.mock import Mock

from django.test import SimpleTestCase

from .google_workspace import DirectoryAPI, WorkspaceDirectory
from .providers import DirectoryImportError


class WorkspaceDirectoryTests(SimpleTestCase):
    def test_normalizes_ous_and_direct_membership(self):
        data = {
            "customer/Cexample/orgunits": [
                {"orgUnitPath": "/Staff", "orgUnitId": "staff", "parentOrgUnitPath": "/"},
                {"orgUnitPath": "/", "orgUnitId": "root"},
            ],
            "users": [
                {
                    "id": "user", "name": {"fullName": "Sample User"},
                    "primaryEmail": "user@example.test", "orgUnitPath": "/Staff",
                    "suspended": False,
                },
                {
                    "id": "archived", "name": {"fullName": "Archived User"},
                    "primaryEmail": "archived@example.test", "orgUnitPath": "/",
                    "suspended": False, "archived": True,
                },
            ],
            "groups": [{"id": "group", "email": "wifi@example.test"}],
            "groups/group/members": [
                {"id": "user", "type": "USER"},
                {"id": "foreign", "type": "USER"},
                {"id": "nested", "type": "GROUP"},
            ],
        }
        api = Mock()
        api.list_records.side_effect = lambda path, *args, **kwargs: iter(data[path])
        result = WorkspaceDirectory("Cexample", "", "").read_directory(api)
        self.assertEqual(result.org_units[0].parent_id, "root")
        self.assertEqual(result.users[0].ou_id, "staff")
        self.assertTrue(result.users[1].suspended)
        self.assertEqual(result.memberships, (("user", "group"),))
        self.assertEqual(api.list_records.call_args.kwargs["includeDerivedMembership"], "false")

    def test_follows_pages_and_rejects_partial_or_repeated_pages(self):
        first = {"kind": "directory#users", "users": [{"id": "1"}], "nextPageToken": "next"}
        last = {"kind": "admin#directory#users", "users": [{"id": "2"}]}
        for second, expected in ((last, ["1", "2"]), (first, None), ({"error": {}}, None)):
            with self.subTest(second=second):
                session = Mock()
                responses = iter((first, second))
                captured_tokens = []

                def get(url, *, params, **kwargs):
                    captured_tokens.append(params.get("pageToken"))
                    self.assertFalse(kwargs["allow_redirects"])
                    response = Mock(status_code=200)
                    response.json.return_value = next(responses)
                    return nullcontext(response)

                session.get.side_effect = get
                records = DirectoryAPI(session).list_records("users", "users", "users")
                if expected:
                    self.assertEqual([record["id"] for record in records], expected)
                else:
                    with self.assertRaises(DirectoryImportError):
                        list(records)
                self.assertEqual(captured_tokens, [None, "next"])
