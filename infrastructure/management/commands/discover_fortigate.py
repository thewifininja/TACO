import getpass
import json
import warnings
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from infrastructure.fortigate import DiscoveryError, discover, fortigate_origin


class Command(BaseCommand):
    help = "Read FortiGate MPSK inventory and output counts and VLANs with credentials omitted."

    def add_arguments(self, parser):
        parser.add_argument("--url", required=True, help="HTTPS management origin")
        parser.add_argument("--vdom", default="", help="VDOM name")
        parser.add_argument("--ca-file", type=Path, help="Trusted CA bundle in PEM format")

    def handle(self, *args, **options):
        try:
            origin = fortigate_origin(options["url"])
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                token = getpass.getpass("FortiGate read-only API token: ").strip()
            if not token or any(character.isspace() for character in token):
                raise DiscoveryError("Enter a non-empty API token with no whitespace.")
            inventory = discover(origin, options["vdom"], token, options["ca_file"])
        except DiscoveryError as error:
            raise CommandError(str(error)) from None
        except (EOFError, getpass.GetPassWarning):
            raise CommandError("Enter the token from a private terminal.") from None
        self.stdout.write(json.dumps(inventory, indent=2))
