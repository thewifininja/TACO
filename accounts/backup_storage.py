import base64
from contextlib import contextmanager, suppress
from ftplib import FTP, FTP_TLS, all_errors as ftp_errors
from io import BytesIO
from pathlib import PurePosixPath, PureWindowsPath
from shutil import copyfileobj
from ssl import create_default_context
from uuid import uuid4

import paramiko
import smbclient
from django.views.decorators.debug import sensitive_variables
from smbprotocol.exceptions import SMBException

from .backup_file import BackupError
from .models import BackupDestination


PORTS = {"sftp": 22, "smb": 445, "ftps": 21, "ftp": 21}
TRANSFER_ERRORS = (*ftp_errors, paramiko.SSHException, SMBException)
CHUNK_SIZE = 1024 * 1024


def parse_host_key(value):
    key_type, key_data, *_ = value.split()
    key = paramiko.PKey.from_type_string(key_type, base64.b64decode(key_data, validate=True))
    if key.get_name() != key_type:
        raise ValueError("The SSH host key type does not match its contents.")
    return key


class FTPStorage:
    def __init__(self, client):
        self.client = client

    def put(self, source, path):
        self.client.storbinary(f"STOR {path}", source, blocksize=CHUNK_SIZE)

    def get(self, path, target):
        self.client.retrbinary(f"RETR {path}", target.write, blocksize=CHUNK_SIZE)

    def rename(self, source, target):
        self.client.rename(source, target)

    def remove(self, path):
        self.client.delete(path)


class FileStorage:
    def __init__(self, open_file, rename, remove):
        self.open_file = open_file
        self.rename = rename
        self.remove = remove

    def put(self, source, path):
        with self.open_file(path, "wb") as remote:
            copyfileobj(source, remote, CHUNK_SIZE)

    def get(self, path, target):
        with self.open_file(path, "rb") as remote:
            copyfileobj(remote, target, CHUNK_SIZE)


@sensitive_variables()
@contextmanager
def connect(destination, password):
    protocol = destination.protocol
    try:
        if protocol == BackupDestination.Protocol.SFTP:
            with paramiko.SSHClient() as ssh:
                if destination.host_key:
                    key = parse_host_key(destination.host_key)
                    host = destination.host if destination.port == 22 else f"[{destination.host}]:{destination.port}"
                    ssh.get_host_keys().add(host, key.get_name(), key)
                else:
                    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                ssh.connect(
                    destination.host, port=destination.port, username=destination.username, password=password,
                    look_for_keys=False, allow_agent=False, timeout=6, banner_timeout=6, auth_timeout=6,
                    channel_timeout=30,
                )
                with ssh.open_sftp() as sftp:
                    sftp.get_channel().settimeout(30)
                    yield FileStorage(sftp.open, sftp.rename, sftp.remove)
        elif protocol == BackupDestination.Protocol.SMB:
            cache = {}
            options = {
                "username": destination.username, "password": password, "port": destination.port,
                "encrypt": True, "connection_timeout": 6, "auth_protocol": "ntlm", "connection_cache": cache,
            }
            try:
                yield FileStorage(
                    lambda path, mode: smbclient.open_file(path, mode, **options),
                    lambda source, target: smbclient.rename(source, target, **options),
                    lambda path: smbclient.remove(path, **options),
                )
            finally:
                smbclient.reset_connection_cache(fail_on_error=False, connection_cache=cache)
        else:
            ftp = FTP_TLS(context=create_default_context(), timeout=10) if protocol == "ftps" else FTP(timeout=10)
            with ftp:
                ftp.connect(destination.host, destination.port)
                ftp.login(destination.username, password)
                if protocol == "ftps":
                    ftp.prot_p()
                yield FTPStorage(ftp)
    except paramiko.BadHostKeyException:
        raise BackupError("The SFTP server did not present the configured host key.") from None
    except TRANSFER_ERRORS:
        raise BackupError("Could not access the backup destination. Check the server, folder, credentials, and permissions.") from None


def remote_path(destination, filename):
    if destination.protocol == BackupDestination.Protocol.SMB:
        folder = "\\".join(destination.folder.split("/"))
        return str(PureWindowsPath(rf"\\{destination.host}\{folder}") / filename)
    return str(PurePosixPath(destination.folder) / filename)


def upload(storage, path, source):
    staging = f"{path}.{uuid4().hex}.partial"
    try:
        storage.put(source, staging)
        storage.rename(staging, path)
    except TRANSFER_ERRORS:
        with suppress(*TRANSFER_ERRORS):
            storage.remove(staging)
        raise


@sensitive_variables()
def test_destination(destination, password):
    path = remote_path(destination, f".taco-connection-test-{uuid4().hex}")
    content = b"TACO backup destination test"
    with connect(destination, password) as storage:
        upload(storage, path, BytesIO(content))
        try:
            downloaded = BytesIO()
            storage.get(path, downloaded)
            if downloaded.getvalue() != content:
                raise BackupError("The server returned different data from the test file.")
        finally:
            storage.remove(path)
