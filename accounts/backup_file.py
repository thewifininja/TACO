from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from django.views.decorators.debug import sensitive_variables


MAGIC = b"TACOBACKUP1\n"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK = 1024 * 1024


class BackupError(Exception):
    pass


@sensitive_variables()
def cipher_key(passphrase, salt):
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(passphrase.encode())


@sensitive_variables()
def encrypt(source, destination, passphrase):
    salt, nonce = urandom(SALT_SIZE), urandom(NONCE_SIZE)
    header = MAGIC + salt + nonce
    cipher = Cipher(algorithms.AES(cipher_key(passphrase, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(header)
    destination.write(header)
    while chunk := source.read(CHUNK):
        destination.write(cipher.update(chunk))
    destination.write(cipher.finalize())
    destination.write(cipher.tag)


@sensitive_variables()
def decrypt(source, destination, passphrase):
    header = source.read(len(MAGIC) + SALT_SIZE + NONCE_SIZE)
    source.seek(0, 2)
    end = source.tell() - TAG_SIZE
    if not header.startswith(MAGIC) or end <= len(header):
        raise BackupError("This file is not a supported TACO backup.")
    salt, nonce = header[len(MAGIC):-NONCE_SIZE], header[-NONCE_SIZE:]
    source.seek(end)
    cipher = Cipher(algorithms.AES(cipher_key(passphrase, salt)), modes.GCM(nonce, source.read(TAG_SIZE))).decryptor()
    cipher.authenticate_additional_data(header)
    source.seek(len(header))
    try:
        while source.tell() < end:
            chunk = source.read(min(CHUNK, end - source.tell()))
            if not chunk:
                raise BackupError("The backup file is incomplete.")
            destination.write(cipher.update(chunk))
        destination.write(cipher.finalize())
    except InvalidTag:
        raise BackupError("The backup passphrase is incorrect or the file is damaged.") from None
    destination.seek(0)
