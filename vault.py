#!/usr/bin/env python3
"""Local, non-destructive encrypted file vault. Single-user CLI."""
import argparse
import base64
import getpass
import json
import os
import secrets
import sys
from pathlib import Path
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

LIMIT = 64 * 1024 * 1024
ROOT = Path.home() / '.encryptvault2'
HEADER = b'EncryptVault2:key:v1'
RECORD = b'EncryptVault2:file:v1'

def derive(password, salt):
    return hash_secret_raw(password.encode('utf-8'), salt, time_cost=3,
                           memory_cost=65536, parallelism=4, hash_len=32, type=Type.ID)

def seal(key, data, context):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, data, context)

def unseal(key, blob, context):
    return AESGCM(key).decrypt(blob[:12], blob[12:], context)

def write_new(path, data):
    # Exclusive creation prevents accidental replacement of existing files.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise

def initialize():
    if ROOT.exists():
        raise ValueError('Vault already exists; initialization will not replace it.')
    password = getpass.getpass('Create master password (at least 16 characters): ')
    if len(password) < 16 or password != getpass.getpass('Confirm password: '):
        raise ValueError('Password too short or confirmation mismatch.')
    salt = secrets.token_bytes(16)
    key = secrets.token_bytes(32)
    wrapped = seal(derive(password, salt), key, HEADER)
    ROOT.mkdir(mode=0o700)
    (ROOT / 'files').mkdir(mode=0o700)
    write_new(ROOT / 'key.json', json.dumps({'version': 1, 'salt': salt.hex(),
              'wrapped': base64.b64encode(wrapped).decode()}).encode())
    print('Vault created:', ROOT)

def unlock():
    meta = json.loads((ROOT / 'key.json').read_text())
    if meta['version'] != 1:
        raise ValueError('Unsupported vault version.')
    password = getpass.getpass('Master password: ')
    return unseal(derive(password, bytes.fromhex(meta['salt'])),
                  base64.b64decode(meta['wrapped']), HEADER)

def add(key, source):
    source = Path(source).expanduser()
    if not source.is_file() or source.is_symlink():
        raise ValueError('Choose one regular file, not a directory or symbolic link.')
    with source.open('rb') as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('File exceeds the 64 MiB limit.')
    ident = secrets.token_hex(16)
    meta = json.dumps({'name': source.name, 'size': len(data)}).encode()
    payload = len(meta).to_bytes(4, 'big') + meta + data
    write_new(ROOT / 'files' / (ident + '.ev'), seal(key, payload, RECORD + ident.encode()))
    print('Encrypted copy stored. Original unchanged. ID:', ident)

def read_record(key, ident):
    if len(ident) != 32 or any(c not in '0123456789abcdef' for c in ident):
        raise ValueError('Invalid file ID.')
    path = ROOT / 'files' / (ident + '.ev')
    with path.open('rb') as f:
        blob = f.read(LIMIT + 65536)
        if f.read(1):
            raise ValueError('Record exceeds size limit.')
    payload = unseal(key, blob, RECORD + ident.encode())
    n = int.from_bytes(payload[:4], 'big')
    meta = json.loads(payload[4:4+n])
    data = payload[4+n:]
    if meta['size'] != len(data):
        raise ValueError('Invalid record size.')
    return meta, data

def listing(key):
    for path in sorted((ROOT / 'files').glob('*.ev')):
        try:
            meta, _ = read_record(key, path.stem)
            print(path.stem, repr(meta['name']), meta['size'], 'bytes')
        except (InvalidTag, ValueError, OSError):
            print(path.stem, '[unreadable or damaged]')

def export(key, ident, destination):
    _, data = read_record(key, ident)
    write_new(Path(destination).expanduser(), data)
    print('Decrypted copy exported. Vault copy unchanged.')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('init')
    p = sub.add_parser('add'); p.add_argument('file')
    sub.add_parser('list')
    p = sub.add_parser('export'); p.add_argument('id'); p.add_argument('destination')
    args = parser.parse_args()
    try:
        if args.command == 'init':
            initialize(); return 0
        key = unlock()
        if args.command == 'add': add(key, args.file)
        elif args.command == 'list': listing(key)
        elif args.command == 'export': export(key, args.id, args.destination)
        return 0
    except InvalidTag:
        print('Authentication failed: incorrect password or damaged vault data.', file=sys.stderr)
    except (OSError, ValueError, KeyError) as exc:
        print('Error:', exc, file=sys.stderr)
    return 1



# Reusable API for the graphical application (compatible with the original format).
def initialize_password(password):
    if ROOT.exists():
        raise ValueError("Vault directory already exists.")
    if len(password)<16:
        raise ValueError("Use at least 16 characters.")
    salt=secrets.token_bytes(16)
    key=secrets.token_bytes(32)
    wrapped=seal(derive(password,salt),key,HEADER)
    ROOT.mkdir(mode=0o700)
    (ROOT/'files').mkdir(mode=0o700)
    write_new(ROOT/'key.json',json.dumps({'version':1,'salt':salt.hex(),
              'wrapped':base64.b64encode(wrapped).decode()}).encode())

def unlock_password(password):
    meta=json.loads((ROOT/'key.json').read_text())
    if meta['version']!=1: raise ValueError('Unsupported vault version.')
    key=unseal(derive(password,bytes.fromhex(meta['salt'])),
               base64.b64decode(meta['wrapped']),HEADER)
    if len(key)!=32: raise ValueError('Invalid master key.')
    return key

def add_file(key,source):
    source=Path(source).expanduser()
    if not source.is_file() or source.is_symlink():
        raise ValueError('Only regular files supported.')
    with source.open('rb') as f:data=f.read(LIMIT+1)
    if len(data)>LIMIT:raise ValueError('File exceeds 64 MiB limit.')
    ident=secrets.token_hex(16)
    meta=json.dumps({'name':source.name,'size':len(data)}).encode()
    payload=len(meta).to_bytes(4,'big')+meta+data
    write_new(ROOT/'files'/(ident+'.ev'),seal(key,payload,RECORD+ident.encode()))
    return ident

def list_records(key):
    result=[]
    for path in sorted((ROOT/'files').glob('*.ev')):
        try:
            meta,_=read_record(key,path.stem)
            result.append({'id':path.stem,'name':meta['name'],'size':meta['size']})
        except (InvalidTag,ValueError,OSError,KeyError,TypeError):
            result.append({'id':path.stem,'error':'Damaged or unreadable record'})
    return result

def export_file(key,ident,destination):
    meta,data=read_record(key,ident)
    write_new(Path(destination).expanduser(),data)
    return destination


def move_to_vault(key, source):
    """Encrypt and verify bytes before removing the original.

    Removal is a normal unlink, not a secure erase of SSDs or backups.
    If removal fails, the encrypted record is retained.
    """
    import hashlib
    import stat

    source = Path(source).expanduser().absolute()
    if source == ROOT or ROOT in source.parents:
        raise ValueError("Cannot move files already inside the vault.")
    before = source.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Only regular files supported, not symlinks.")
    if before.st_size > LIMIT:
        raise ValueError("File exceeds the 64 MiB limit.")
    with source.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("Source changed before import.")
        data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("File exceeds the 64 MiB limit.")
        identifier = secrets.token_hex(16)
        metadata = json.dumps({"name": source.name, "size": len(data)}).encode()
        payload = len(metadata).to_bytes(4, "big") + metadata + data
        write_new(ROOT / "files" / (identifier + ".ev"),
                  seal(key, payload, RECORD + identifier.encode()))

        metadata_back, data_back = read_record(key, identifier)
        if (metadata_back.get("name") != source.name or
            metadata_back.get("size") != len(data) or
            hashlib.sha256(data_back).digest() != hashlib.sha256(data).digest()):
            raise ValueError("Verification failed; source was retained.")

        expected = (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, before.st_ctime_ns)
        for current in (source.lstat(), os.fstat(stream.fileno())):
            actual = (current.st_dev, current.st_ino, current.st_size,
                      current.st_mtime_ns, current.st_ctime_ns)
            if actual != expected:
                raise ValueError("Source changed during encryption; source retained.")
        source.unlink()
    return identifier

if __name__ == '__main__':
    sys.exit(main())
