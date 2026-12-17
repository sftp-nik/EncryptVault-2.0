import pytest
import vault
from cryptography.exceptions import InvalidTag

@pytest.fixture
def private_root(tmp_path,monkeypatch):
    monkeypatch.setattr(vault,"ROOT",tmp_path/"vault")
    return tmp_path

def test_import_export(private_root):
    password="Long test password for vault"
    vault.initialize_password(password)
    key=vault.unlock_password(password)
    source=private_root/"important.txt"
    source.write_bytes(b"hello secure world")
    ident=vault.add_file(key,source)
    assert source.read_bytes()==b"hello secure world"
    assert vault.list_records(key)[0]["name"]=="important.txt"
    output=private_root/"restored.txt"
    vault.export_file(key,ident,output)
    assert output.read_bytes()==source.read_bytes()
    with pytest.raises(FileExistsError):
        vault.export_file(key,ident,output)

def test_wrong_password(private_root):
    vault.initialize_password("Long test password for vault")
    with pytest.raises(InvalidTag):
        vault.unlock_password("this is the wrong password")

def test_tampering(private_root):
    vault.initialize_password("Long test password for vault")
    key=vault.unlock_password("Long test password for vault")
    file=private_root/"data";file.write_bytes(b"abc")
    ident=vault.add_file(key,file)
    path=vault.ROOT/"files"/(ident+".ev")
    blob=bytearray(path.read_bytes());blob[-1]^=1;path.write_bytes(blob)
    assert "error" in vault.list_records(key)[0]
    with pytest.raises(InvalidTag):
        vault.read_record(key,ident)

def test_password_length(private_root):
    with pytest.raises(ValueError):vault.initialize_password("short")

def test_move_removes_source_after_verified_import(private_root):
    password = "Long test password for vault"
    vault.initialize_password(password)
    key = vault.unlock_password(password)
    source = private_root / "private.txt"
    source.write_bytes(b"private content")
    ident = vault.move_to_vault(key, source)
    assert not source.exists()
    meta, plaintext = vault.read_record(key, ident)
    assert meta["name"] == "private.txt"
    assert plaintext == b"private content"

def test_move_verification_failure_keeps_source(private_root, monkeypatch):
    password = "Long test password for vault"
    vault.initialize_password(password)
    key = vault.unlock_password(password)
    source = private_root / "important.txt"
    source.write_bytes(b"valuable")
    def broken_verify(*args):
        raise ValueError("Simulated verification failure")
    monkeypatch.setattr(vault, "read_record", broken_verify)
    with pytest.raises(ValueError, match="Simulated"):
        vault.move_to_vault(key, source)
    assert source.read_bytes() == b"valuable"

def test_move_rejects_symlinks(private_root):
    password = "Long test password for vault"
    vault.initialize_password(password)
    key = vault.unlock_password(password)
    source = private_root / "original"
    source.write_bytes(b"important")
    link = private_root / "shortcut"
    link.symlink_to(source)
    with pytest.raises(ValueError, match="regular files"):
        vault.move_to_vault(key, link)
    assert source.exists()
