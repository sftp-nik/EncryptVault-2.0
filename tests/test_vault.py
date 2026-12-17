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
