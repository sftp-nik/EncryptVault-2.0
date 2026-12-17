# EncryptVault 2.0 | Desktop GUI

A local Python vault with a PySide6 desktop interface, Argon2id-based password protection, and AES-256-GCM authenticated encryption. The new GUI reuses the existing `~/.encryptvault2` data format.

## Kali Linux installation

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip libxcb-cursor0
git clone https://github.com/sftp-nik/EncryptVault-2.0.git
cd EncryptVault-2.0
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python gui.py
```

## Windows installation

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python gui.py
```

## Capabilities

- Create or unlock a local password-protected vault.
- Move multiple files into the vault, verifying decrypted bytes before removing each source path.
- Browse protected files and export decrypted copies.
- Reject wrong passwords and modified ciphertext.
- Prevent overwriting existing exported files.
- Remove the original file path only after encrypted record verification succeeds.

## Limitations and security

- 64 MiB individual file size limit; file contents are held in memory during operations.
- No cloud sync, folders, auto-lock, independent security audit, or forgotten-password recovery.
- **Move to Vault removes original files.** Keep an independent, encrypted backup before using it with important data. This is not secure erasure: SSDs, hardlinks, snapshots, sync folders and backups may retain copies.\n- The command-line `add` operation still preserves its originals (different from GUI Move to Vault).
- Keep a safe backup of the entire `~/.encryptvault2` directory, including `key.json`.
- Only install packages from trustworthy sources and do not store irreplaceable data without tested backups.
- The GUI uses a background worker but does not defend against malware or other processes running with your user privileges.

## Existing CLI

```bash
python vault.py init
python vault.py add /path/to/file
python vault.py list
python vault.py export RECORD_ID /path/to/restore
```

Source code is intended for security education, with no warranty.
