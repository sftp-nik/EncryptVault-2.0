#!/usr/bin/env python3
"""EncryptVault desktop GUI. Compatible with existing EncryptVault2 vault files."""
import base64
import json
import secrets
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QFileDialog, QTableWidget,
    QTableWidgetItem, QMessageBox, QAbstractItemView, QHeaderView,
    QStackedWidget, QProgressBar,
)
from cryptography.exceptions import InvalidTag
import vault

STYLE = """
QWidget { background: #0b111c; color: #e5eaf0; font: 13px 'Segoe UI', Arial; }
QLabel#brand { font-size: 28px; font-weight: bold; color: #53dfc2; }
QLabel#heading { font-size: 21px; font-weight: bold; }
QLabel#subtle { color: #a2b4c3; }
QLineEdit { background: #192434; border: 1px solid #334355; border-radius: 8px; padding: 12px; }
QLineEdit:focus { border: 1px solid #53dfc2; }
QPushButton { background: #23493f; border: 1px solid #397e68; border-radius: 8px;
              padding: 11px 16px; color: #f4fffc; font-weight: bold; }
QPushButton:hover { background: #327660; }
QPushButton:disabled { background: #23303b; color: #7b8793; }
QPushButton#secondary { background: #192434; border: 1px solid #334355; }
QTableWidget { background: #131e2b; alternate-background-color: #172434;
               border: 1px solid #334355; border-radius: 8px; }
QHeaderView::section { background: #1b2a39; padding: 10px; border: 0; color: #adc2d0; }
QProgressBar { border: 1px solid #334355; background: #182433; text-align: center; }
QProgressBar::chunk { background: #53dfc2; }
"""

def create_vault(password):
    """Same key.json format as the existing vault.py command-line application."""
    if vault.ROOT.exists():
        raise ValueError("A vault directory already exists; refusing to replace it.")
    if len(password) < 16:
        raise ValueError("Use a master password with at least 16 characters.")
    salt = secrets.token_bytes(16)
    key = secrets.token_bytes(32)
    wrapped = vault.seal(vault.derive(password, salt), key, vault.HEADER)
    vault.ROOT.mkdir(mode=0o700)
    (vault.ROOT / "files").mkdir(mode=0o700)
    vault.write_new(
        vault.ROOT / "key.json",
        json.dumps({
            "version": 1, "salt": salt.hex(),
            "wrapped": base64.b64encode(wrapped).decode("ascii"),
        }).encode("utf-8"),
    )
    return key

def unlock_vault(password):
    metadata = json.loads((vault.ROOT / "key.json").read_text(encoding="utf-8"))
    if metadata.get("version") != 1:
        raise ValueError("Unsupported vault version.")
    salt = bytes.fromhex(metadata["salt"])
    if len(salt) != 16:
        raise ValueError("Invalid vault salt.")
    wrapped = base64.b64decode(metadata["wrapped"], validate=True)
    key = vault.unseal(vault.derive(password, salt), wrapped, vault.HEADER)
    if len(key) != 32:
        raise ValueError("Invalid vault master key.")
    return key

def get_records(key):
    records = []
    for path in sorted((vault.ROOT / "files").glob("*.ev")):
        try:
            metadata, _ = vault.read_record(key, path.stem)
            records.append((path.stem, metadata["name"], metadata["size"]))
        except (InvalidTag, ValueError, OSError, KeyError, TypeError):
            records.append((path.stem, "[damaged/unreadable]", None))
    return records

def import_one(key, filename):
    return vault.move_to_vault(key, filename)  # Verify and move into vault.

def export_one(key, file_id, output_path):
    _, contents = vault.read_record(key, file_id)
    vault.write_new(output_path, contents)  # Exclusive creation: no overwrites.

class Task(QThread):
    success = Signal(object)
    failure = Signal(str)

    def __init__(self, function, *arguments):
        super().__init__()
        self.function, self.arguments = function, arguments

    def run(self):
        try:
            self.success.emit(self.function(*self.arguments))
        except Exception as error:
            self.failure.emit(f"{type(error).__name__}: {error}")

class VaultWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.key = None
        self.records = []
        self.task = None
        self.resize(950, 670)
        self.setMinimumSize(640, 450)
        self.setWindowTitle("EncryptVault 2.0 | Secure File Vault")
        self.pages = QStackedWidget()
        self.setCentralWidget(self.pages)
        self.login_page = self.build_login()
        self.vault_page = self.build_vault()
        self.pages.addWidget(self.login_page)
        self.pages.addWidget(self.vault_page)
        self.lock()

    def label(self, value, style=None):
        label = QLabel(value)
        if style:
            label.setObjectName(style)
        label.setWordWrap(True)
        return label

    def layout_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 28, 32, 28)
        layout.setSpacing(16)
        return page, layout

    def build_login(self):
        page, layout = self.layout_page()
        layout.addStretch()
        layout.addWidget(self.label("◈  ENCRYPTVAULT", "brand"), alignment=Qt.AlignCenter)
        layout.addWidget(self.label("PRIVATE FILE STORAGE  •  AES-256-GCM", "subtle"),
                         alignment=Qt.AlignCenter)
        layout.addSpacing(20)
        self.login_heading = self.label("", "heading")
        layout.addWidget(self.login_heading, alignment=Qt.AlignCenter)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setPlaceholderText("Master password")
        self.password.setMaximumWidth(450)
        layout.addWidget(self.password, alignment=Qt.AlignCenter)
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.Password)
        self.confirm.setPlaceholderText("Confirm master password")
        self.confirm.setMaximumWidth(450)
        layout.addWidget(self.confirm, alignment=Qt.AlignCenter)
        self.login_button = QPushButton()
        self.login_button.setMaximumWidth(450)
        self.login_button.clicked.connect(self.authenticate)
        layout.addWidget(self.login_button, alignment=Qt.AlignCenter)
        self.password.returnPressed.connect(self.authenticate)
        self.confirm.returnPressed.connect(self.authenticate)
        layout.addWidget(self.label("No password recovery. Back up the entire vault folder.", "subtle"),
                         alignment=Qt.AlignCenter)
        layout.addStretch()
        return page

    def build_vault(self):
        page, layout = self.layout_page()
        header = QHBoxLayout()
        header.addWidget(self.label("◈  ENCRYPTVAULT", "brand"))
        header.addStretch()
        lock_button = QPushButton("Lock vault")
        lock_button.setObjectName("secondary")
        lock_button.clicked.connect(self.lock)
        header.addWidget(lock_button)
        layout.addLayout(header)
        layout.addWidget(self.label("Local encryption • Source removed after verified vault import", "subtle"))
        buttons = QHBoxLayout()
        self.import_button = QPushButton("＋ Move files to vault")
        self.import_button.clicked.connect(self.import_files)
        self.export_button = QPushButton("↗ Export selected")
        self.export_button.clicked.connect(self.export_selected)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("secondary")
        self.refresh_button.clicked.connect(self.refresh)
        for button in (self.import_button, self.export_button, self.refresh_button):
            buttons.addWidget(button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["File name", "Original size", "Encrypted record ID"])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        layout.addWidget(self.table)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        layout.addWidget(self.progress)
        self.status = self.label("", "subtle")
        layout.addWidget(self.status)
        return page

    def lock(self):
        if self.task is not None:
            QMessageBox.warning(self, "Busy", "Finish the current operation before locking.")
            return
        self.key = None
        self.records = []
        self.table.setRowCount(0)
        self.setup_mode = not (vault.ROOT / "key.json").exists()
        self.login_heading.setText("Create your encrypted vault" if self.setup_mode else "Unlock your vault")
        self.login_button.setText("Create vault" if self.setup_mode else "Unlock vault")
        self.confirm.setVisible(self.setup_mode)
        self.password.clear()
        self.confirm.clear()
        self.pages.setCurrentWidget(self.login_page)

    def launch(self, function, finished, *arguments):
        if self.task is not None:
            return
        controls = (self.login_button, self.import_button, self.export_button, self.refresh_button)
        for control in controls:
            control.setEnabled(False)
        self.progress.show()
        worker = Task(function, *arguments)
        self.task = worker

        def end():
            self.task = None
            self.progress.hide()
            for control in controls:
                control.setEnabled(True)

        def success(result):
            end()
            finished(result)

        def failure(message):
            end()
            QMessageBox.critical(self, "Operation failed", message)

        worker.success.connect(success)
        worker.failure.connect(failure)
        worker.start()

    def authenticate(self):
        password = self.password.text()
        if self.setup_mode:
            if len(password) < 16:
                QMessageBox.warning(self, "Short password", "Use at least 16 characters.")
                return
            if password != self.confirm.text():
                QMessageBox.warning(self, "Password mismatch", "The passwords do not match.")
                return
            self.launch(create_vault, self.unlocked, password)
        else:
            self.launch(unlock_vault, self.unlocked, password)

    def unlocked(self, key):
        self.key = key
        self.password.clear()
        self.confirm.clear()
        self.pages.setCurrentWidget(self.vault_page)
        self.refresh()

    def refresh(self):
        if self.key is not None:
            self.launch(get_records, self.show_records, self.key)

    def show_records(self, records):
        self.records = records
        self.table.setRowCount(len(records))
        for row, (ident, name, size) in enumerate(records):
            columns = (name, f"{size / 1024:.1f} KiB" if size is not None else "Unknown", ident)
            for col, value in enumerate(columns):
                self.table.setItem(row, col, QTableWidgetItem(value))
        self.status.setText(f"{len(records)} encrypted record(s) • {vault.ROOT}")

    def import_files(self):
        filenames, _ = QFileDialog.getOpenFileNames(self, "Select files to move into vault")
        if not filenames:
            return

        def work():
            moved, failed = [], []
            for filename in filenames:
                try:
                    moved.append(import_one(self.key, filename))
                except Exception as exc:
                    failed.append(f"{Path(filename).name}: {exc}")
            return len(moved), failed

        def finished(result):
            count, failed = result
            message = f"Moved {count} file(s). Originals removed only after verified encryption."
            if failed:
                message += "\n\nFailed moves (check original files):\n" + "\n".join(failed[:8])
                QMessageBox.warning(self, "Move finished with errors", message)
            else:
                QMessageBox.information(self, "Move complete", message)
            self.refresh()
        self.launch(work, finished)

    def export_selected(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select a file", "Choose a file to export.")
            return
        ident, name, size = self.records[row]
        if size is None:
            QMessageBox.warning(self, "Damaged file", "The selected record is not readable.")
            return
        destination, _ = QFileDialog.getSaveFileName(self, "Save decrypted copy", name)
        if not destination:
            return
        output = Path(destination)
        if output.exists():
            QMessageBox.warning(self, "Destination exists", "Choose a new filename; overwriting is disabled.")
            return
        self.launch(export_one,
                    lambda _: QMessageBox.information(self, "Export complete", "Decrypted copy saved."),
                    self.key, ident, output)

    def closeEvent(self, event):
        if self.task is not None:
            QMessageBox.warning(self, "Busy", "Wait for the current operation to finish.")
            event.ignore()
        else:
            self.key = None
            event.accept()

def main():
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = VaultWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
