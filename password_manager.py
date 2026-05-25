import datetime as dt
import base64
import csv
import ctypes
from ctypes import wintypes
import json
import os
import shutil
import subprocess
import secrets
import sqlite3
import string
import sys
import tkinter as tk
from pathlib import Path
from collections import Counter
from tkinter import filedialog, messagebox, ttk

import bcrypt
import ttkbootstrap as tb
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from ttkbootstrap.constants import *


APP_TITLE = "KeyDesk"
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
CLIPBOARD_CLEAR_MS = 45_000
KDF_ITERATIONS = 390_000


def get_data_dir():
    if sys.platform == "win32":
        base_dir = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA")
        if base_dir:
            return Path(base_dir) / APP_TITLE
    return Path.home() / f".{APP_TITLE.lower()}"


DATA_DIR = get_data_dir()
try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    DATA_DIR = APP_DIR
KEY_PATH = DATA_DIR / "secret.key"
DB_PATH = DATA_DIR / "secure_password_manager.db"


def migrate_local_data_file(filename):
    source = APP_DIR / filename
    destination = DATA_DIR / filename
    if source.exists() and not destination.exists():
        shutil.copy2(source, destination)


migrate_local_data_file("secret.key")
migrate_local_data_file("secure_password_manager.db")


def utc_now():
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def display_time(value):
    if not value:
        return ""
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(value)[:16]


def derive_vault_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def dpapi_protect(data):
    if sys.platform != "win32":
        raise RuntimeError("Windows Hello quick unlock is only available on Windows.")
    in_buffer = ctypes.create_string_buffer(data)
    in_blob = DataBlob(len(data), ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DataBlob()
    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(data):
    if sys.platform != "win32":
        raise RuntimeError("Windows Hello quick unlock is only available on Windows.")
    in_buffer = ctypes.create_string_buffer(data)
    in_blob = DataBlob(len(data), ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DataBlob()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def windows_hello_result(method_name, message=None):
    if sys.platform != "win32":
        return "Unavailable"
    prompt = (message or "Unlock KeyDesk").replace("'", "''")
    if method_name == "CheckAvailabilityAsync":
        operation = "[Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()"
        result_type = "[Windows.Security.Credentials.UI.UserConsentVerifierAvailability]"
    else:
        operation = (
            "[Windows.Security.Credentials.UI.UserConsentVerifier]"
            f"::RequestVerificationAsync('{prompt}')"
        )
        result_type = "[Windows.Security.Credentials.UI.UserConsentVerificationResult]"

    script = f"""
[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null
[Windows.Foundation.IAsyncOperation``1,Windows.Foundation,ContentType=WindowsRuntime] | Out-Null
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() |
    Where-Object {{ $_.Name -eq 'AsTask' -and $_.IsGenericMethodDefinition -and $_.GetParameters().Count -eq 1 }} |
    Select-Object -First 1
$op = {operation}
$task = $asTask.MakeGenericMethod({result_type}).Invoke($null, @($op))
$task.Wait()
$task.Result.ToString()
"""
    startupinfo = None
    creationflags = 0
    if sys.platform == "win32":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = subprocess.CREATE_NO_WINDOW
    result = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        timeout=90,
        startupinfo=startupinfo,
        creationflags=creationflags,
    )
    if result.returncode != 0:
        return "Unavailable"
    return result.stdout.strip() or "Unavailable"


def windows_hello_available():
    return windows_hello_result("CheckAvailabilityAsync") == "Available"


def windows_hello_status_message(status):
    messages = {
        "Available": "Windows Hello is available for KeyDesk.",
        "DeviceNotPresent": (
            "Windows did not expose a Hello verifier to this desktop app. "
            "Your browser may still support passkeys through WebAuthn."
        ),
        "NotConfiguredForUser": (
            "Windows Hello is installed, but fingerprint, face, or PIN is not configured for this Windows user."
        ),
        "DisabledByPolicy": "Windows Hello is disabled by device or organization policy.",
        "DeviceBusy": "Windows Hello is currently busy. Try again in a moment.",
        "Unavailable": "Windows Hello could not be reached from KeyDesk.",
    }
    return messages.get(status, f"Windows Hello status: {status}")


def request_windows_hello(message):
    return windows_hello_result("RequestVerificationAsync", message) == "Verified"


class VaultDatabase:
    def __init__(self, db_path):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        self.migrate()

    def migrate(self):
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                password_hash BLOB
            )
            """
        )

        user_columns = {
            row["name"] for row in self.cursor.execute("PRAGMA table_info(users)")
        }
        if "kdf_salt" not in user_columns:
            self.cursor.execute("ALTER TABLE users ADD COLUMN kdf_salt BLOB")
        if "encryption_version" not in user_columns:
            self.cursor.execute("ALTER TABLE users ADD COLUMN encryption_version INTEGER DEFAULT 1")
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account TEXT,
                username TEXT,
                password BLOB,
                created_at TEXT
            )
            """
        )

        columns = {
            row["name"] for row in self.cursor.execute("PRAGMA table_info(passwords)")
        }
        if "category" not in columns:
            self.cursor.execute("ALTER TABLE passwords ADD COLUMN category TEXT DEFAULT 'General'")
        if "notes" not in columns:
            self.cursor.execute("ALTER TABLE passwords ADD COLUMN notes TEXT DEFAULT ''")
        if "updated_at" not in columns:
            self.cursor.execute("ALTER TABLE passwords ADD COLUMN updated_at TEXT")
            self.cursor.execute("UPDATE passwords SET updated_at = created_at WHERE updated_at IS NULL")

        self.cursor.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_passwords_lookup
            ON passwords(account, username, category)
            """
        )

        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_id INTEGER,
                password BLOB,
                changed_at TEXT,
                FOREIGN KEY(password_id) REFERENCES passwords(id)
            )
            """
        )
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS categories (
                name TEXT PRIMARY KEY
            )
            """
        )
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
            """
        )
        for category in ["General", "Work", "Personal", "Finance", "Shopping", "Social", "Email"]:
            self.cursor.execute(
                "INSERT OR IGNORE INTO categories (name) VALUES (?)", (category,)
            )
        self.cursor.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('auto_lock_minutes', '5')"
        )
        self.conn.commit()

    def has_master_password(self):
        row = self.cursor.execute("SELECT COUNT(*) AS total FROM users").fetchone()
        return row["total"] > 0

    def get_user(self):
        return self.cursor.execute("SELECT * FROM users LIMIT 1").fetchone()

    def set_master_password(self, password, salt=None, encryption_version=2):
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        salt = salt or secrets.token_bytes(16)
        self.cursor.execute("DELETE FROM users")
        self.cursor.execute(
            """
            INSERT INTO users (id, password_hash, kdf_salt, encryption_version)
            VALUES (1, ?, ?, ?)
            """,
            (hashed, salt, encryption_version),
        )
        self.conn.commit()
        return salt

    def update_master_security(self, password, salt, encryption_version=2):
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        self.cursor.execute(
            """
            UPDATE users
            SET password_hash = ?, kdf_salt = ?, encryption_version = ?
            WHERE id = 1
            """,
            (hashed, salt, encryption_version),
        )
        self.conn.commit()

    def verify_master_password(self, password):
        row = self.cursor.execute("SELECT password_hash FROM users LIMIT 1").fetchone()
        return bool(row and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"]))

    def migrate_password_encryption(self, encrypted_passwords, salt):
        self.conn.execute("BEGIN")
        try:
            for record_id, encrypted_password in encrypted_passwords:
                self.cursor.execute(
                    "UPDATE passwords SET password = ?, updated_at = ? WHERE id = ?",
                    (encrypted_password, utc_now(), record_id),
                )
            self.cursor.execute(
                "UPDATE users SET kdf_salt = ?, encryption_version = 2 WHERE id = 1",
                (salt,),
            )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def update_master_and_passwords(self, password, salt, encrypted_passwords, history_passwords):
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        self.conn.execute("BEGIN")
        try:
            for record_id, encrypted_password in encrypted_passwords:
                self.cursor.execute(
                    "UPDATE passwords SET password = ?, updated_at = ? WHERE id = ?",
                    (encrypted_password, utc_now(), record_id),
                )
            for history_id, encrypted_password in history_passwords:
                self.cursor.execute(
                    "UPDATE password_history SET password = ? WHERE id = ?",
                    (encrypted_password, history_id),
                )
            self.cursor.execute(
                """
                UPDATE users
                SET password_hash = ?, kdf_salt = ?, encryption_version = 2
                WHERE id = 1
                """,
                (hashed, salt),
            )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def all_password_records(self):
        return self.cursor.execute("SELECT id, password FROM passwords ORDER BY id").fetchall()

    def all_history_records(self):
        return self.cursor.execute(
            "SELECT id, password FROM password_history ORDER BY id"
        ).fetchall()

    def all_password_entries(self):
        return self.cursor.execute("SELECT * FROM passwords ORDER BY id").fetchall()

    def replace_all_password_entries(self, entries):
        self.conn.execute("BEGIN")
        try:
            self.cursor.execute("DELETE FROM password_history")
            self.cursor.execute("DELETE FROM passwords")
            for entry in entries:
                self.cursor.execute(
                    """
                    INSERT INTO passwords
                    (account, username, password, category, notes, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry["account"],
                        entry.get("username", ""),
                        entry["password"],
                        entry.get("category", "General"),
                        entry.get("notes", ""),
                        entry.get("created_at") or utc_now(),
                        entry.get("updated_at") or utc_now(),
                    ),
                )
                self.cursor.execute(
                    "INSERT OR IGNORE INTO categories (name) VALUES (?)",
                    (entry.get("category") or "General",),
                )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def list_passwords(self, query=""):
        search = f"%{query.strip()}%"
        if query.strip():
            sql = """
                SELECT id, account, username, category, created_at, updated_at
                FROM passwords
                WHERE account LIKE ? OR username LIKE ? OR category LIKE ? OR notes LIKE ?
                ORDER BY account COLLATE NOCASE, username COLLATE NOCASE
            """
            return self.cursor.execute(sql, (search, search, search, search)).fetchall()
        return self.cursor.execute(
            """
            SELECT id, account, username, category, created_at, updated_at
            FROM passwords
            ORDER BY account COLLATE NOCASE, username COLLATE NOCASE
            """
        ).fetchall()

    def get_password(self, record_id):
        return self.cursor.execute(
            "SELECT * FROM passwords WHERE id = ?", (record_id,)
        ).fetchone()

    def duplicate_exists(self, account, username, ignore_id=None):
        params = [account.strip(), username.strip()]
        sql = """
            SELECT id FROM passwords
            WHERE lower(account) = lower(?) AND lower(coalesce(username, '')) = lower(?)
        """
        if ignore_id:
            sql += " AND id <> ?"
            params.append(ignore_id)
        return self.cursor.execute(sql, params).fetchone() is not None

    def create_password(self, account, username, password, category, notes):
        now = utc_now()
        self.cursor.execute(
            """
            INSERT INTO passwords (account, username, password, category, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (account, username, password, category, notes, now, now),
        )
        self.conn.commit()

    def update_password(self, record_id, account, username, password, category, notes):
        self.cursor.execute(
            """
            UPDATE passwords
            SET account = ?, username = ?, password = ?, category = ?, notes = ?, updated_at = ?
            WHERE id = ?
            """,
            (account, username, password, category, notes, utc_now(), record_id),
        )
        self.conn.commit()

    def delete_password(self, record_id):
        self.cursor.execute("DELETE FROM passwords WHERE id = ?", (record_id,))
        self.cursor.execute("DELETE FROM password_history WHERE password_id = ?", (record_id,))
        self.conn.commit()

    def add_password_history(self, record_id, encrypted_password):
        self.cursor.execute(
            """
            INSERT INTO password_history (password_id, password, changed_at)
            VALUES (?, ?, ?)
            """,
            (record_id, encrypted_password, utc_now()),
        )
        self.conn.commit()

    def get_password_history(self, record_id):
        return self.cursor.execute(
            """
            SELECT password, changed_at
            FROM password_history
            WHERE password_id = ?
            ORDER BY changed_at DESC
            """,
            (record_id,),
        ).fetchall()

    def get_categories(self):
        rows = self.cursor.execute(
            "SELECT name FROM categories ORDER BY lower(name)"
        ).fetchall()
        return [row["name"] for row in rows]

    def add_category(self, name):
        self.cursor.execute("INSERT OR IGNORE INTO categories (name) VALUES (?)", (name,))
        self.conn.commit()

    def get_setting(self, key, default=""):
        row = self.cursor.execute(
            "SELECT value FROM app_settings WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row else default

    def set_setting(self, key, value):
        self.cursor.execute(
            """
            INSERT INTO app_settings (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        self.conn.commit()

    def close(self):
        self.conn.close()


class PasswordManagerApp:
    def __init__(self):
        self.db = VaultDatabase(DB_PATH)
        self.cipher = None
        self.vault_key = None
        self.root = tb.Window(themename="flatly")
        self.root.title(APP_TITLE)
        self.root.geometry("1120x720")
        self.root.minsize(980, 640)

        self.current_record_id = None
        self.password_visible = False
        self.clipboard_job = None
        self.auto_lock_job = None
        self.status_var = tk.StringVar(value="Ready")
        self.search_var = tk.StringVar()
        self.account_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.category_var = tk.StringVar(value="General")
        self.custom_category_var = tk.StringVar()
        self.generator_length_var = tk.IntVar(value=20)
        self.use_symbols_var = tk.BooleanVar(value=True)
        self.avoid_ambiguous_var = tk.BooleanVar(value=True)
        self.strength_var = tk.IntVar(value=0)
        self.auto_lock_minutes_var = tk.IntVar(
            value=max(1, int(self.db.get_setting("auto_lock_minutes", "5")))
        )
        self.dark_theme = False

        self.root.bind_all("<Any-KeyPress>", self.reset_auto_lock)
        self.root.bind_all("<Any-Button>", self.reset_auto_lock)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_login()

    def load_legacy_key(self):
        try:
            return KEY_PATH.read_bytes()
        except OSError:
            return None

    def initialize_vault_crypto(self, master_password):
        user = self.db.get_user()
        if not user:
            salt = self.db.set_master_password(master_password)
            self.vault_key = derive_vault_key(master_password, salt)
            self.cipher = Fernet(self.vault_key)
            return True

        salt = user["kdf_salt"]
        version = user["encryption_version"] or 1
        if salt and version >= 2:
            self.vault_key = derive_vault_key(master_password, salt)
            self.cipher = Fernet(self.vault_key)
            return True

        return self.migrate_legacy_encryption(master_password)

    def migrate_legacy_encryption(self, master_password):
        legacy_key = self.load_legacy_key()
        if not legacy_key:
            messagebox.showerror(
                "Migration needed",
                "The old key file is missing, so existing passwords cannot be migrated.",
            )
            return False

        legacy_cipher = Fernet(legacy_key)
        salt = secrets.token_bytes(16)
        new_key = derive_vault_key(master_password, salt)
        new_cipher = Fernet(new_key)
        migrated_passwords = []

        try:
            for row in self.db.all_password_records():
                plain_password = legacy_cipher.decrypt(row["password"])
                migrated_passwords.append((row["id"], new_cipher.encrypt(plain_password)))
        except InvalidToken:
            messagebox.showerror(
                "Migration failed",
                "One or more saved passwords could not be decrypted with the old key file.",
            )
            return False

        self.db.migrate_password_encryption(migrated_passwords, salt)
        self.vault_key = new_key
        self.cipher = new_cipher
        return True

    def encrypt_password(self, password):
        if not self.cipher:
            raise RuntimeError("Vault is locked.")
        return self.cipher.encrypt(password.encode("utf-8"))

    def decrypt_password(self, encrypted_password):
        if not self.cipher:
            return ""
        try:
            return self.cipher.decrypt(encrypted_password).decode("utf-8")
        except InvalidToken:
            messagebox.showerror(
                "Unable to decrypt",
                "This password cannot be decrypted with the current key file.",
            )
            return ""

    def clear_screen(self):
        for child in self.root.winfo_children():
            child.destroy()

    def show_login(self):
        self.cancel_auto_lock()
        self.current_record_id = None
        self.cipher = None
        self.vault_key = None
        self.clear_screen()
        self.root.title(f"Unlock - {APP_TITLE}")
        self.root.configure(padx=0, pady=0)

        shell = tb.Frame(self.root, bootstyle=PRIMARY)
        shell.pack(fill=BOTH, expand=True)
        shell.columnconfigure(0, weight=6, minsize=500)
        shell.columnconfigure(1, weight=4, minsize=400)
        shell.rowconfigure(0, weight=1)

        # ---------------- HERO SECTION (LEFT) ----------------
        hero = tb.Frame(shell, padding=(70, 70), bootstyle=PRIMARY)
        hero.grid(row=0, column=0, sticky=NSEW)
        hero.columnconfigure(0, weight=1)
        hero.rowconfigure(5, weight=1)

        tb.Label(
            hero,
            text="ENTERPRISE GRADE SECURITY",
            font=("Segoe UI", 10, "bold"),
            bootstyle="inverse-primary",
        ).grid(row=0, column=0, sticky=W, pady=(0, 20))

        tb.Label(
            hero,
            text="KeyDesk.",
            font=("Segoe UI", 48, "bold"),
            bootstyle="inverse-primary",
            justify=LEFT,
        ).grid(row=1, column=0, sticky=W)
        
        tb.Label(
            hero,
            text="A meticulously crafted local vault experience for saving, finding, generating, and copying credentials with uncompromising everyday defaults.",
            font=("Segoe UI", 13),
            wraplength=480,
            justify=LEFT,
            bootstyle="inverse-primary",
        ).grid(row=2, column=0, sticky=W, pady=(20, 48))

        proof = tb.Frame(hero, bootstyle=PRIMARY)
        proof.grid(row=3, column=0, sticky=EW)
        proof.columnconfigure((0, 1), weight=1)
        
        tb.Label(proof, text="Zero-Trust Architecture", font=("Segoe UI", 13, "bold"), bootstyle="inverse-primary").grid(row=0, column=0, sticky=W)
        tb.Label(proof, text="Intelligent Auto-Lock", font=("Segoe UI", 13, "bold"), bootstyle="inverse-primary").grid(row=0, column=1, sticky=W)
        
        tb.Label(proof, text="Encrypted SQLite Vault", font=("Segoe UI", 10), bootstyle="inverse-primary").grid(row=1, column=0, sticky=W, pady=(6, 0))
        tb.Label(proof, text="Self-clearing Clipboard", font=("Segoe UI", 10), bootstyle="inverse-primary").grid(row=1, column=1, sticky=W, pady=(6, 0))

        feature_stack = tb.Frame(hero, bootstyle=PRIMARY)
        feature_stack.grid(row=4, column=0, sticky=EW, pady=(48, 0))
        for index, text in enumerate(
            [
                "✓  Lightning-fast credential library search",
                "✓  Cryptographically secure password generation",
                "✓  Frictionless workflows for intuitive management"
            ],
            start=0,
        ):
            tb.Label(
                feature_stack,
                text=text,
                font=("Segoe UI", 11),
                bootstyle="inverse-primary",
            ).grid(row=index, column=0, sticky=W, pady=8)

        tb.Label(
            hero,
            text="Developed by Ssemujju Edris",
            font=("Segoe UI", 11, "bold"),
            bootstyle="inverse-primary",
        ).grid(row=6, column=0, sticky=SW, pady=(40, 0))

        # ---------------- FORM SECTION (RIGHT) ----------------
        form_wrap = tb.Frame(shell, padding=(50, 0), bootstyle=LIGHT)
        form_wrap.grid(row=0, column=1, sticky=NSEW)
        form_wrap.rowconfigure(0, weight=1)
        form_wrap.columnconfigure(0, weight=1)

        # Centered vertically form card
        form_container = tb.Frame(form_wrap, bootstyle=LIGHT)
        form_container.grid(row=0, column=0, sticky=EW)
        
        form = tb.Frame(form_container, padding=(45, 50), bootstyle=DEFAULT)
        form.pack(fill=BOTH, expand=True)
        form.columnconfigure(0, weight=1)

        is_setup = not self.db.has_master_password()
        title = "Setup Vault" if is_setup else "Welcome Back"
        subtitle = (
            "Establish a strong master password to initialize your secure vault."
            if is_setup
            else "Authenticate with your master password to access your vault."
        )

        tb.Label(
            form,
            text="Global Authentication",
            font=("Segoe UI", 10, "bold"),
            bootstyle=PRIMARY,
        ).grid(row=0, column=0, sticky=W, pady=(0, 10))
        
        tb.Label(form, text=title, font=("Segoe UI", 26, "bold")).grid(
            row=1, column=0, sticky=W
        )
        
        tb.Label(
            form,
            text=subtitle,
            font=("Segoe UI", 10),
            bootstyle=SECONDARY,
            wraplength=360,
        ).grid(row=2, column=0, sticky=W, pady=(10, 32))

        master_var = tk.StringVar()
        confirm_var = tk.StringVar()

        tb.Label(form, text="Authentication Token" if not is_setup else "Master Password", font=("Segoe UI", 10, "bold")).grid(row=3, column=0, sticky=W)
        master_entry = tb.Entry(form, textvariable=master_var, show="•", width=34, font=("Segoe UI", 12))
        master_entry.grid(row=4, column=0, sticky=EW, pady=(8, 20), ipady=8)
        master_entry.focus_set()

        if is_setup:
            tb.Label(form, text="Confirm Master Password", font=("Segoe UI", 10, "bold")).grid(row=5, column=0, sticky=W)
            tb.Entry(form, textvariable=confirm_var, show="•", width=34, font=("Segoe UI", 12)).grid(
                row=6, column=0, sticky=EW, pady=(8, 20), ipady=8
            )

        feedback = tb.Label(form, text="", bootstyle=DANGER, font=("Segoe UI", 10))
        feedback.grid(row=7, column=0, sticky=W, pady=(0, 16))

        def submit(event=None):
            password = master_var.get()
            if is_setup:
                if len(password) < 10:
                    feedback.configure(text="Use at least 10 characters.")
                    return
                if password != confirm_var.get():
                    feedback.configure(text="Passwords do not match.")
                    return
                if self.initialize_vault_crypto(password):
                    self.show_vault()
                return
            if self.db.verify_master_password(password):
                if self.initialize_vault_crypto(password):
                    self.show_vault()
            else:
                feedback.configure(text="Wrong master password.")
                master_var.set("")
                master_entry.focus_set()

        def hello_unlock():
            ok, message = self.unlock_with_windows_hello()
            if ok:
                self.show_vault()
            else:
                feedback.configure(text=message)

        tb.Button(
            form,
            text="Initialize Vault" if is_setup else "Unlock Vault",
            bootstyle=PRIMARY,
            command=submit,
        ).grid(row=8, column=0, sticky=EW, ipady=8)

        if not is_setup and self.windows_hello_enabled():
            tb.Button(
                form,
                text="Unlock with Windows Hello",
                bootstyle=SUCCESS,
                command=hello_unlock,
            ).grid(row=9, column=0, sticky=EW, ipady=8, pady=(12, 0))

        tb.Separator(form).grid(row=10, column=0, sticky=EW, pady=32)
        
        info_frame = tb.Frame(form, bootstyle=DEFAULT)
        info_frame.grid(row=11, column=0, sticky=EW)
        
        tb.Label(
            info_frame,
            text="🔒 100% Local Processing",
            font=("Segoe UI", 9, "bold"),
            bootstyle=SECONDARY,
        ).pack(anchor=W)
        tb.Label(
            info_frame,
            text="Credentials never leave this device. The vault locks automatically when you step away.",
            font=("Segoe UI", 9),
            bootstyle=SECONDARY,
            wraplength=360,
            justify=LEFT,
        ).pack(anchor=W, pady=(4, 0))


        self.root.bind("<Return>", submit)

    def show_vault(self):
        self.clear_screen()
        self.root.unbind("<Return>")
        self.root.title(APP_TITLE)
        self.root.configure(padx=0, pady=0)

        outer = tb.Frame(self.root, padding=18)
        outer.pack(fill=BOTH, expand=True)
        outer.rowconfigure(1, weight=1)
        outer.columnconfigure(0, weight=1)

        header = tb.Frame(outer)
        header.grid(row=0, column=0, sticky=EW, pady=(0, 14))
        header.columnconfigure(1, weight=1)

        tb.Label(header, text="Password Vault", font=("Segoe UI", 24, "bold")).grid(
            row=0, column=0, sticky=W
        )
        self.search_entry = tb.Entry(
            header,
            textvariable=self.search_var,
            width=38,
        )
        self.search_entry.grid(row=0, column=1, sticky=E, padx=(20, 8), ipady=3)
        tb.Button(header, text="Search", bootstyle=SECONDARY, command=self.load_passwords).grid(
            row=0, column=2, padx=4
        )
        tb.Button(header, text="Theme", bootstyle=SECONDARY, command=self.toggle_theme).grid(
            row=0, column=3, padx=(4, 0)
        )
        tb.Button(header, text="Lock", bootstyle=OUTLINE, command=self.show_login).grid(
            row=0, column=4, padx=(4, 0)
        )

        body = tb.Panedwindow(outer, orient=HORIZONTAL)
        body.grid(row=1, column=0, sticky=NSEW)

        vault_panel = tb.Frame(body, padding=(0, 0, 14, 0))
        form_panel = tb.Frame(body, padding=(14, 0, 0, 0))
        body.add(vault_panel, weight=3)
        body.add(form_panel, weight=2)
        vault_panel.rowconfigure(1, weight=1)
        vault_panel.columnconfigure(0, weight=1)
        form_panel.rowconfigure(0, weight=1)
        form_panel.columnconfigure(0, weight=1)

        toolbar = tb.Frame(vault_panel)
        toolbar.grid(row=0, column=0, sticky=EW, pady=(0, 8))
        tb.Label(toolbar, text="Saved entries", font=("Segoe UI", 13, "bold")).pack(
            side=LEFT
        )
        tb.Button(toolbar, text="Refresh", bootstyle=LINK, command=self.load_passwords).pack(
            side=RIGHT
        )

        columns = ("id", "account", "username", "category", "updated")
        self.tree = ttk.Treeview(vault_panel, columns=columns, show="headings", selectmode="browse")
        headings = {
            "id": ("ID", 54),
            "account": ("Account", 210),
            "username": ("Username", 190),
            "category": ("Category", 120),
            "updated": ("Updated", 140),
        }
        for col, (label, width) in headings.items():
            self.tree.heading(col, text=label, command=lambda c=col: self.sort_tree(c, False))
            self.tree.column(col, width=width, anchor=W)
        self.tree.grid(row=1, column=0, sticky=NSEW)
        self.tree.bind("<<TreeviewSelect>>", self.on_select_record)
        self.tree.bind("<Double-1>", lambda event: self.copy_selected_password())

        y_scrollbar = ttk.Scrollbar(vault_panel, orient=VERTICAL, command=self.tree.yview)
        x_scrollbar = ttk.Scrollbar(vault_panel, orient=HORIZONTAL, command=self.tree.xview)
        self.tree.configure(
            yscrollcommand=y_scrollbar.set,
            xscrollcommand=x_scrollbar.set,
        )
        y_scrollbar.grid(row=1, column=1, sticky=NS)
        x_scrollbar.grid(row=2, column=0, sticky=EW)

        editor = self.create_scrollable_panel(form_panel)
        editor.grid(row=0, column=0, sticky=NSEW)
        self.build_editor(editor.content)

        status = tb.Frame(outer)
        status.grid(row=2, column=0, sticky=EW, pady=(12, 0))
        tb.Label(status, textvariable=self.status_var, bootstyle=SECONDARY).pack(side=LEFT)

        self.search_var.trace_add("write", lambda *_: self.load_passwords())
        self.load_passwords()
        self.bind_vault_shortcuts()
        self.reset_auto_lock()

    def create_scrollable_panel(self, parent):
        container = tb.Frame(parent)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)

        canvas = tk.Canvas(container, highlightthickness=0, borderwidth=0)
        scrollbar = ttk.Scrollbar(container, orient=VERTICAL, command=canvas.yview)
        content = tb.Frame(canvas)
        window_id = canvas.create_window((0, 0), window=content, anchor=NW)

        def update_scroll_region(event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))

        def fit_content_width(event):
            canvas.itemconfigure(window_id, width=event.width)

        def on_mousewheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        content.bind("<Configure>", update_scroll_region)
        canvas.bind("<Configure>", fit_content_width)
        canvas.bind("<Enter>", lambda event: canvas.bind_all("<MouseWheel>", on_mousewheel))
        canvas.bind("<Leave>", lambda event: canvas.unbind_all("<MouseWheel>"))
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.grid(row=0, column=0, sticky=NSEW)
        scrollbar.grid(row=0, column=1, sticky=NS)
        container.content = content
        return container

    def bind_vault_shortcuts(self):
        self.root.bind("<Control-s>", lambda event: self.save_current())
        self.root.bind("<Control-n>", lambda event: self.clear_form())
        self.root.bind("<Control-f>", self.focus_search)
        self.root.bind("<Control-l>", lambda event: self.show_login())

    def focus_search(self, event=None):
        self.search_entry.focus_set()
        self.search_entry.select_range(0, END)

    def toggle_theme(self):
        self.dark_theme = not self.dark_theme
        self.root.style.theme_use("superhero" if self.dark_theme else "flatly")
        self.status_var.set("Dark theme enabled" if self.dark_theme else "Light theme enabled")

    def build_editor(self, parent):
        parent.columnconfigure(0, weight=1)

        tb.Label(parent, text="Entry details", font=("Segoe UI", 16, "bold")).grid(
            row=0, column=0, sticky=W, pady=(0, 12)
        )

        fields = tb.Labelframe(parent, text="Credentials", padding=14)
        fields.grid(row=1, column=0, sticky=EW)
        fields.columnconfigure(1, weight=1)

        labels = [("Account", self.account_var), ("Username", self.username_var)]
        for row, (label, variable) in enumerate(labels):
            tb.Label(fields, text=label).grid(row=row, column=0, sticky=W, padx=(0, 10), pady=6)
            tb.Entry(fields, textvariable=variable).grid(row=row, column=1, sticky=EW, pady=6, ipady=3)

        tb.Label(fields, text="Category").grid(row=2, column=0, sticky=W, padx=(0, 10), pady=6)
        self.category_combo = tb.Combobox(
            fields,
            textvariable=self.category_var,
            values=self.db.get_categories(),
        )
        self.category_combo.grid(row=2, column=1, sticky=EW, pady=6, ipady=3)

        tb.Label(fields, text="Password").grid(row=3, column=0, sticky=W, padx=(0, 10), pady=6)
        password_line = tb.Frame(fields)
        password_line.grid(row=3, column=1, sticky=EW, pady=6)
        password_line.columnconfigure(0, weight=1)
        self.password_entry = tb.Entry(
            password_line,
            textvariable=self.password_var,
            show="*",
        )
        self.password_entry.grid(row=0, column=0, sticky=EW, ipady=3)
        tb.Button(
            password_line,
            text="Show",
            bootstyle=SECONDARY,
            command=self.toggle_password_visibility,
        ).grid(row=0, column=1, padx=(8, 0))

        tb.Label(fields, text="Notes").grid(row=4, column=0, sticky=NW, padx=(0, 10), pady=6)
        self.notes = tk.Text(fields, height=4, wrap=WORD, relief="solid", borderwidth=1)
        self.notes.grid(row=4, column=1, sticky=EW, pady=6)

        generator = tb.Labelframe(parent, text="Generator", padding=14)
        generator.grid(row=2, column=0, sticky=EW, pady=14)
        generator.columnconfigure(1, weight=1)

        tb.Label(generator, text="Length").grid(row=0, column=0, sticky=W, pady=6)
        tb.Spinbox(
            generator,
            from_=10,
            to=64,
            textvariable=self.generator_length_var,
            width=8,
            command=self.preview_generated_strength,
        ).grid(row=0, column=1, sticky=W, pady=6)
        tb.Checkbutton(generator, text="Symbols", variable=self.use_symbols_var).grid(
            row=1, column=0, sticky=W, pady=4
        )
        tb.Checkbutton(
            generator,
            text="Avoid ambiguous characters",
            variable=self.avoid_ambiguous_var,
        ).grid(row=2, column=0, columnspan=2, sticky=W, pady=4)
        tb.Button(
            generator,
            text="Generate password",
            bootstyle=INFO,
            command=self.generate_into_field,
        ).grid(row=3, column=0, columnspan=2, sticky=EW, pady=(8, 10))
        tb.Label(generator, text="Strength").grid(row=4, column=0, sticky=W)
        tb.Progressbar(generator, variable=self.strength_var, maximum=100, bootstyle=SUCCESS).grid(
            row=4, column=1, sticky=EW, padx=(8, 0)
        )

        actions = tb.Frame(parent)
        actions.grid(row=3, column=0, sticky=EW, pady=(2, 0))
        for index in range(2):
            actions.columnconfigure(index, weight=1)
        tb.Button(actions, text="New", bootstyle=SECONDARY, command=self.clear_form).grid(
            row=0, column=0, sticky=EW, padx=(0, 6), pady=(0, 8)
        )
        tb.Button(actions, text="Save", bootstyle=SUCCESS, command=self.save_current).grid(
            row=0, column=1, sticky=EW, padx=(6, 0), pady=(0, 8)
        )
        tb.Button(actions, text="Copy", bootstyle=PRIMARY, command=self.copy_selected_password).grid(
            row=1, column=0, sticky=EW, padx=(0, 6)
        )
        tb.Button(actions, text="Delete", bootstyle=DANGER, command=self.delete_current).grid(
            row=1, column=1, sticky=EW, padx=(6, 0)
        )
        tb.Button(
            actions,
            text="History",
            bootstyle=INFO,
            command=self.show_password_history,
        ).grid(row=2, column=0, columnspan=2, sticky=EW, pady=(8, 0))

        self.build_security_settings(parent, row=4)

        self.password_var.trace_add("write", lambda *_: self.update_strength())

    def build_security_settings(self, parent, row):
        settings = tb.Labelframe(parent, text="Owner settings", padding=14)
        settings.grid(row=row, column=0, sticky=EW, pady=(16, 0))
        settings.columnconfigure(1, weight=1)

        self.current_master_var = tk.StringVar()
        self.new_master_var = tk.StringVar()
        self.confirm_master_var = tk.StringVar()

        rows = [
            ("Current master password", self.current_master_var),
            ("New master password", self.new_master_var),
            ("Confirm new password", self.confirm_master_var),
        ]
        for index, (label, variable) in enumerate(rows):
            tb.Label(settings, text=label).grid(
                row=index, column=0, sticky=W, padx=(0, 10), pady=6
            )
            tb.Entry(settings, textvariable=variable, show="*").grid(
                row=index, column=1, sticky=EW, pady=6, ipady=3
            )

        tb.Button(
            settings,
            text="Change master password",
            bootstyle=WARNING,
            command=self.change_master_password,
        ).grid(row=3, column=0, columnspan=2, sticky=EW, pady=(10, 6))
        tb.Label(
            settings,
            text="Changing this password re-encrypts every saved credential.",
            font=("Segoe UI", 9),
            bootstyle=SECONDARY,
            wraplength=360,
        ).grid(row=4, column=0, columnspan=2, sticky=W)

        tb.Separator(settings).grid(row=5, column=0, columnspan=2, sticky=EW, pady=14)
        tb.Label(settings, text="Windows Hello").grid(row=6, column=0, sticky=W, pady=6)
        hello_buttons = tb.Frame(settings)
        hello_buttons.grid(row=6, column=1, sticky=EW, pady=6)
        hello_buttons.columnconfigure((0, 1), weight=1)
        tb.Button(
            hello_buttons,
            text="Enable / update",
            bootstyle=SUCCESS,
            command=self.enable_windows_hello_unlock,
        ).grid(row=0, column=0, sticky=EW, padx=(0, 5))
        tb.Button(
            hello_buttons,
            text="Disable",
            bootstyle=DANGER,
            command=self.disable_windows_hello_unlock,
        ).grid(row=0, column=1, sticky=EW, padx=(5, 0))
        tb.Button(
            settings,
            text="Check Windows Hello status",
            bootstyle=SECONDARY,
            command=self.check_windows_hello_status,
        ).grid(row=7, column=1, sticky=EW, pady=(0, 6))
        tb.Button(
            settings,
            text="Secondary fingerprint guidance",
            bootstyle=LINK,
            command=self.show_secondary_fingerprint_guidance,
        ).grid(row=8, column=1, sticky=W)
        tb.Label(
            settings,
            text="Windows stores fingerprints. KeyDesk only asks Windows Hello to verify you.",
            font=("Segoe UI", 9),
            bootstyle=SECONDARY,
            wraplength=360,
        ).grid(row=9, column=0, columnspan=2, sticky=W)

        tb.Separator(settings).grid(row=10, column=0, columnspan=2, sticky=EW, pady=14)
        tb.Label(settings, text="Vault backup").grid(row=11, column=0, sticky=W, pady=6)
        backup_buttons = tb.Frame(settings)
        backup_buttons.grid(row=11, column=1, sticky=EW, pady=6)
        backup_buttons.columnconfigure((0, 1), weight=1)
        tb.Button(
            backup_buttons,
            text="Encrypted backup",
            bootstyle=PRIMARY,
            command=self.export_encrypted_backup,
        ).grid(row=0, column=0, sticky=EW, padx=(0, 5))
        tb.Button(
            backup_buttons,
            text="Import backup",
            bootstyle=SECONDARY,
            command=self.import_encrypted_backup,
        ).grid(row=0, column=1, sticky=EW, padx=(5, 0))
        tb.Button(
            settings,
            text="Export CSV",
            bootstyle=OUTLINE,
            command=self.export_csv,
        ).grid(row=12, column=1, sticky=EW, pady=6)

        tb.Separator(settings).grid(row=13, column=0, columnspan=2, sticky=EW, pady=14)
        tb.Label(settings, text="Auto-lock minutes").grid(row=14, column=0, sticky=W, pady=6)
        tb.Spinbox(
            settings,
            from_=1,
            to=60,
            textvariable=self.auto_lock_minutes_var,
            width=8,
        ).grid(row=14, column=1, sticky=W, pady=6)
        tb.Button(
            settings,
            text="Save auto-lock setting",
            bootstyle=SECONDARY,
            command=self.save_auto_lock_setting,
        ).grid(row=15, column=1, sticky=EW, pady=6)

        tb.Label(settings, text="New category").grid(row=16, column=0, sticky=W, pady=6)
        category_line = tb.Frame(settings)
        category_line.grid(row=16, column=1, sticky=EW, pady=6)
        category_line.columnconfigure(0, weight=1)
        tb.Entry(category_line, textvariable=self.custom_category_var).grid(
            row=0, column=0, sticky=EW, padx=(0, 6), ipady=3
        )
        tb.Button(
            category_line,
            text="Add",
            bootstyle=SUCCESS,
            command=self.add_custom_category,
        ).grid(row=0, column=1)

        tb.Separator(settings).grid(row=17, column=0, columnspan=2, sticky=EW, pady=14)
        tb.Button(
            settings,
            text="Run security audit",
            bootstyle=INFO,
            command=self.run_security_audit,
        ).grid(row=18, column=0, columnspan=2, sticky=EW)
        self.audit_output = tk.Text(settings, height=7, wrap=WORD, relief="solid", borderwidth=1)
        self.audit_output.grid(row=19, column=0, columnspan=2, sticky=EW, pady=(8, 0))
        self.audit_output.insert("1.0", "Run an audit to find weak, reused, or older passwords.")
        self.audit_output.configure(state=tk.DISABLED)

    def change_master_password(self):
        current_password = self.current_master_var.get()
        new_password = self.new_master_var.get()
        confirm_password = self.confirm_master_var.get()

        if not self.db.verify_master_password(current_password):
            messagebox.showerror("Wrong password", "The current master password is incorrect.")
            return
        if len(new_password) < 10:
            messagebox.showerror("Weak password", "Use at least 10 characters.")
            return
        if new_password != confirm_password:
            messagebox.showerror("Mismatch", "The new master passwords do not match.")
            return
        if current_password == new_password:
            messagebox.showerror(
                "No change",
                "Choose a new master password that is different from the current one.",
            )
            return
        if not messagebox.askyesno(
            "Change master password",
            "This will re-encrypt every saved credential. Continue?",
        ):
            return

        salt = secrets.token_bytes(16)
        new_key = derive_vault_key(new_password, salt)
        new_cipher = Fernet(new_key)
        encrypted_passwords = []
        history_passwords = []

        try:
            for row in self.db.all_password_records():
                plain_password = self.cipher.decrypt(row["password"])
                encrypted_passwords.append((row["id"], new_cipher.encrypt(plain_password)))
            for row in self.db.all_history_records():
                plain_password = self.cipher.decrypt(row["password"])
                history_passwords.append((row["id"], new_cipher.encrypt(plain_password)))
        except InvalidToken:
            messagebox.showerror(
                "Unable to re-encrypt",
                "A saved password could not be decrypted. The master password was not changed.",
            )
            return

        self.db.update_master_and_passwords(new_password, salt, encrypted_passwords, history_passwords)
        self.vault_key = new_key
        self.cipher = new_cipher
        try:
            self.refresh_windows_hello_key()
        except Exception:
            self.disable_windows_hello_unlock()
            messagebox.showwarning(
                "Windows Hello disabled",
                "The master password changed, but Windows Hello quick unlock could not be refreshed. Enable it again from Owner settings.",
            )
        self.current_master_var.set("")
        self.new_master_var.set("")
        self.confirm_master_var.set("")
        self.status_var.set("Master password changed and vault re-encrypted")
        messagebox.showinfo("Master password changed", "Your vault has been re-encrypted.")

    def refresh_categories(self):
        if hasattr(self, "category_combo"):
            self.category_combo.configure(values=self.db.get_categories())

    def windows_hello_enabled(self):
        return (
            self.db.get_setting("windows_hello_enabled", "0") == "1"
            and bool(self.db.get_setting("windows_hello_key", ""))
        )

    def enable_windows_hello_unlock(self):
        if not self.vault_key:
            messagebox.showerror(
                "Vault locked",
                "Unlock KeyDesk with the master password before enabling Windows Hello.",
            )
            return
        status = windows_hello_result("CheckAvailabilityAsync")
        if status != "Available":
            messagebox.showerror(
                "Windows Hello unavailable for KeyDesk",
                windows_hello_status_message(status),
            )
            return
        if not request_windows_hello("Enable Windows Hello unlock for KeyDesk"):
            self.status_var.set("Windows Hello setup was not verified")
            return
        try:
            protected_key = dpapi_protect(self.vault_key)
        except Exception as exc:
            messagebox.showerror("Windows Hello setup failed", str(exc))
            return
        self.db.set_setting("windows_hello_key", base64.b64encode(protected_key).decode("ascii"))
        self.db.set_setting("windows_hello_enabled", "1")
        self.status_var.set("Windows Hello quick unlock enabled")
        messagebox.showinfo(
            "Windows Hello enabled",
            "You can now unlock KeyDesk with Windows Hello on this Windows account.",
        )

    def check_windows_hello_status(self):
        status = windows_hello_result("CheckAvailabilityAsync")
        messagebox.showinfo(
            "Windows Hello status",
            f"Status: {status}\n\n{windows_hello_status_message(status)}",
        )
        self.status_var.set(f"Windows Hello status: {status}")

    def disable_windows_hello_unlock(self):
        self.db.set_setting("windows_hello_enabled", "0")
        self.db.set_setting("windows_hello_key", "")
        self.status_var.set("Windows Hello quick unlock disabled")

    def unlock_with_windows_hello(self):
        if not self.windows_hello_enabled():
            return False, "Windows Hello unlock is not enabled."
        status = windows_hello_result("CheckAvailabilityAsync")
        if status != "Available":
            return False, windows_hello_status_message(status)
        if not request_windows_hello("Unlock KeyDesk"):
            return False, "Windows Hello verification was not completed."
        try:
            protected_key = base64.b64decode(self.db.get_setting("windows_hello_key", ""))
            self.vault_key = dpapi_unprotect(protected_key)
            self.cipher = Fernet(self.vault_key)
        except Exception:
            return False, "Windows Hello key could not be opened. Use master password instead."
        return True, "Unlocked with Windows Hello."

    def refresh_windows_hello_key(self):
        if self.windows_hello_enabled() and self.vault_key:
            protected_key = dpapi_protect(self.vault_key)
            self.db.set_setting(
                "windows_hello_key", base64.b64encode(protected_key).decode("ascii")
            )

    def show_secondary_fingerprint_guidance(self):
        messagebox.showinfo(
            "Secondary fingerprint",
            "KeyDesk does not store fingerprints. To add another finger, open Windows Settings > Accounts > Sign-in options > Fingerprint recognition, then add the additional fingerprint there. KeyDesk will accept any fingerprint Windows Hello verifies for this Windows account.",
        )

    def add_custom_category(self):
        category = self.custom_category_var.get().strip()
        if not category:
            self.status_var.set("Enter a category name")
            return
        self.db.add_category(category)
        self.custom_category_var.set("")
        self.refresh_categories()
        self.category_var.set(category)
        self.status_var.set(f"Category added: {category}")

    def save_auto_lock_setting(self):
        minutes = max(1, min(60, int(self.auto_lock_minutes_var.get())))
        self.auto_lock_minutes_var.set(minutes)
        self.db.set_setting("auto_lock_minutes", str(minutes))
        self.reset_auto_lock()
        self.status_var.set(f"Auto-lock set to {minutes} minute{'s' if minutes != 1 else ''}")

    def build_export_entries(self):
        entries = []
        for row in self.db.all_password_entries():
            entries.append(
                {
                    "account": row["account"] or "",
                    "username": row["username"] or "",
                    "password": self.decrypt_password(row["password"]),
                    "category": row["category"] or "General",
                    "notes": row["notes"] or "",
                    "created_at": row["created_at"] or utc_now(),
                    "updated_at": row["updated_at"] or utc_now(),
                }
            )
        return entries

    def export_encrypted_backup(self):
        path = filedialog.asksaveasfilename(
            title="Save encrypted vault backup",
            defaultextension=".vaultbackup",
            filetypes=[("Encrypted vault backup", "*.vaultbackup"), ("All files", "*.*")],
        )
        if not path:
            return
        payload = {
            "app": APP_TITLE,
            "version": 1,
            "exported_at": utc_now(),
            "entries": self.build_export_entries(),
        }
        encrypted = self.cipher.encrypt(json.dumps(payload).encode("utf-8"))
        Path(path).write_bytes(encrypted)
        self.status_var.set("Encrypted backup exported")
        messagebox.showinfo("Backup exported", "Encrypted backup saved successfully.")

    def import_encrypted_backup(self):
        path = filedialog.askopenfilename(
            title="Import encrypted vault backup",
            filetypes=[("Encrypted vault backup", "*.vaultbackup"), ("All files", "*.*")],
        )
        if not path:
            return
        if not messagebox.askyesno(
            "Import backup",
            "This replaces all saved entries in the current vault. Continue?",
        ):
            return
        try:
            data = self.cipher.decrypt(Path(path).read_bytes())
            payload = json.loads(data.decode("utf-8"))
            entries = []
            for entry in payload.get("entries", []):
                password = entry.get("password", "")
                if not entry.get("account") or not password:
                    continue
                entries.append(
                    {
                        "account": entry["account"],
                        "username": entry.get("username", ""),
                        "password": self.encrypt_password(password),
                        "category": entry.get("category", "General"),
                        "notes": entry.get("notes", ""),
                        "created_at": entry.get("created_at") or utc_now(),
                        "updated_at": entry.get("updated_at") or utc_now(),
                    }
                )
            self.db.replace_all_password_entries(entries)
        except (InvalidToken, OSError, json.JSONDecodeError, KeyError) as exc:
            messagebox.showerror("Import failed", f"Could not import this backup.\n\n{exc}")
            return
        self.clear_form()
        self.refresh_categories()
        self.load_passwords()
        self.status_var.set("Encrypted backup imported")

    def export_csv(self):
        if not messagebox.askyesno(
            "Export unencrypted CSV",
            "CSV files are not encrypted and can expose every password. Continue?",
        ):
            return
        path = filedialog.asksaveasfilename(
            title="Export CSV",
            defaultextension=".csv",
            filetypes=[("CSV file", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with Path(path).open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.DictWriter(
                csv_file,
                fieldnames=[
                    "account",
                    "username",
                    "password",
                    "category",
                    "notes",
                    "created_at",
                    "updated_at",
                ],
            )
            writer.writeheader()
            writer.writerows(self.build_export_entries())
        self.status_var.set("CSV exported")

    def run_security_audit(self):
        entries = self.build_export_entries()
        reused = Counter(entry["password"] for entry in entries if entry["password"])
        findings = []
        weak_count = 0
        reused_count = 0
        old_count = 0
        now = dt.datetime.now(dt.UTC)

        for entry in entries:
            label = entry["account"] or "Unnamed entry"
            password = entry["password"]
            if self.score_password(password) < 70:
                weak_count += 1
                findings.append(f"Weak: {label}")
            if reused[password] > 1:
                reused_count += 1
                findings.append(f"Reused: {label}")
            try:
                updated = dt.datetime.fromisoformat(
                    str(entry["updated_at"]).replace("Z", "+00:00")
                )
                if (now - updated).days >= 180:
                    old_count += 1
                    findings.append(f"Older than 180 days: {label}")
            except ValueError:
                pass

        summary = [
            f"Entries checked: {len(entries)}",
            f"Weak passwords: {weak_count}",
            f"Reused passwords: {reused_count}",
            f"Older passwords: {old_count}",
        ]
        output = "\n".join(summary)
        if findings:
            output += "\n\n" + "\n".join(findings[:20])
            if len(findings) > 20:
                output += f"\n...and {len(findings) - 20} more."
        else:
            output += "\n\nNo immediate issues found."

        self.audit_output.configure(state=tk.NORMAL)
        self.audit_output.delete("1.0", END)
        self.audit_output.insert("1.0", output)
        self.audit_output.configure(state=tk.DISABLED)
        self.status_var.set("Security audit complete")

    def show_password_history(self):
        if not self.current_record_id:
            self.status_var.set("Select an entry to view history")
            return
        history = self.db.get_password_history(self.current_record_id)
        if not history:
            messagebox.showinfo("Password history", "No previous passwords saved for this entry.")
            return
        lines = []
        for index, row in enumerate(history, start=1):
            password = self.decrypt_password(row["password"])
            lines.append(f"{index}. {display_time(row['changed_at'])}: {password}")
        messagebox.showinfo("Password history", "\n".join(lines))

    def load_passwords(self):
        if not hasattr(self, "tree"):
            return
        selected_id = self.current_record_id
        for row in self.tree.get_children():
            self.tree.delete(row)
        rows = self.db.list_passwords(self.search_var.get())
        for row in rows:
            self.tree.insert(
                "",
                END,
                iid=str(row["id"]),
                values=(
                    row["id"],
                    row["account"],
                    row["username"] or "",
                    row["category"] or "General",
                    display_time(row["updated_at"] or row["created_at"]),
                ),
            )
        if selected_id and self.tree.exists(str(selected_id)):
            self.tree.selection_set(str(selected_id))
        self.status_var.set(f"{len(rows)} entr{'y' if len(rows) == 1 else 'ies'} shown")

    def on_select_record(self, event=None):
        selection = self.tree.selection()
        if not selection:
            return
        record_id = int(selection[0])
        record = self.db.get_password(record_id)
        if not record:
            return
        self.current_record_id = record_id
        self.account_var.set(record["account"] or "")
        self.username_var.set(record["username"] or "")
        self.category_var.set(record["category"] or "General")
        self.password_var.set(self.decrypt_password(record["password"]))
        self.notes.delete("1.0", END)
        self.notes.insert("1.0", record["notes"] or "")
        self.hide_password()
        self.status_var.set(f"Selected {record['account']}")

    def save_current(self):
        account = self.account_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        category = self.category_var.get().strip() or "General"
        notes = self.notes.get("1.0", END).strip()

        if not account or not password:
            messagebox.showerror("Missing details", "Account and password are required.")
            return
        if self.db.duplicate_exists(account, username, self.current_record_id):
            if not messagebox.askyesno(
                "Possible duplicate",
                "An entry with this account and username already exists. Save anyway?",
            ):
                return

        encrypted = self.encrypt_password(password)
        if self.current_record_id:
            existing = self.db.get_password(self.current_record_id)
            if existing:
                old_password = self.decrypt_password(existing["password"])
                if old_password and old_password != password:
                    self.db.add_password_history(self.current_record_id, existing["password"])
            self.db.update_password(
                self.current_record_id, account, username, encrypted, category, notes
            )
            self.status_var.set("Entry updated")
        else:
            self.db.create_password(account, username, encrypted, category, notes)
            self.status_var.set("Entry saved")
        self.db.add_category(category)
        self.refresh_categories()
        self.load_passwords()

    def delete_current(self):
        if not self.current_record_id:
            self.status_var.set("Select an entry to delete")
            return
        if not messagebox.askyesno("Delete entry", "Delete the selected password entry?"):
            return
        self.db.delete_password(self.current_record_id)
        self.clear_form()
        self.load_passwords()
        self.status_var.set("Entry deleted")

    def clear_form(self):
        self.current_record_id = None
        self.account_var.set("")
        self.username_var.set("")
        self.password_var.set("")
        self.category_var.set("General")
        self.notes.delete("1.0", END)
        self.hide_password()
        if hasattr(self, "tree"):
            self.tree.selection_remove(self.tree.selection())
        self.status_var.set("Ready for a new entry")

    def copy_selected_password(self):
        password = self.password_var.get()
        if not password and self.current_record_id:
            record = self.db.get_password(self.current_record_id)
            password = self.decrypt_password(record["password"]) if record else ""
        if not password:
            self.status_var.set("Select or enter a password to copy")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        if self.clipboard_job:
            self.root.after_cancel(self.clipboard_job)
        self.clipboard_job = self.root.after(CLIPBOARD_CLEAR_MS, self.clear_clipboard)
        self.status_var.set("Password copied. Clipboard clears automatically in 45 seconds.")

    def clear_clipboard(self):
        self.root.clipboard_clear()
        self.clipboard_job = None
        self.status_var.set("Clipboard cleared")

    def generate_password(self):
        length = max(10, min(64, int(self.generator_length_var.get())))
        letters = string.ascii_letters
        digits = string.digits
        symbols = "!@#$%^&*()-_=+[]{};:,.?/"
        alphabet = letters + digits + (symbols if self.use_symbols_var.get() else "")
        if self.avoid_ambiguous_var.get():
            for char in "O0Il1|`'\"":
                alphabet = alphabet.replace(char, "")

        required = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
        ]
        if self.use_symbols_var.get():
            required.append(secrets.choice(symbols))
        remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
        chars = required + remaining
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    def generate_into_field(self):
        self.password_var.set(self.generate_password())
        self.hide_password()
        self.status_var.set("Generated a new strong password")

    def preview_generated_strength(self):
        self.update_strength()

    def score_password(self, password):
        if not password:
            return 0
        score = min(len(password) * 4, 40)
        score += 15 if any(c.islower() for c in password) else 0
        score += 15 if any(c.isupper() for c in password) else 0
        score += 15 if any(c.isdigit() for c in password) else 0
        score += 15 if any(c in string.punctuation for c in password) else 0
        return min(score, 100)

    def update_strength(self):
        self.strength_var.set(self.score_password(self.password_var.get()))

    def toggle_password_visibility(self):
        if self.password_visible:
            self.hide_password()
        else:
            self.password_entry.configure(show="")
            self.password_visible = True
            self.root.after(20_000, self.hide_password)

    def hide_password(self):
        if hasattr(self, "password_entry"):
            self.password_entry.configure(show="*")
        self.password_visible = False

    def sort_tree(self, column, reverse):
        rows = [(self.tree.set(item, column), item) for item in self.tree.get_children("")]
        rows.sort(reverse=reverse, key=lambda pair: pair[0].lower() if isinstance(pair[0], str) else pair[0])
        for index, (_, item) in enumerate(rows):
            self.tree.move(item, "", index)
        self.tree.heading(column, command=lambda: self.sort_tree(column, not reverse))

    def reset_auto_lock(self, event=None):
        if not hasattr(self, "tree"):
            return
        self.cancel_auto_lock()
        minutes = max(1, int(self.auto_lock_minutes_var.get()))
        self.auto_lock_job = self.root.after(minutes * 60 * 1000, self.auto_lock)

    def cancel_auto_lock(self):
        if self.auto_lock_job:
            self.root.after_cancel(self.auto_lock_job)
            self.auto_lock_job = None

    def auto_lock(self):
        self.clear_form()
        self.status_var.set("Vault locked after inactivity")
        self.show_login()

    def on_close(self):
        self.cancel_auto_lock()
        if self.clipboard_job:
            self.root.after_cancel(self.clipboard_job)
        try:
            self.root.clipboard_clear()
        except tk.TclError:
            pass
        self.db.close()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    PasswordManagerApp().run()
