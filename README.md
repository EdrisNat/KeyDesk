# KeyDesk User Guide

KeyDesk is a local desktop password manager developed by Ssemujju Edris. It stores saved account passwords on your computer, protects the vault with a master password, and can optionally unlock faster with Windows Hello.

## Deployment Readiness

KeyDesk is ready for local use and beta deployment on a Windows computer that has Python and the required packages installed.

Before public or client deployment, the recommended final step is packaging it into a Windows `.exe` installer and testing it on a clean Windows laptop.

## How to Run KeyDesk

Open PowerShell in the KeyDesk folder and run:

```powershell
.\.venv\Scripts\python.exe password_manager.py
```

If the virtual environment must be recreated:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe password_manager.py
```

## First-Time Setup

When KeyDesk opens for the first time, it asks you to create a master password.

Use this when:
- You are setting up KeyDesk for the first time.
- You want one main password that protects the whole vault.

Why it matters:
- The master password is the recovery key for your vault.
- Keep it safe. If you forget it, your saved passwords may not be recoverable.

Steps:
1. Enter a strong master password.
2. Confirm the same password.
3. Click `Create vault`.

## Login

After setup, KeyDesk opens with the unlock screen.

Use this when:
- You want to open your saved passwords.
- KeyDesk has locked after inactivity.

Steps:
1. Enter your master password.
2. Click `Unlock vault`.

## Windows Hello Unlock

Windows Hello lets you unlock KeyDesk using fingerprint, face, or Windows PIN.

Use this when:
- Your laptop has fingerprint or face unlock.
- You want faster unlock without typing the master password every time.

Why it matters:
- KeyDesk does not store your fingerprint.
- Windows stores and verifies the fingerprint.
- The master password still remains the backup/recovery method.

How to enable:
1. Unlock KeyDesk with your master password.
2. Go to `Owner settings`.
3. Click `Enable / update` under Windows Hello.
4. Verify using fingerprint, face, or PIN.
5. Lock KeyDesk.
6. Next time, click `Unlock with Windows Hello`.

When to use `Check Windows Hello status`:
- Use it if Windows Hello does not work.
- It shows whether Windows Hello is available, not configured, busy, blocked by policy, or unavailable.

When to use `Disable`:
- Use it if you no longer want fingerprint/Windows Hello unlock.
- Use it before giving the computer to someone else.

Secondary fingerprint:
- KeyDesk does not add fingerprints directly.
- To add another finger, open Windows Settings > Accounts > Sign-in options > Fingerprint recognition.
- After Windows accepts the new fingerprint, KeyDesk can use it automatically.

## Saved Entries

The saved entries table shows your stored accounts.

Columns:
- `ID`: internal record number.
- `Account`: the website, app, or service name.
- `Username`: the login name or email.
- `Category`: group such as Work, Personal, Finance, Email.
- `Updated`: the last time the entry was changed.

Use this when:
- You want to find, select, copy, update, or delete a saved password.

Tips:
- Use the vertical scrollbar for many entries.
- Use the horizontal scrollbar if columns are wider than the screen.
- Double-click an entry to copy its password.

## Search

The search box is at the top of the vault.

Use this when:
- You have many saved passwords.
- You want to quickly find an account, username, category, or note.

Steps:
1. Click the search box.
2. Type part of the account name, username, category, or note.
3. The table filters as you type.

Shortcut:
- `Ctrl+F` focuses the search box.

## Adding a New Password

Use this when:
- You want to save a new website, app, email, or account password.

Steps:
1. Click `New`.
2. Enter the account name.
3. Enter the username or email.
4. Choose a category.
5. Enter or generate a password.
6. Add notes if needed.
7. Click `Save`.

Why categories help:
- They make passwords easier to organize and find later.

## Editing a Saved Password

Use this when:
- A username changes.
- A password changes.
- You want to update notes or category.

Steps:
1. Select an entry from the saved entries table.
2. Edit the details on the right.
3. Click `Save`.

Why password history matters:
- If you change a saved password, KeyDesk stores the previous password in history.
- This helps if you accidentally overwrite a password.

## Deleting a Password

Use this when:
- You no longer use an account.
- You saved an entry by mistake.

Steps:
1. Select the entry.
2. Click `Delete`.
3. Confirm the deletion.

Warning:
- Deleting removes the entry and its password history.

## Copying a Password

Use this when:
- You want to paste a saved password into a website or app.

Steps:
1. Select an entry.
2. Click `Copy`.
3. Paste it where needed.

Why it is safer:
- KeyDesk automatically clears the clipboard after 45 seconds.
- This reduces the chance that a password stays copied for too long.

## Showing or Hiding a Password

Use this when:
- You need to view a password before typing it somewhere.

Steps:
1. Select an entry.
2. Click `Show`.
3. The password appears temporarily.

Why it matters:
- Passwords should stay hidden most of the time.
- KeyDesk auto-hides shown passwords after a short period.

## Password Generator

The generator creates strong random passwords.

Use this when:
- Creating a new account.
- Replacing a weak or reused password.
- Updating an old password.

Settings:
- `Length`: controls how long the password is.
- `Symbols`: adds characters like `!`, `@`, `#`, and `$`.
- `Avoid ambiguous characters`: removes confusing characters like `O`, `0`, `I`, and `1`.

Recommended use:
- Use at least 16-20 characters.
- Keep symbols enabled when the website supports them.
- Avoid ambiguous characters if you may need to type the password manually.

Strength meter:
- Shows how strong the current password is.
- Longer passwords with uppercase, lowercase, numbers, and symbols score better.

## Password History

Use this when:
- You changed a password and need to see the previous one.
- You suspect an update was saved by mistake.

Steps:
1. Select an entry.
2. Click `History`.

Important:
- History is only created when an existing entry password is changed.
- New entries do not have history yet.

## Custom Categories

Use this when:
- The default categories do not match how you organize accounts.

Steps:
1. Go to `Owner settings`.
2. Type a new category name under `New category`.
3. Click `Add`.
4. The category becomes available in the category dropdown.

Examples:
- School
- Clients
- Servers
- Banking
- Family

## Auto-Lock

Auto-lock closes access to the vault after inactivity.

Use this when:
- You want KeyDesk to protect itself if you leave your laptop.

Steps:
1. Go to `Owner settings`.
2. Set `Auto-lock minutes`.
3. Click `Save auto-lock setting`.

Recommended setting:
- 5 minutes for shared or public spaces.
- 10-15 minutes for personal/private workspaces.

Shortcut:
- `Ctrl+L` locks KeyDesk immediately.

## Change Master Password

Use this when:
- You think someone may know your master password.
- You want a stronger master password.
- You are improving your security routine.

Steps:
1. Go to `Owner settings`.
2. Enter the current master password.
3. Enter the new master password.
4. Confirm the new master password.
5. Click `Change master password`.

What happens:
- Your saved account passwords do not change.
- KeyDesk re-encrypts the vault so the new master password unlocks it.
- The old master password stops working.

Important:
- Keep the new master password safe.
- If Windows Hello was enabled, KeyDesk refreshes the quick-unlock key after the change.

## Encrypted Backup

Use this when:
- You want a safe backup of your vault.
- You are moving the vault to another location.
- You want protection before making major changes.

Steps:
1. Go to `Owner settings`.
2. Click `Encrypted backup`.
3. Choose where to save the backup file.

Why this is recommended:
- The backup is encrypted.
- It is safer than CSV export.

Important:
- Keep your master password safe.
- Without the right vault key/master password flow, encrypted backups cannot be opened.

## Import Backup

Use this when:
- You want to restore a KeyDesk encrypted backup.
- You are moving saved entries back into the app.

Steps:
1. Unlock KeyDesk.
2. Go to `Owner settings`.
3. Click `Import backup`.
4. Choose the backup file.
5. Confirm the import.

Warning:
- Importing replaces all current saved entries.
- Export a fresh encrypted backup first if you want to keep the current vault state.

## CSV Export

Use this only when:
- You need to move passwords to another app.
- You need a readable spreadsheet-style export.

Why to be careful:
- CSV exports are not encrypted.
- Anyone who opens the CSV can read your passwords.

Steps:
1. Go to `Owner settings`.
2. Click `Export CSV`.
3. Read the warning.
4. Save the file only if you understand the risk.

After use:
- Delete the CSV or store it in an encrypted location.

## Security Audit

Use this when:
- You want to find weak passwords.
- You want to find reused passwords.
- You want to find passwords that have not been updated for a long time.

Steps:
1. Go to `Owner settings`.
2. Click `Run security audit`.
3. Read the results.

What it checks:
- Weak passwords
- Reused passwords
- Passwords older than 180 days

When to act:
- Replace weak passwords first.
- Replace reused passwords next.
- Review older passwords for important accounts.

## Theme Toggle

Use this when:
- You prefer dark mode or light mode.
- You want better visibility in your environment.

Steps:
1. Click `Theme` at the top of the vault.

## Keyboard Shortcuts

- `Ctrl+S`: save current entry.
- `Ctrl+N`: start a new entry.
- `Ctrl+F`: focus search.
- `Ctrl+L`: lock KeyDesk.

Use these when:
- You want faster daily use.
- You manage many entries.

## Files KeyDesk Uses

- `password_manager.py`: the app code.
- `%LOCALAPPDATA%\KeyDesk\secure_password_manager.db`: the local vault database on Windows.
- `%LOCALAPPDATA%\KeyDesk\secret.key`: old migration key location if needed.
- `requirements.txt`: Python package list.
- `README.md`: this guide.

When upgrading from the development folder, KeyDesk copies `secure_password_manager.db` and `secret.key` into the Windows app-data folder automatically if no app-data copy exists yet.

## Important Safety Notes

- Do not share your master password.
- Do not email or upload unencrypted CSV exports.
- Keep encrypted backups somewhere safe.
- Lock KeyDesk before leaving your computer.
- Use Windows Hello for convenience, not as your only recovery method.

## Developer

Developed by Ssemujju Edris.
