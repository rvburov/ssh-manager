# ssh-manager

A local terminal tool for SSH keys and client connection profiles. Requires
Python 3.10+ and OpenSSH on macOS or Linux. The menus are currently in Russian.
There are no Python package dependencies, accounts, telemetry or background services.

Run from the project folder.

~~~sh
python3 ssh-manager.py
~~~

Use arrow keys or numbers to select a menu item. Enter without a selection returns
to the previous menu. The menu asks for confirmation before changing keys
or connection profiles. OpenSSH prompts for passphrases directly in the terminal.

## Learning mode

Use **10. Обучающий режим** to see or change the current mode. Selecting a
different mode saves it immediately on this machine. Enter without a selection
keeps the existing setting.

1. Off. The menu still shows confirmations and results.
2. Short command or path hints in menus.
3. Menu hints and step-by-step previews, the default. For example, adding an
   identity shows `$ ssh-add ~/.ssh/demo` before asking for confirmation.
4. Actual external commands and exit codes, including fingerprint checks during
   discovery. Exit code 0 indicates success.

For key creation, mode 3 illustrates the command with the requested filename.
Mode 4 shows the temporary filename passed to OpenSSH. Python then installs the
pair without overwriting existing files. Python file operations are explained
in plain language. The read-only `--list` and `--files` options skip lessons.

The command display masks key comments and editor options. It does not record
command history, passphrases or clipboard input. File paths, normal OpenSSH
output, key details and config views can still be sensitive. Review the screen
before sharing it.

Graphite colours are automatic in supported terminals. Use `--no-color` to
disable them. Redirected output is plain text.

## Operations

The menu supports these operations.

- Find private key files and matching public files, with fingerprints and comments.
- Show the configured connection names associated with each key.
- Create Ed25519 keys or RSA 4096 keys.
- Add, change or remove a key passphrase, and change the key comment.
- Rename the private file, its public pair and a matching certificate file.
  Update explicit IdentityFile and CertificateFile references in parsed configs.
- Show and copy a public key, or regenerate a missing or incorrect public file.
- Add and remove identities in the current SSH agent.
- Inspect all top-level objects in the SSH folder, including service files.
- Create, view and edit the user SSH config and managed connection profiles.
- Keep config backups, move deleted keys into a local recovery folder, restore
  them, or permanently remove a selected recovery copy.
- Add persistent search folders or perform a read-only command-line inventory.

Read-only commands can be used without opening a menu.

~~~sh
python3 ssh-manager.py --list
python3 ssh-manager.py --files
python3 ssh-manager.py --search ~/Documents/ssh-keys --list
python3 ssh-manager.py --help
~~~

By default the tool scans ~/.ssh recursively, follows Include directives from
the main config and reads separate config* files in the SSH folder. IdentityFile
paths can discover keys outside ~/.ssh. The startup screen lists the search
locations and config files that were read. Separate config files are inspected
as additional sources and are not automatically enabled for ordinary SSH.

Extra search folders are saved only after confirmation. The search does not
cover the whole computer by default. It skips symbolic-link directories, common
caches, Git databases and the manager's backup folders. Search limits are
100,000 candidate files and 18 directory levels. Hardware security keys and
keys available only through an agent or smart card are not local private files.

User data stays outside the checkout.

- ~/.config/ssh-manager/settings.json stores the learning mode and additional search paths.
- ~/.ssh/ssh-manager-backups holds config backups and source-path records.
- ~/.ssh/ssh-manager-trash holds removed key files until restored or purged.
- Keys stay in their original locations unless an operation explicitly moves them.

Keep these local folders private. Removing a key file does not revoke the public
key on a server, on GitHub, or in a running agent. Recovery copies still contain
the private key. Permanent deletion does not guarantee erasure from SSD snapshots
or system backups. Passphrase changes do not create an extra private-key backup.

The tool uses the operating system's ssh-keygen and ssh-add utilities. Passphrases
are never command arguments, settings or application log entries. Do not type a
passphrase into a chat or issue report. macOS Keychain entries and external scripts
may need attention after renaming a key or changing its passphrase.

Config discovery is static. Host wildcards, Match conditions, dynamic paths,
Include order and common defaults can affect the final OpenSSH behavior. Match
exec is never executed during scanning. Warnings prevent automatic rename when
references cannot be reliably updated. Arbitrary shell scripts, IDE settings,
server-side authorized_keys and configuration managed by another application are
outside automatic rename coverage. Review such references separately.

Config edits preserve the text outside the manager-owned block. A backup and
change preview precede writes. Text validation checks quoting and structure.
OpenSSH remains responsible for full directive validation. Concurrent edits are
detected before replacement, but the tool does not lock out other editors.
Run one manager instance at a time and keep another working connection available
when changing a connection you rely on.

The tool manages client keys and profiles locally. It does not automatically
upload keys to servers or GitHub, edit server authentication policy, discover
every server that accepts a key, or infer a GitHub account from a filename.

Run the offline test suite from the project folder.

~~~sh
python3 -m unittest discover -s tests -v
~~~

Tests use a temporary home directory and disposable keys. They cover include
discovery, key pairs, rename and rollback, config backups, recovery and input
validation. They do not connect to real servers or change the user's SSH folder.
The --home option can also point an interactive trial at a disposable home.

The MIT license is included in LICENSE. For contributions, use synthetic data
and documentation IP addresses such as 192.0.2.10. Never commit real key files,
inventory output, local configs or passphrases.

OpenSSH references are available for [ssh-keygen](https://man.openbsd.org/ssh-keygen),
[ssh_config](https://man.openbsd.org/ssh_config) and [ssh-add](https://man.openbsd.org/ssh-add).
