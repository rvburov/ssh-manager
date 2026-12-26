#!/usr/bin/env python3
"""Local SSH key and configuration manager. Python 3.10+, OpenSSH, no dependencies."""
from __future__ import annotations

import argparse
import difflib
import fnmatch
import glob
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime

VERSION = "0.1.0"
BEGIN = "# BEGIN ssh-manager"
END = "# END ssh-manager"
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "ssh-manager-backups",
        "ssh-manager-trash", ".Trash", "Caches"}


class ManagerError(Exception):
    pass


def clean(value) -> str:
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in str(value))


def say(value=""):
    print(clean(value), flush=True)


def read_text(path: Path) -> str:
    if path.stat().st_size > 2_000_000:
        raise ManagerError(f"Слишком большой текстовый файл: {path}")
    return path.read_text(encoding="utf-8")


def tokens(line: str) -> list[str]:
    # OpenSSH permits Keyword=value as well as Keyword value.
    line = re.sub(r"^(\s*[A-Za-z][A-Za-z0-9]*)\s*=\s*", r"\1 ", line)
    return shlex.split(line, comments=True, posix=True)


def quote(value) -> str:
    value = str(value)
    if not value or any(c in value for c in '\r\n\x00"\\'):
        raise ManagerError("Значение содержит неподдерживаемые символы.")
    return '"' + value + '"'


def key_name(value: str) -> str:
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", value)
            or value.endswith(".pub") or value in {"config", "known_hosts", "authorized_keys"}):
        raise ManagerError("Имя: латиница, цифры, точки, дефисы или подчёркивания, без .pub.")
    return value


def expanded(value: str, home: Path) -> Path | None:
    value = value.replace("%d", str(home)).replace("%%", "\0")
    if "%" in value or value.lower() == "none":
        return None
    value = os.path.expandvars(value.replace("\0", "%"))
    if "$" in value:
        return None
    if value == "~" or value.startswith("~/"):
        value = str(home) + value[1:]
    path = Path(value)
    return Path(os.path.abspath(path if path.is_absolute() else home / path))


def native(args: list[str], *, interactive=False, allowed=(0,)) -> subprocess.CompletedProcess:
    executable = shutil.which(args[0])
    if not executable:
        raise ManagerError(f"Не найдена программа {args[0]}. Установите OpenSSH.")
    env = os.environ.copy()
    if not interactive:
        env["SSH_ASKPASS_REQUIRE"] = "never"
    result = subprocess.run([executable, *args[1:]], env=env, text=True,
                            stdin=None if interactive else subprocess.DEVNULL,
                            capture_output=not interactive)
    if result.returncode not in allowed:
        detail = (result.stderr or "").strip() if not interactive else ""
        raise ManagerError(f"{args[0]} не завершил операцию. {clean(detail)[:800]}")
    return result


@dataclass
class Reference:
    path: Path
    source: Path
    line: int
    hosts: tuple[str, ...]
    conditional: bool = False
    option: str = "IdentityFile"


@dataclass
class Profile:
    hosts: tuple[str, ...]
    source: Path
    line: int
    values: dict[str, list[str]] = field(default_factory=dict)
    conditional: bool = False


@dataclass
class ConfigIndex:
    files: dict[Path, str] = field(default_factory=dict)
    references: list[Reference] = field(default_factory=list)
    profiles: list[Profile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def parse_configs(main: Path, home: Path, extras=()) -> ConfigIndex:
    index = ConfigIndex()
    active: set[Path] = set()
    count = 0

    def visit(path: Path, current: Profile | None, uncertain=False):
        nonlocal count
        path = Path(os.path.abspath(path))
        if path in active or len(active) >= 12 or count >= 128:
            index.warnings.append(f"Цикл или предел Include: {path}")
            return current
        if not path.exists():
            return current
        count += 1
        try:
            text = read_text(path)
        except (OSError, UnicodeError, ManagerError) as exc:
            index.warnings.append(f"Не прочитан конфиг {path}: {exc}")
            return current
        index.files[path] = text
        active.add(path)
        try:
            for number, line in enumerate(text.splitlines(), 1):
                try:
                    parts = tokens(line)
                except ValueError:
                    index.warnings.append(f"Незакрытая кавычка: {path}, строка {number}")
                    continue
                if not parts:
                    continue
                option, values = parts[0].lower(), parts[1:]
                if option in {"host", "match"}:
                    if not values:
                        index.warnings.append(f"Пустая секция: {path}, строка {number}")
                    current = Profile(tuple(values), path, number,
                                      conditional=uncertain or option == "match")
                    index.profiles.append(current)
                    if option == "match":
                        index.warnings.append(f"Match требует интерпретации OpenSSH: {path}:{number}")
                elif option == "include":
                    for value in values:
                        include = expanded(value, home)
                        if not Path(value).is_absolute() and not value.startswith("~"):
                            include = expanded(str(home / ".ssh" / value), home)
                        if include is None:
                            index.warnings.append(f"Динамический Include: {path}:{number}")
                            continue
                        for found in sorted(glob.glob(str(include))):
                            conditional = uncertain or bool(current and
                                (current.conditional or current.hosts != ("*",)))
                            current = visit(Path(found), current, conditional)
                else:
                    if current:
                        current.values.setdefault(option, []).extend(values)
                    if option in {"identityfile", "certificatefile"} and values:
                        key = expanded(values[0], home)
                        if key:
                            index.references.append(Reference(key, path, number,
                                current.hosts if current else ("*",),
                                uncertain or bool(current and current.conditional),
                                "IdentityFile" if option == "identityfile" else "CertificateFile"))
                        elif values[0].lower() != "none":
                            index.warnings.append(f"Динамический IdentityFile: {path}:{number}")
        finally:
            active.remove(path)
        return current

    visit(main, None)
    for extra in extras:
        if extra not in index.files:
            visit(extra, None)

    # An alternate entry point can include the main config again. Keep parsing
    # each inclusion because inherited Host/Match context can differ, then merge
    # only identical observations of the same physical directive or profile.
    index.references = list({
        (ref.path, ref.source, ref.line, ref.hosts, ref.conditional, ref.option): ref
        for ref in index.references
    }.values())
    index.profiles = list({
        (profile.hosts, profile.source, profile.line, profile.conditional,
         tuple((name, tuple(values)) for name, values in sorted(profile.values.items()))): profile
        for profile in index.profiles
    }.values())
    return index


def kind(path: Path) -> str:
    if path.is_symlink():
        return "symlink"
    if not path.is_file():
        return "other"
    with path.open("rb") as stream:
        head = stream.read(160)
    if b"PRIVATE KEY-----" in head:
        return "private"
    if head.startswith((b"ssh-", b"ecdsa-", b"sk-")) and path.suffix == ".pub":
        return "public"
    return "other"


@dataclass
class Key:
    path: Path
    public: Path | None
    fingerprint: str = ""
    algorithm: str = ""
    comment: str = ""
    references: list[Reference] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def fingerprint(path: Path) -> tuple[str, str]:
    result = native(["ssh-keygen", "-l", "-E", "sha256", "-f", str(path)], allowed=(0, 1, 255))
    values = (result.stdout or "").strip().split()
    if result.returncode != 0 or len(values) < 2:
        return "", ""
    return values[1], values[-1].strip("()")


@dataclass
class Inventory:
    keys: list[Key]
    public_only: list[Path]
    config: ConfigIndex
    roots: list[Path]
    warnings: list[str]


def scan(home: Path, roots=(), extras=(), *, max_files=100_000) -> Inventory:
    sshdir = home / ".ssh"
    # Alternate configs are listed as additional sources, never silently activated.
    alternate = [p for p in sshdir.glob("config*") if p.is_file() and p.name != "config"]
    index = parse_configs(sshdir / "config", home, (*alternate, *extras))
    candidates = {r.path for r in index.references}
    search = list(dict.fromkeys([sshdir, *map(Path, roots)]))
    warnings = list(index.warnings)
    examined = 0
    for root in search:
        if not root.is_dir():
            warnings.append(f"Папка поиска недоступна: {root}")
            continue
        def failure(error):
            warnings.append(f"Нет доступа: {error.filename}")
        for folder, dirs, files in os.walk(root, followlinks=False, onerror=failure):
            dirs[:] = sorted(d for d in dirs if d not in SKIP and
                             not (Path(folder) / d).is_symlink())
            if len(Path(folder).relative_to(root).parts) > 18:
                dirs[:] = []
                continue
            for name in files:
                examined += 1
                if examined > max_files:
                    break
                candidates.add(Path(folder) / name)
            if examined > max_files:
                warnings.append("Достигнут предел поиска. Добавьте более точную папку.")
                break
        if examined > max_files:
            break
    private, public = [], []
    for path in sorted(candidates):
        try:
            if path.is_symlink():
                if any(r.path == path for r in index.references):
                    warnings.append(f"Символическая ссылка, изменения отключены: {path}")
                continue
            if not path.is_file() or path.stat().st_size > 512_000:
                continue
            category = kind(path)
            if category == "public":
                public.append(path)
            if category != "private":
                continue
            pub = Path(str(path) + ".pub")
            pub = pub if pub.is_file() and not pub.is_symlink() else None
            fp, algorithm = fingerprint(path)
            if not fp and pub:
                fp, algorithm = fingerprint(pub)
            key = Key(path, pub, fp, algorithm,
                      references=[r for r in index.references if r.path in
                                  {path, Path(str(path) + ".pub"), Path(str(path) + "-cert.pub")}])
            if pub:
                values = read_text(pub).strip().split(None, 2)
                key.comment = values[2] if len(values) > 2 else ""
                public_fp, _ = fingerprint(pub)
                if fp and public_fp and fp != public_fp:
                    key.warnings.append("Публичный файл не совпадает с приватным ключом.")
            if os.name != "nt" and path.stat().st_mode & 0o077:
                key.warnings.append("Приватный файл доступен группе или другим пользователям.")
            private.append(key)
        except (OSError, UnicodeError, ManagerError) as exc:
            warnings.append(f"Не проверен файл {path}: {exc}")
    paired = {key.public for key in private}
    return Inventory(private, [p for p in public if p not in paired], index, search, warnings)


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")


def regular(path: Path):
    if path.is_symlink() or not path.is_file():
        raise ManagerError(f"Для изменения нужен обычный файл, не ссылка: {path}")


def atomic_text(path: Path, text: str, *, expected: str | None, mode=0o600):
    if path.is_symlink():
        raise ManagerError(f"Запись через символическую ссылку запрещена: {path}")
    exists = path.exists()
    if (expected is None and exists) or (expected is not None and
            (not exists or read_text(path) != expected)):
        raise ManagerError(f"Файл изменился после просмотра: {path}. Повторите действие.")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".ssh-manager-", dir=path.parent)
    temporary = Path(name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        # Detect an external edit during preparation too.
        if (expected is None and path.exists()) or (expected is not None and read_text(path) != expected):
            raise ManagerError(f"Файл изменился: {path}")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def backup_config(path: Path, home: Path) -> Path | None:
    if not path.exists():
        return None
    regular(path)
    folder = home / ".ssh" / "ssh-manager-backups" / stamp()
    folder.mkdir(parents=True, mode=0o700)
    target = folder / path.name
    atomic_text(target, read_text(path), expected=None)
    atomic_text(folder / "source.json", json.dumps({"source": str(path)}), expected=None)
    return target


def write_config(path: Path, text: str, home: Path, expected: str | None):
    validate_text(text)
    if expected is not None and (not path.exists() or read_text(path) != expected):
        raise ManagerError("Конфиг изменился. Откройте его заново.")
    backup = backup_config(path, home)
    atomic_text(path, text, expected=expected)
    return backup


def validate_text(text: str):
    if "\x00" in text or any(ord(c) < 32 and c not in "\n\r\t" for c in text):
        raise ManagerError("В конфиге недопустимые управляющие символы.")
    for number, line in enumerate(text.splitlines(), 1):
        try:
            parts = tokens(line)
        except ValueError as exc:
            raise ManagerError(f"Кавычки в строке {number}: {exc}") from exc
        if parts and len(parts) < 2:
            raise ManagerError(f"Не указано значение в строке {number}.")
    if (text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1 or
            BEGIN in text and text.index(BEGIN) > text.index(END)):
        raise ManagerError("Повреждены границы блока ssh-manager.")


def preview(path: Path, old: str, new: str):
    say(f"\nИзменения файла {path}")
    say("".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                   fromfile="до", tofile="после")) or "Изменений нет.")


def rename_key(key: Key, name: str, inventory: Inventory, home: Path) -> Path:
    regular(key.path)
    name = key_name(name)
    target = key.path.with_name(name)
    if target == key.path:
        raise ManagerError("Имя не изменилось.")
    if inventory.config.warnings:
        raise ManagerError("Сначала устраните предупреждения чтения конфигов. "
                           "Автоматическое обновление всех ссылок сейчас не гарантировано.")
    moves = [(key.path, target)]
    for suffix in (".pub", "-cert.pub"):
        source = Path(str(key.path) + suffix)
        if source.exists() or source.is_symlink():
            regular(source)
            moves.append((source, Path(str(target) + suffix)))
    if any(destination.exists() or destination.is_symlink() for _, destination in moves):
        raise ManagerError("Файл с новым именем уже существует. Перезапись отключена.")
    updates: dict[Path, str] = {}
    destinations = dict(moves)
    for ref in key.references:
        if ref.path not in destinations:
            continue
        source = ref.source
        regular(source)
        text = updates.get(source, inventory.config.files[source])
        lines = text.splitlines(keepends=True)
        original = lines[ref.line - 1]
        indent = original[:len(original) - len(original.lstrip())]
        ending = "\n" if original.endswith("\n") else ""
        original_tokens = tokens(original)
        if len(original_tokens) < 2 or expanded(original_tokens[1], home) != ref.path:
            raise ManagerError("Ссылка на ключ изменилась. Повторите поиск.")
        quoted, escaped, comment = False, False, ""
        for position, char in enumerate(original):
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = not quoted
            elif char == "#" and not quoted:
                comment = " " + original[position:].rstrip("\r\n")
                break
        lines[ref.line - 1] = indent + ref.option + " " + quote(destinations[ref.path]) + comment + ending
        updates[source] = "".join(lines)
    for path in updates:
        if read_text(path) != inventory.config.files[path]:
            raise ManagerError("Конфиг изменился после сканирования. Повторите поиск.")
        backup_config(path, home)
    finished_moves, finished_configs = [], []
    try:
        for source, destination in moves:
            # link+unlink provides a no-clobber move on the same filesystem.
            os.link(source, destination, follow_symlinks=False)
            try:
                source.unlink()
            except BaseException:
                destination.unlink()
                raise
            finished_moves.append((source, destination))
        for path, text in updates.items():
            atomic_text(path, text, expected=inventory.config.files[path])
            finished_configs.append(path)
    except BaseException:
        for path in reversed(finished_configs):
            atomic_text(path, inventory.config.files[path], expected=updates[path])
        for source, destination in reversed(finished_moves):
            if not source.exists():
                os.link(destination, source, follow_symlinks=False)
                destination.unlink()
        raise
    return target


def create_key(folder: Path, name: str, algorithm: str, comment: str) -> Path:
    name = key_name(name)
    if algorithm not in {"ed25519", "rsa"}:
        raise ManagerError("Поддерживаются ed25519 и rsa.")
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / name
    if any(p.exists() or p.is_symlink() for p in (target, Path(str(target) + ".pub"))):
        raise ManagerError("Такое имя уже занято.")
    # OpenSSH reads passphrases directly from the terminal. Python never receives them.
    with tempfile.TemporaryDirectory(prefix=".ssh-manager-new-", dir=folder) as temp:
        staged = Path(temp) / "key"
        args = ["ssh-keygen", "-t", algorithm, "-f", str(staged), "-C", comment]
        if algorithm == "rsa":
            args += ["-b", "4096"]
        native(args, interactive=True)
        installed = []
        try:
            for suffix in ("", ".pub"):
                destination = Path(str(target) + suffix)
                os.link(Path(str(staged) + suffix), destination)
                installed.append(destination)
        except BaseException:
            for destination in installed:
                destination.unlink()
            raise
    return target


def archive_key(key: Key, home: Path) -> Path:
    regular(key.path)
    directory = home / ".ssh" / "ssh-manager-trash" / stamp()
    directory.mkdir(parents=True, mode=0o700)
    entries = []
    for suffix in ("", ".pub", "-cert.pub"):
        source = Path(str(key.path) + suffix)
        if source.exists():
            regular(source)
            entries.append({"source": str(source), "stored": source.name})
    atomic_text(directory / "manifest.json", json.dumps(entries), expected=None)
    moved = []
    try:
        for entry in entries:
            source = Path(entry["source"])
            shutil.move(str(source), directory / entry["stored"])
            os.chmod(directory / entry["stored"], 0o600)
            moved.append(entry)
    except BaseException:
        for entry in reversed(moved):
            shutil.move(str(directory / entry["stored"]), entry["source"])
        raise
    return directory


def restore_key(directory: Path):
    entries = json.loads(read_text(directory / "manifest.json"))
    if not isinstance(entries, list) or not entries:
        raise ManagerError("Некорректная запись восстановления.")
    for entry in entries:
        source = Path(entry["source"])
        stored = entry["stored"]
        if not source.is_absolute() or Path(stored).name != stored or stored in {".", ".."}:
            raise ManagerError("Некорректный путь восстановления.")
        regular(directory / stored)
        if source.exists() or source.is_symlink():
            raise ManagerError(f"Путь уже занят: {source}")
    restored = []
    try:
        for entry in entries:
            source = Path(entry["source"])
            source.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.move(str(directory / entry["stored"]), source)
            restored.append(entry)
    except BaseException:
        for entry in reversed(restored):
            shutil.move(entry["source"], directory / entry["stored"])
        raise
    (directory / "manifest.json").unlink()
    directory.rmdir()


def managed_text(old: str, profiles: list[dict]) -> str:
    validate_text(old)
    if BEGIN in old:
        start, stop = old.index(BEGIN), old.index(END) + len(END)
        # Keep original text outside our owned block byte-for-byte.
        prefix, suffix = old[:start], old[stop:]
    else:
        prefix, suffix = "", "\n" + old
    lines = [BEGIN]
    for row in profiles:
        alias, hostname, user = row["alias"], row["hostname"], row["user"]
        for value in (alias, hostname, user):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]*", value):
                raise ManagerError("В имени подключения, адресе или пользователе недопустимые символы.")
        port = int(row["port"])
        if not 1 <= port <= 65535:
            raise ManagerError("Порт должен быть от 1 до 65535.")
        lines += [f"Host {alias}", f"    HostName {hostname}", f"    User {user}",
                  f"    Port {port}", "    IdentityFile " + quote(row["key"]),
                  "    IdentitiesOnly yes", ""]
    lines += ["Host *", END]
    return prefix + "\n".join(lines) + suffix


def managed_profiles(text: str) -> list[dict]:
    if BEGIN not in text:
        return []
    validate_text(text)
    region = text[text.index(BEGIN) + len(BEGIN):text.index(END)]
    rows, current = [], None
    for line in region.splitlines():
        parts = tokens(line)
        if not parts:
            continue
        option, values = parts[0].lower(), parts[1:]
        if option == "host":
            if values == ["*"]:
                current = None
            elif len(values) == 1:
                current = {"alias": values[0], "hostname": values[0], "user": "git",
                           "port": "22", "key": ""}
                rows.append(current)
            else:
                raise ManagerError("Неподдерживаемая управляемая секция.")
        elif current is not None:
            names = {"hostname": "hostname", "user": "user", "port": "port", "identityfile": "key"}
            if option in names and len(values) == 1:
                current[names[option]] = values[0]
            elif option != "identitiesonly":
                raise ManagerError("Блок менеджера изменён вручную. Используйте редактор конфига.")
    return rows


def ask(label: str) -> str:
    # Importing readline enables editing for input(), including cursor keys and
    # paste delimiters. Keep it optional for Python builds without this module.
    try:
        import readline
    except ImportError:
        pass
    else:
        backend = getattr(readline, "backend", "")
        if backend == "readline" or (not backend and "libedit" not in (readline.__doc__ or "")):
            readline.parse_and_bind("set enable-bracketed-paste on")
        # Input history is unnecessary for configuration fields and confirmations.
        readline.set_auto_history(False)
    value = input(clean(label) + " › ").strip()
    if "\x1b" in value:
        raise ManagerError("Терминал передал управляющие последовательности вместо текста. "
                           "Повторите ввод; для редактирования нужен модуль Python readline.")
    return value


def confirm(label: str) -> bool:
    say("\n" + label)
    return ask("Введите «да», Enter — отмена").casefold() in {"да", "yes"}


def choose(title: str, rows: list[str]) -> int | None:
    say("\n" + title)
    for number, row in enumerate(rows, 1):
        say(f" {number:>2}. {row}")
    say("  0. Назад / выход    ↑↓ выбрать, Enter открыть")
    if not sys.stdin.isatty() or not sys.stdout.isatty() or os.name == "nt" or os.environ.get("TERM") == "dumb":
        answer = ask("Выбор")
        return int(answer) - 1 if answer.isdecimal() and 1 <= int(answer) <= len(rows) else None
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    previous = termios.tcgetattr(fd)
    selected, typed = None, ""
    try:
        tty.setcbreak(fd)
        while True:
            label = typed or (f"{selected + 1}. {rows[selected]}" if selected is not None else "")
            width = max(10, shutil.get_terminal_size().columns - 12)
            print("\r\033[2KВыбор › " + clean(label)[:width], end="", flush=True)
            char = os.read(fd, 1)
            if char in {b"\r", b"\n"}:
                if typed:
                    return int(typed) - 1 if 1 <= int(typed) <= len(rows) else None
                return selected
            if char == b"\x03":
                raise KeyboardInterrupt
            if char in {b"", b"\x04"}:
                return None
            if char == b"\x1b":
                sequence = b""
                for _ in range(5):
                    if not select.select([fd], [], [], .08)[0]:
                        break
                    sequence += os.read(fd, 1)
                    if sequence[-1:] in {b"A", b"B", b"C", b"D", b"~"}:
                        break
                if sequence in {b"[A", b"OA", b"[B", b"OB"} and rows:
                    step = -1 if sequence[-1:] == b"A" else 1
                    selected = ((selected if selected is not None else (-1 if step == 1 else 0))
                                + step) % len(rows)
                    typed = ""
            elif char in {b"\x7f", b"\b"}:
                typed = typed[:-1]
            elif char.isdigit() and len(typed) < 5:
                typed += char.decode("ascii")
                selected = None
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, previous)
        print()


def pick_key(inventory: Inventory) -> Key | None:
    if not inventory.keys:
        say("Приватные ключи в проверенных расположениях не найдены.")
        return None
    index = choose("КЛЮЧИ", [f"{key.path.name} — {key.path}" for key in inventory.keys])
    return inventory.keys[index] if index is not None else None


def public_text(key: Key) -> str:
    if not key.public:
        raise ManagerError("Публичный файл отсутствует. Его можно восстановить из приватного ключа.")
    if key.warnings and any("не совпадает" in item for item in key.warnings):
        raise ManagerError("Публичный файл не соответствует приватному. Сначала восстановите .pub.")
    text = read_text(key.public).strip()
    if len(text.splitlines()) != 1 or kind(key.public) != "public":
        raise ManagerError("Неверный публичный файл.")
    return text + "\n"


def clipboard(text: str):
    if sys.platform == "darwin" and shutil.which("pbcopy"):
        args = ["pbcopy"]
    elif shutil.which("wl-copy"):
        args = ["wl-copy"]
    elif shutil.which("xclip"):
        args = ["xclip", "-selection", "clipboard"]
    else:
        raise ManagerError("Команда буфера обмена не найдена. Используйте показ публичного ключа.")
    subprocess.run(args, input=text, text=True, check=True)


class App:
    def __init__(self, home: Path, roots=()):
        self.home = home
        self.ssh = home / ".ssh"
        self.settings_path = home / ".config" / "ssh-manager" / "settings.json"
        self.saved_roots = []
        if self.settings_path.exists():
            data = json.loads(read_text(self.settings_path))
            values = data.get("search_roots", [])
            if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                raise ManagerError("Некорректные сохранённые папки поиска.")
            self.saved_roots = values
        self.extra_roots = [Path(item).expanduser().absolute() for item in roots]
        self.refresh()

    def refresh(self):
        self.inventory = scan(self.home, [*self.extra_roots, *map(Path, self.saved_roots)])

    def overview(self):
        say("\nssh-manager · " + VERSION)
        say("Где выполнялся поиск")
        for root in self.inventory.roots:
            say(f"  {root}")
        say("Конфигурации, прочитанные для поиска")
        for path in self.inventory.config.files:
            suffix = "" if path == self.ssh / "config" else " (Include или отдельный конфиг)"
            say(f"  {path}{suffix}")
        say(f"Найдено приватных ключей: {len(self.inventory.keys)}")
        say(f"Публичных файлов без найденной пары: {len(self.inventory.public_only)}")
        for warning in self.inventory.warnings:
            say("  ! " + warning)
        say("Сканирование читает локальные файлы, без подключения к серверам.")

    def show_keys(self):
        for number, key in enumerate(self.inventory.keys, 1):
            say(f"\n{number}. {key.path}")
            say(f"   {key.algorithm or 'Тип не определён'}  {key.fingerprint or 'Отпечаток недоступен'}")
            say(f"   Комментарий: {key.comment or 'не задан'}")
            if not key.references:
                say("   Явных ссылок в прочитанных конфигах не найдено.")
            for ref in key.references:
                say(f"   Host {' '.join(ref.hosts)} · {ref.source}:{ref.line}" +
                    (" · условная секция" if ref.conditional else ""))
            for warning in key.warnings:
                say("   ! " + warning)
        for path in self.inventory.public_only:
            say(f"\nПубличный файл без найденного приватного ключа: {path}")
        say("\nПоказаны ссылки из конфигов. Разрешение ключа на сервере проверяется отдельно.")

    def key_menu(self):
        key = pick_key(self.inventory)
        if not key:
            return
        say(f"\n{key.path}\n{key.algorithm} {key.fingerprint}")
        options = ["Показать публичный ключ", "Скопировать публичный ключ",
                   "Изменить / добавить / убрать парольную фразу",
                   "Изменить комментарий ключа", "Переименовать ключ и обновить ссылки",
                   "Восстановить публичный файл .pub", "Добавить ключ в SSH-агент",
                   "Убрать ключ из SSH-агента", "Установить права 600",
                   "Удалить ключ с возможностью восстановления"]
        selected = choose("УПРАВЛЕНИЕ КЛЮЧОМ", options)
        if selected is None:
            return
        if selected == 0:
            say(public_text(key))
        elif selected == 1:
            clipboard(public_text(key))
            say("Публичный ключ скопирован.")
        elif selected == 2:
            regular(key.path)
            say("OpenSSH запросит старую фразу и новую дважды. Пустая новая фраза снимает защиту.")
            say("Скрипт не получает и не сохраняет парольные фразы.")
            if confirm("Изменить парольную фразу выбранного ключа?"):
                native(["ssh-keygen", "-p", "-f", str(key.path)], interactive=True)
                say("Парольная фраза изменена. Сохранённая фраза в macOS Keychain может требовать обновления.")
        elif selected == 3:
            comment = ask("Новый комментарий")
            if any(not c.isprintable() for c in comment):
                raise ManagerError("Недопустимый комментарий.")
            if confirm(f"Изменить комментарий на «{comment}»?"):
                regular(key.path)
                native(["ssh-keygen", "-c", "-C", comment, "-f", str(key.path)], interactive=True)
        elif selected == 4:
            name = key_name(ask("Новое имя файла без .pub"))
            say(f"{key.path} → {key.path.with_name(name)}")
            for ref in key.references:
                say(f"Обновление IdentityFile: {ref.source}:{ref.line}")
            say("Публичный файл и сертификат с тем же именем также переименуются, если найдены.")
            say("Пути в произвольных скриптах, редакторах и Keychain нужно проверить отдельно.")
            if confirm("Переименовать и обновить найденные конфиги с резервной копией?"):
                target = rename_key(key, name, self.inventory, self.home)
                say(f"Переименовано: {target}")
        elif selected == 5:
            target = Path(str(key.path) + ".pub")
            old = read_text(target) if target.exists() else None
            if confirm(f"Восстановить публичную часть в {target}?"):
                regular(key.path)
                program = shutil.which("ssh-keygen")
                if not program:
                    raise ManagerError("OpenSSH не найден.")
                result = subprocess.run([program, "-y", "-f", str(key.path)],
                                        stdout=subprocess.PIPE, text=True)
                if result.returncode != 0:
                    raise ManagerError("Публичная часть не получена.")
                new = result.stdout.strip() + "\n"
                if not new.startswith(("ssh-", "ecdsa-", "sk-")):
                    raise ManagerError("OpenSSH вернул неизвестный формат.")
                atomic_text(target, new, expected=old, mode=0o644)
                say("Публичный файл сохранён.")
        elif selected == 6:
            if confirm("Добавить выбранный ключ в текущий SSH-агент?"):
                native(["ssh-add", str(key.path)], interactive=True)
        elif selected == 7:
            if not key.public:
                raise ManagerError("Для удаления из агента нужен публичный файл.")
            if confirm("Убрать выбранный ключ из агента, сохранив файл на диске?"):
                native(["ssh-add", "-d", str(key.public)], interactive=True)
        elif selected == 8:
            if os.name == "nt":
                raise ManagerError("На Windows права нужно задавать через ACL.")
            if confirm(f"Установить доступ только владельцу для {key.path}?"):
                regular(key.path)
                key.path.chmod(0o600)
        elif selected == 9:
            for ref in key.references:
                say(f"! Перестанет находиться ключ для Host {' '.join(ref.hosts)} в {ref.source}")
            say("Ключ будет перемещён в локальный резерв. На серверах и GitHub он останется разрешён.")
            say("Загруженная копия в SSH-агенте также может продолжать работать.")
            if ask(f"Для удаления введите имя {key.path.name}") == key.path.name:
                location = archive_key(key, self.home)
                say(f"Файлы перемещены: {location}")
        self.refresh()

    def new_key(self):
        name = key_name(ask("Имя нового файла, например vps_192.0.2.10"))
        selected = choose("ТИП КЛЮЧА", ["Ed25519", "RSA 4096 для совместимости"])
        if selected is None:
            return
        comment = ask("Комментарий, например назначение или email")
        say(f"Пара файлов будет создана в {self.ssh}. OpenSSH запросит парольную фразу.")
        if confirm("Создать новый ключ?"):
            path = create_key(self.ssh, name, "ed25519" if selected == 0 else "rsa", comment)
            say(f"Ключ создан: {path}")
            say("Чтобы сервер принимал его, установите публичную часть отдельно.")
            self.refresh()

    def profiles(self):
        for profile in self.inventory.config.profiles:
            say(f"\nHost {' '.join(profile.hosts)} · {profile.source}:{profile.line}")
            for option in ("hostname", "user", "port", "identityfile", "identityagent"):
                if option in profile.values:
                    say(f"  {option}: {', '.join(profile.values[option])}")
            if profile.conditional:
                say("  Условная секция. Применимость определяет OpenSSH.")
        say("\nДополнительные config-файлы могут использоваться отдельными программами.")
        say("Include, Match и общие Host-секции могут влиять на итоговые настройки.")

    def config_menu(self):
        selected = choose("SSH-КОНФИГ", ["Посмотреть конфиг", "Создать / изменить подключение",
                          "Удалить подключение менеджера", "Редактировать конфиг в текстовом редакторе",
                          "Посмотреть резервные копии"])
        if selected is None:
            return
        main = self.ssh / "config"
        if selected in {0, 3}:
            files = list(self.inventory.config.files)
            if main not in files:
                files.insert(0, main)
            choice = choose("ФАЙЛ", [str(path) for path in files])
            if choice is None:
                return
            path = files[choice]
            old = read_text(path) if path.exists() else None
            if selected == 0:
                say(f"\n{path}\n" + (old or "(пустой файл)"))
                return
            editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano"
            args = shlex.split(editor)
            if not args or not shutil.which(args[0]):
                raise ManagerError("Редактор не найден. Укажите EDITOR или VISUAL.")
            with tempfile.TemporaryDirectory(prefix="ssh-manager-editor-") as folder:
                candidate = Path(folder) / "config"
                atomic_text(candidate, old or "", expected=None)
                native([*args, str(candidate)], interactive=True)
                new = read_text(candidate)
            validate_text(new)
            preview(path, old or "", new)
            say("Проверена структура текста. Полную семантику директив проверяет OpenSSH при подключении.")
            if new != (old or "") and confirm("Сохранить с резервной копией исходного файла?"):
                backup = write_config(path, new, self.home, old)
                say(f"Сохранено. Резерв: {backup or 'новый файл'}")
        elif selected in {1, 2}:
            old = read_text(main) if main.exists() else None
            rows = managed_profiles(old or "")
            if selected == 2:
                choice = choose("ПОДКЛЮЧЕНИЯ МЕНЕДЖЕРА", [row["alias"] for row in rows])
                if choice is None:
                    return
                rows.pop(choice)
            else:
                alias = ask("Имя подключения, например github-personal или vps_192.0.2.10")
                existing = next((row for row in rows if row["alias"] == alias), None)
                if not existing and any(alias in profile.hosts for profile in self.inventory.config.profiles):
                    raise ManagerError("Такое имя уже есть в конфиге. Измените исходную секцию редактором.")
                key = pick_key(self.inventory)
                if not key:
                    return
                row = {"alias": alias, "hostname": ask("HostName — адрес сервера"),
                       "user": ask("User — пользователь на сервере"), "port": ask("Port, Enter — 22") or "22",
                       "key": str(key.path)}
                if existing:
                    rows[rows.index(existing)] = row
                else:
                    rows.append(row)
            new = managed_text(old or "", rows)
            preview(main, old or "", new)
            say("Найденные существующие секции сохраняются. Общие IdentityFile могут добавлять другие ключи.")
            if confirm("Сохранить настройки подключений?"):
                backup = write_config(main, new, self.home, old)
                say(f"Конфиг сохранён. Резерв: {backup or 'новый файл'}")
        elif selected == 4:
            base = self.ssh / "ssh-manager-backups"
            for path in sorted(base.glob("*/*")):
                if path.name != "source.json":
                    say(str(path))
            say("Для восстановления откройте выбранный резерв и перенесите нужные секции через редактор.")
        self.refresh()

    def agent(self):
        say("Агент использует сокет из SSH_AUTH_SOCK. Папку agent не нужно задавать как IdentityFile.")
        result = native(["ssh-add", "-l"], allowed=(0, 1, 2))
        if result.returncode == 2:
            say("SSH-агент недоступен в текущем окружении.")
        else:
            say(result.stdout or result.stderr or "В агенте нет ключей.")

    def files(self):
        if not self.ssh.is_dir():
            say("Папка .ssh пока отсутствует.")
            return
        descriptions = {"config": "основной SSH-конфиг", "known_hosts": "ключи известных серверов",
                        "known_hosts.old": "предыдущий список известных серверов",
                        "authorized_keys": "ключи, разрешённые для входа на этот компьютер",
                        ".DS_Store": "метаданные Finder"}
        for path in sorted(self.ssh.iterdir()):
            mode = stat.filemode(path.lstat().st_mode)
            if path.is_symlink():
                description = "символическая ссылка"
            elif path.is_dir():
                description = "папка" + (" с сокетами SSH-агента" if path.name == "agent" else "")
            elif stat.S_ISSOCK(path.lstat().st_mode):
                description = "сокет SSH-агента"
            elif path.is_file():
                category = kind(path)
                description = {"private": "приватный ключ", "public": "публичный ключ"}.get(
                    category, descriptions.get(path.name, "отдельный конфиг" if path.name.startswith("config") else "другой файл"))
            else:
                description = "служебный объект"
            say(f"{mode}  {path.name} — {description}")

    def search_settings(self):
        selected = choose("ПОИСК", ["Добавить папку и найти ключи", "Убрать дополнительную папку",
                                   "Повторить поиск"])
        if selected is None:
            return
        if selected == 0:
            path = Path(ask("Полный путь к папке поиска")).expanduser().absolute()
            if not path.is_dir():
                raise ManagerError("Такой папки нет.")
            say("Обход без перехода по ссылкам. Кеши, Git-базы и резерв ключей исключены.")
            if confirm(f"Искать в {path} и сохранить эту папку для следующих запусков?"):
                self.saved_roots = list(dict.fromkeys([*self.saved_roots, str(path)]))
                self.save_settings()
        elif selected == 1:
            choice = choose("СОХРАНЁННЫЕ ПАПКИ", self.saved_roots)
            if choice is not None and confirm("Убрать папку из поиска, не удаляя файлы?"):
                self.saved_roots.pop(choice)
                self.save_settings()
        self.refresh()
        self.overview()

    def save_settings(self):
        old = read_text(self.settings_path) if self.settings_path.exists() else None
        atomic_text(self.settings_path, json.dumps({"search_roots": self.saved_roots},
                    ensure_ascii=False, indent=2) + "\n", expected=old)

    def trash(self):
        base = self.ssh / "ssh-manager-trash"
        folders = sorted(path.parent for path in base.glob("*/manifest.json"))
        selected = choose("УДАЛЁННЫЕ КЛЮЧИ", [str(path) for path in folders])
        if selected is None:
            return
        folder = folders[selected]
        entries = json.loads(read_text(folder / "manifest.json"))
        for entry in entries:
            say(f"{entry['stored']} → {entry['source']}")
        action = choose("ДЕЙСТВИЕ", ["Восстановить файлы", "Удалить резерв окончательно"])
        if action == 0 and confirm("Восстановить в исходные места без перезаписи существующих файлов?"):
            restore_key(folder)
            say("Файлы восстановлены.")
        elif action == 1:
            say("Удаление локальной копии не отзывает ключ на серверах или в SSH-агенте.")
            if ask(f"Для окончательного удаления введите {folder.name}") == folder.name:
                if folder.is_symlink() or folder.parent != base:
                    raise ManagerError("Некорректная папка.")
                shutil.rmtree(folder)
                say("Локальный резерв удалён. Это не гарантирует стирания с SSD или из системных резервов.")
        self.refresh()

    def run(self):
        self.overview()
        actions = [self.show_keys, self.key_menu, self.new_key, self.profiles,
                   self.config_menu, self.agent, self.files, self.search_settings, self.trash]
        labels = ["Все ключи и их привязки", "Управление выбранным ключом", "Создать ключ",
                  "Подключения из конфигов", "Просмотр и изменение SSH-конфига", "SSH-агент",
                  "Все файлы папки .ssh", "Папки поиска и повторное сканирование", "Восстановление удалённых ключей"]
        while True:
            choice = choose("ГЛАВНОЕ МЕНЮ", labels)
            if choice is None:
                return
            try:
                actions[choice]()
            except (ManagerError, OSError, ValueError, subprocess.SubprocessError) as exc:
                say("! " + str(exc))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--list", action="store_true", help="Read-only key inventory, no menu")
    parser.add_argument("--files", action="store_true", help="Read-only .ssh file overview")
    parser.add_argument("--search", action="append", default=[], metavar="DIRECTORY",
                        help="Additional search directory for this run")
    parser.add_argument("--home", type=Path, default=Path.home(), help="User home (also useful for isolated tests)")
    args = parser.parse_args(argv)
    try:
        app = App(args.home.expanduser().absolute(), args.search)
        if args.list:
            app.overview()
            app.show_keys()
        elif args.files:
            app.files()
        else:
            app.run()
        return 0
    except (KeyboardInterrupt, EOFError):
        say("\nВыход.")
        return 130
    except (ManagerError, OSError, ValueError, subprocess.SubprocessError) as exc:
        say("Ошибка: " + str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
