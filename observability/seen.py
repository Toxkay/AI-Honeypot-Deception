"""The seen-ledger: a record of what each attacker has been shown.

C's injector must never change or remove anything the attacker has already seen
(the freeze rule). To check that, it needs this list. This file turns events into
ledger rows. It is plain functions, so it needs no database and no Redis.

It records facts only: what was asked for and what the server answered. It does
not decide what a page "touched". That is C's freeze check.
"""

import posixpath
import shlex
from dataclasses import dataclass

from common.events import Event, EventType


@dataclass(frozen=True)
class SeenItem:
    kind: str  # web_page, ssh_listed or ssh_read
    path: str  # exactly as the attacker typed or requested it
    abs_path: str | None = None  # the full path, when we can work it out
    method: str | None = None
    query: str | None = None
    status_code: int | None = None
    redirect_location: str | None = None


# Commands that show a folder's contents, and commands that show a file's contents.
LISTING = {"ls", "dir", "vdir", "tree", "du", "find"}
READING = {
    "cat", "tac", "nl", "less", "more", "head", "tail", "strings", "xxd", "od",
    "file", "stat", "bat",
    "vi", "vim", "view", "nvim", "nano", "pico", "emacs", "ed",
    "cp", "base64", "sort", "uniq", "cut", "wc",
}  # fmt: skip
SEARCHING = {
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "awk",
    "sed",
}  # first argument is the pattern or script
WRAPPERS = {"sudo", "time", "nohup", "env"}  # run another command, so look past them
SEPARATORS = {";", "&&", "||", "|", "&", "|&"}


def extract_seen(event: Event) -> list[SeenItem]:
    """Return the ledger rows for one event (usually none, sometimes one or more)."""
    if event.identity_id is None:
        return []  # we cannot say whose ledger it belongs to
    if event.type == EventType.WEB_REQUEST:
        return _from_web_request(event.payload)
    if event.type == EventType.SSH_COMMAND:
        return _from_ssh_command(event.payload)
    return []


def _from_web_request(p: dict) -> list[SeenItem]:
    path = p.get("path")
    if not isinstance(path, str):
        return []
    return [
        SeenItem(
            kind="web_page",
            path=path,
            method=p.get("method"),
            query=p.get("query"),
            status_code=p.get("status_code"),
            redirect_location=p.get("redirect_location"),
        )
    ]


def _from_ssh_command(p: dict) -> list[SeenItem]:
    command, cwd = p.get("command"), p.get("cwd")
    if not isinstance(command, str):
        return []
    items: list[SeenItem] = []
    for words in _split_commands(command):
        items.extend(_items_for(words, cwd if isinstance(cwd, str) else None))
    return items


def _split_commands(command: str) -> list[list[str]]:
    """Split "cat a | grep b; ls /x" into [["cat","a"], ["grep","b"], ["ls","/x"]]."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:  # for example an unclosed quote
        tokens = command.split()
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in SEPARATORS:
            segments.append([])
        else:
            segments[-1].append(tok)
    return [s for s in segments if s]


def _items_for(words: list[str], cwd: str | None) -> list[SeenItem]:
    while words and words[0] in WRAPPERS:
        words = words[1:]
        while words and words[0].startswith("-"):
            words = words[1:]
    if not words:
        return []
    name, args = posixpath.basename(words[0]), words[1:]

    if name in LISTING:
        paths = _plain_args(args, stop_at_flag=(name == "find"))
        kind = "ssh_listed"
        paths = paths or ["."]  # no path given means "the current folder"
    elif name in READING:
        paths, kind = _plain_args(args), "ssh_read"
    elif name in SEARCHING:
        plain = _plain_args(args)
        paths, kind = plain[1:], "ssh_read"  # plain[0] is the search pattern
    else:
        return []
    return [SeenItem(kind=kind, path=p, abs_path=_absolute(p, cwd)) for p in paths]


def _plain_args(args: list[str], stop_at_flag: bool = False) -> list[str]:
    """Arguments that are not options. Numbers are skipped (head -n 5 file)."""
    out = []
    for a in args:
        if a.startswith("-") or a in ("(", "!"):
            if stop_at_flag:
                break  # find: the paths come before the first option
            continue
        if a.isdigit():
            continue
        out.append(a)
    return out


def _absolute(path: str, cwd: str | None) -> str | None:
    """The full path, or None when we cannot know it (~ or an unknown folder)."""
    if path.startswith("/"):
        return posixpath.normpath(path)
    if path.startswith("~") or cwd is None or not cwd.startswith("/"):
        return None
    return posixpath.normpath(posixpath.join(cwd, path))
