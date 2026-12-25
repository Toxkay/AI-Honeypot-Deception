"""The seen-ledger rules: what counts as "the attacker has seen this"."""

import pytest

from common.events import Door, Event, EventType
from observability.seen import SeenItem, extract_seen


def web(path="/", status=200, identity="id-1", **extra) -> Event:
    payload = {"method": "GET", "path": path, "status_code": status, **extra}
    return Event(
        door=Door.WEB,
        type=EventType.WEB_REQUEST,
        identity_id=identity,
        payload=payload,
    )


def ssh(command: str, cwd: str | None = None, identity="id-1") -> Event:
    payload = {"command": command}
    if cwd:
        payload["cwd"] = cwd
    return Event(
        door=Door.SSH,
        type=EventType.SSH_COMMAND,
        identity_id=identity,
        payload=payload,
    )


def pairs(event: Event) -> list[tuple[str, str, str | None]]:
    return [(s.kind, s.path, s.abs_path) for s in extract_seen(event)]


# ------------------------------------------------------------------ web
def test_a_page_that_was_served_is_recorded():
    [item] = extract_seen(web("/customers", query="q=smith"))
    assert item == SeenItem(
        kind="web_page",
        path="/customers",
        method="GET",
        query="q=smith",
        status_code=200,
    )


def test_a_404_is_recorded_as_a_404():
    """Freeze rule: a path that answered 404 must keep answering 404."""
    [item] = extract_seen(web("/admin", status=404))
    assert item.status_code == 404


def test_a_redirect_is_recorded_as_a_redirect_and_nothing_more():
    """C's rule: an unauthenticated /customers hit is a redirect, not a table read."""
    [item] = extract_seen(web("/customers", status=302, redirect_location="/login"))
    assert (item.path, item.status_code, item.redirect_location) == (
        "/customers",
        302,
        "/login",
    )


def test_event_without_an_identity_is_not_in_any_ledger():
    assert extract_seen(web("/.env", identity=None)) == []


def test_other_event_types_add_nothing():
    e = Event(door=Door.WEB, type=EventType.WEB_POST_BODY, identity_id="id-1")
    assert extract_seen(e) == []


# ------------------------------------------------------------------ ssh
def test_ls_without_a_path_lists_the_current_folder():
    assert pairs(ssh("ls -la", cwd="/home/deploy")) == [
        ("ssh_listed", ".", "/home/deploy")
    ]


def test_ls_with_a_path():
    assert pairs(ssh("ls /var/backups")) == [
        ("ssh_listed", "/var/backups", "/var/backups")
    ]


def test_cat_reads_a_file_and_tilde_stays_as_typed():
    assert pairs(ssh("cat ~/.aws/credentials")) == [
        ("ssh_read", "~/.aws/credentials", None)
    ]


def test_relative_path_is_resolved_with_cwd():
    assert pairs(ssh("cat ../notes.txt", cwd="/home/deploy/app")) == [
        ("ssh_read", "../notes.txt", "/home/deploy/notes.txt")
    ]


def test_relative_path_without_cwd_stays_unresolved():
    assert pairs(ssh("cat notes.txt")) == [("ssh_read", "notes.txt", None)]


def test_head_skips_the_number():
    assert pairs(ssh("head -n 5 /etc/hosts")) == [
        ("ssh_read", "/etc/hosts", "/etc/hosts")
    ]


def test_find_lists_only_the_start_paths():
    assert pairs(ssh("find / -name id_rsa")) == [("ssh_listed", "/", "/")]


def test_grep_skips_the_pattern():
    assert pairs(ssh("grep -i password /etc/app.conf")) == [
        ("ssh_read", "/etc/app.conf", "/etc/app.conf")
    ]


def test_sudo_is_looked_through():
    assert pairs(ssh("sudo cat /etc/passwd")) == [
        ("ssh_read", "/etc/passwd", "/etc/passwd")
    ]


def test_pipes_and_semicolons_are_split_into_commands():
    assert pairs(ssh("cat /a | grep x /b; ls /c")) == [
        ("ssh_read", "/a", "/a"),
        ("ssh_read", "/b", "/b"),
        ("ssh_listed", "/c", "/c"),
    ]


@pytest.mark.parametrize("command", ["whoami", "id", "uname -a", "ps aux", ""])
def test_commands_that_show_no_files_add_nothing(command):
    assert extract_seen(ssh(command)) == []


def test_an_unclosed_quote_does_not_crash():
    assert pairs(ssh("cat 'unclosed")) == [("ssh_read", "'unclosed", None)]


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("vim ~/.aws/credentials", [("ssh_read", "~/.aws/credentials", None)]),
        ("nano /etc/shadow", [("ssh_read", "/etc/shadow", "/etc/shadow")]),
        ("sudo vi /opt/app/.env", [("ssh_read", "/opt/app/.env", "/opt/app/.env")]),
        ("cp /var/backups/db.sql /tmp/x", [("ssh_read", "/var/backups/db.sql", "/var/backups/db.sql"), ("ssh_read", "/tmp/x", "/tmp/x")]),
        ("base64 /etc/passwd", [("ssh_read", "/etc/passwd", "/etc/passwd")]),
        ("cut -d: -f1 /etc/passwd", [("ssh_read", "/etc/passwd", "/etc/passwd")]),
        ("sed -n 1,5p /etc/shadow", [("ssh_read", "/etc/shadow", "/etc/shadow")]),
        ("awk -F: '{print $1}' /etc/passwd", [("ssh_read", "/etc/passwd", "/etc/passwd")]),
    ],
)  # fmt: skip
def test_editors_copiers_and_text_tools_count_as_reading_a_file(command, expected):
    assert pairs(ssh(command)) == expected
