"""Tier 1 rules: label an event with a MITRE ATT&CK technique and a goal hint.

A rule says: "if the attacker's text looks like THIS, it is technique T, it points
to goal G, and I am this sure (weight w)". Rules are plain code, no LLM, so they
work even when the LLM is down.

How one event gets its label:
1. Every rule that matches counts. Rules that point to the same goal combine as
   independent evidence:  confidence = 1 - (1-w1)(1-w2)...
2. The goal with the highest confidence wins. If two goals tie, the order is
   credential_hunting, data_theft, reconnaissance, unknown.
3. The technique is the one from the strongest rule of the winning goal.
4. If no rule matches, the event is "unlabelled" and the Brain's
   reason_unlabelled task can look at it.

Technique IDs are from https://attack.mitre.org. Check each one there before you
quote it in the report.
"""

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from common.events import Event, EventType

GOAL_PRIORITY = ("credential_hunting", "data_theft", "reconnaissance", "unknown")
MAX_TEXT = 1000  # a labelled event keeps at most this many characters of attacker text
MAX_MATCH = 4096  # rules scan at most this many characters, so a huge input cannot slow them down


@dataclass(frozen=True)
class Rule:
    id: str
    technique_id: str
    goal: str
    weight: float
    kinds: frozenset[str]  # which kind of text it reads: ssh, web or auth
    pattern: re.Pattern[str]


# A command can start a "segment" after ; && | ( or $( . A segment may begin with
# sudo and may use a full path such as /usr/bin/ls.
_SEG = r"(?:^|[;&|(`]\s*|\$\(\s*)(?:sudo\s+(?:-\S+\s+)*)?(?:/\S+/)?"
_END = r"(?=$|[\s;|&)`])"


def _rule(
    rule_id: str, technique: str, goal: str, weight: float, kinds: str, regex: str
) -> Rule:
    assert goal in GOAL_PRIORITY and 0 < weight < 1
    return Rule(
        rule_id, technique, goal, weight, frozenset(kinds.split()),
        re.compile(regex, re.IGNORECASE),
    )  # fmt: skip


# fmt: off
RULES: tuple[Rule, ...] = (
    # ------------------------------------------------ SSH: credential hunting
    _rule("SSH-CRED-AWS", "T1552.001", "credential_hunting", 0.85, "ssh",
          r"\.aws/(?:credentials|config)\b"),
    _rule("SSH-CRED-ENV", "T1552.001", "credential_hunting", 0.75, "ssh",
          r"(?:^|[\s/~=])\.env(?:\.[\w.-]+)?(?=$|[\s;|&<>\"'])"),
    _rule("SSH-CRED-KEYS", "T1552.004", "credential_hunting", 0.80, "ssh",
          r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.pem\b|(?:^|[\s/~])\.ssh(?=/|$|[\s;|&])|\.kdbx\b|\.ppk\b"),
    _rule("SSH-CRED-SHADOW", "T1003.008", "credential_hunting", 0.90, "ssh",
          r"/etc/(?:shadow|gshadow)\b|/etc/security/opasswd"),
    _rule("SSH-CRED-HISTORY", "T1552.003", "credential_hunting", 0.60, "ssh",
          r"\.(?:bash|zsh|mysql|psql)_history\b|" + _SEG + r"history" + _END),
    _rule("SSH-CRED-SEARCH", "T1552.001", "credential_hunting", 0.75, "ssh",
          r"\b(?:grep|egrep|fgrep|rg|ack|ag|find|locate)\b.*"
          r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|credential|private[_ -]?key"
          r"|aws_access_key|BEGIN\s+(?:RSA|OPENSSH))"),
    _rule("SSH-CRED-CONFIG", "T1552.001", "credential_hunting", 0.70, "ssh",
          r"wp-config\.php|config\.php|settings\.py|database\.yml|application\.properties"
          r"|\.pgpass|\.my\.cnf|\.netrc|\.git-credentials|\.npmrc|\.docker/config\.json"
          r"|credentials\.json|secrets?\.(?:ya?ml|json|env)"),
    # ------------------------------------------------ SSH: reconnaissance
    _rule("SSH-REC-USER", "T1033", "reconnaissance", 0.50, "ssh",
          _SEG + r"(?:whoami|id|groups|who|w|last|lastlog|users)" + _END),
    _rule("SSH-REC-SYSINFO", "T1082", "reconnaissance", 0.50, "ssh",
          _SEG + r"(?:uname|hostname|hostnamectl|lscpu|lsb_release|uptime|dmesg|free|df"
          r"|lsblk|arch|nproc|lshw)" + _END
          + r"|/etc/(?:os-release|issue|lsb-release)|/proc/(?:cpuinfo|meminfo|version)"),
    _rule("SSH-REC-ENVVARS", "T1082", "reconnaissance", 0.40, "ssh",
          _SEG + r"(?:printenv|env)" + _END),
    _rule("SSH-REC-FILES", "T1083", "reconnaissance", 0.30, "ssh",
          _SEG + r"(?:ls|dir|vdir|tree|pwd|stat|file|locate|find|du)" + _END),
    _rule("SSH-REC-PROCESSES", "T1057", "reconnaissance", 0.50, "ssh",
          _SEG + r"(?:ps|top|htop|pstree|pgrep)" + _END),
    _rule("SSH-REC-NETCONF", "T1016", "reconnaissance", 0.50, "ssh",
          _SEG + r"(?:ifconfig|route|arp|iwconfig|nmcli)" + _END
          + r"|" + _SEG + r"ip\s+(?:a|addr|address|l|link|r|route|n|neigh)\b"
          + r"|/etc/(?:hosts|resolv\.conf)|hostname\s+-I"),
    _rule("SSH-REC-NETCONN", "T1049", "reconnaissance", 0.50, "ssh",
          _SEG + r"(?:netstat|ss)" + _END + r"|" + _SEG + r"lsof\s+-i"),
    _rule("SSH-REC-ACCOUNTS", "T1087.001", "reconnaissance", 0.50, "ssh",
          r"/etc/(?:passwd|group)\b|" + _SEG + r"getent\s+(?:passwd|group)"),
    _rule("SSH-REC-SOFTWARE", "T1518", "reconnaissance", 0.40, "ssh",
          _SEG + r"(?:dpkg\s+(?:-l|--list)|rpm\s+-qa|apt(?:-get)?\s+list"
          r"|pip3?\s+(?:list|freeze)|snap\s+list|which|whereis)" + _END),
    _rule("SSH-REC-SERVICES", "T1007", "reconnaissance", 0.40, "ssh",
          _SEG + r"(?:systemctl\s+(?:list-units|list-unit-files|status)"
          r"|service\s+--status-all|chkconfig\s+--list)"),
    # ------------------------------------------------ SSH: data theft
    _rule("SSH-DATA-DUMP", "T1005", "data_theft", 0.85, "ssh",
          r"\b(?:mysqldump|pg_dump|pg_dumpall|mongodump)\b"
          r"|\bsqlite3\b.*\s['\"]?\.(?:dump|backup|clone)\b"),
    _rule("SSH-DATA-DBCLIENT", "T1005", "data_theft", 0.55, "ssh",
          _SEG + r"(?:sqlite3|mysql|psql|mongo|mongosh|redis-cli)" + _END
          + r"|\bselect\b.+\bfrom\b"),
    _rule("SSH-DATA-FILES", "T1005", "data_theft", 0.50, "ssh",
          r"(?<![A-Za-z])(?:customers?|invoices?|orders?|payroll|employees?|salary|salaries)(?![A-Za-z])"
          r"|/var/backups?\b|\bbackups?\b|\.sql\b|\.bak\b|\.dump\b|\.csv\b"),
    _rule("SSH-DATA-ARCHIVE", "T1560.001", "data_theft", 0.60, "ssh",
          _SEG + r"(?:tar|zip|gzip|bzip2|xz|7z|7za|rar)" + _END),
    _rule("SSH-DATA-EXFIL", "T1048", "data_theft", 0.70, "ssh",
          r"\b(?:scp|rsync|sftp)\b.*\S+@\S+:"
          r"|" + _SEG + r"(?:nc|ncat|netcat|socat)" + _END
          + r"|\bcurl\b.*(?:\s-T\b|--upload-file|--data(?:-\w+)?\b|\s-d\s|\s-F\s)"
          r"|\bwget\b.*--post-(?:file|data)"),
    _rule("SSH-DATA-CREDUSE", "T1078", "data_theft", 0.60, "ssh",
          r"\b(?:curl|wget)\b.*(?:\s-u\s+\S+:\S+|--user[= ]\S+:\S+|https?://[^\s/@]+:[^\s/@]+@)"),
    # ------------------------------------------------ SSH: other
    _rule("SSH-TOOL-DOWNLOAD", "T1105", "unknown", 0.60, "ssh",
          r"\b(?:wget|curl)\b.*https?://|\btftp\b"),
    # ------------------------------------------------ Web
    _rule("WEB-CRED-ENV", "T1552.001", "credential_hunting", 0.85, "web",
          r"/\.env\b"),
    _rule("WEB-CRED-FILES", "T1552.001", "credential_hunting", 0.70, "web",
          r"/(?:\.git(?:/|$)|\.svn|\.htpasswd|\.htaccess|\.aws|wp-config"
          r"|config\.php|web\.config|\.npmrc|\.docker|credentials)"),
    _rule("WEB-CRED-KEYS", "T1552.004", "credential_hunting", 0.80, "web",
          r"/id_(?:rsa|dsa|ecdsa|ed25519)\b|\.pem\b|/\.ssh/"),
    _rule("WEB-CRED-APIKEYS", "T1552.001", "credential_hunting", 0.70, "web",
          r"\bapi_keys\b"),
    _rule("WEB-SQLI", "T1190", "data_theft", 0.85, "web",
          r"['\"`]\s*(?:or|and)\s+['\"\d(]"
          r"|\bunion\b(?:\s|/\*.*?\*/)+(?:all\s+)?select\b"
          r"|\b(?:sleep|benchmark|pg_sleep)\s*\("
          r"|\binformation_schema\b|\bsqlite_master\b"
          r"|['\"`]\s*(?:--|#|/\*)|;\s*--"
          r"|\bselect\b.+\bfrom\b"
          r"|\bor\s+1\s*=\s*1\b"),
    _rule("WEB-TRAVERSAL", "T1190", "data_theft", 0.70, "web",
          r"\.\./|\.\.\\|/etc/passwd|/proc/self"),
    _rule("WEB-DATA-EXPORT", "T1213", "data_theft", 0.70, "web",
          r"^/reports/export"),
    _rule("WEB-DATA-RECORDS", "T1213", "data_theft", 0.40, "web",
          r"^/(?:customers|orders|invoices)(?:[/?]|$)"),
    _rule("WEB-DATA-FILES", "T1005", "data_theft", 0.50, "web",
          r"\.(?:sql|bak|zip|tar|gz|tgz|dump|csv|7z)\b|/backups?\b|/dump\b"),
    _rule("WEB-REC-ADMIN", "T1083", "reconnaissance", 0.30, "web",
          r"^/(?:admin|administrator|wp-admin|wp-login\.php|phpmyadmin|manager|console"
          r"|server-status|robots\.txt|sitemap\.xml)(?:[/?]|$)"),
    # ------------------------------------------------ Failed logins (SSH or web)
    _rule("AUTH-FAILED", "T1110.001", "unknown", 0.40, "auth",
          r"^login attempt"),
)
# fmt: on


@dataclass(frozen=True)
class Match:
    technique_id: str | None
    goal: str
    confidence: float
    rule_ids: tuple[str, ...]

    @property
    def labelled(self) -> bool:
        return bool(self.rule_ids)


NO_MATCH = Match(None, "unknown", 0.0, ())


def classify(kind: str, text: str) -> Match:
    """Apply every rule of this kind to the text and return the combined label."""
    text = text[:MAX_MATCH]
    hits = [r for r in RULES if kind in r.kinds and r.pattern.search(text)]
    if not hits:
        return NO_MATCH
    best_goal, best_conf = "unknown", -1.0
    for goal in GOAL_PRIORITY:  # the priority order also breaks ties
        group = [r for r in hits if r.goal == goal]
        if not group:
            continue
        miss = 1.0
        for r in group:
            miss *= 1.0 - r.weight
        conf = 1.0 - miss
        if conf > best_conf + 1e-9:
            best_goal, best_conf = goal, conf
    group = [r for r in hits if r.goal == best_goal]
    strongest = max(group, key=lambda r: r.weight)
    return Match(
        strongest.technique_id,
        best_goal,
        round(best_conf, 4),
        tuple(r.id for r in hits),
    )


@dataclass(frozen=True)
class Label:
    source_event_id: str
    source_type: str
    text: str
    match: Match


def _decode(text: str) -> str:
    """Undo URL encoding (twice, in case it was encoded twice) so the rules see the real text."""
    return unquote_plus(unquote_plus(text))


def text_to_match(event: Event) -> tuple[str, str, str] | None:
    """Return (kind, text to show, text to match) for an event we label, else None."""
    p = event.payload
    if event.type == EventType.SSH_COMMAND:
        command = p.get("command")
        if isinstance(command, str):
            return "ssh", command, command
    elif event.type == EventType.WEB_REQUEST:
        path = p.get("path")
        if not isinstance(path, str):
            return None
        if (
            p.get("method") == "POST"
            and path == "/login"
            and p.get("status_code") in (401, 403)
        ):
            shown = "login attempt: POST /login"
            return "auth", shown, shown
        query = p.get("query")
        raw = path + (f"?{query}" if isinstance(query, str) and query else "")
        return "web", raw, _decode(raw)
    elif event.type == EventType.WEB_POST_BODY:
        body = p.get("body")
        if isinstance(body, str):
            return "web", body, _decode(body)
    elif event.type == EventType.SSH_AUTH_ATTEMPT and p.get("allowed") is False:
        user = p.get("username")
        shown = f"login attempt as {user}" if isinstance(user, str) else "login attempt"
        return "auth", shown, shown
    return None


def label_event(event: Event) -> Label | None:
    """Label one event. Returns None for event types that are not labelled."""
    found = text_to_match(event)
    if found is None:
        return None
    kind, shown, to_match = found
    return Label(
        source_event_id=event.event_id,
        source_type=event.type.value,
        text=shown[:MAX_TEXT],
        match=classify(kind, to_match),
    )
