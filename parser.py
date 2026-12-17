import re
from dataclasses import dataclass
from datetime import datetime


@dataclass
class ParsedEvent:
    raw: str | None = None         # original unparsed line, always kept
    action: str | None = None   # 'failed_password', 'accepted_password', etc.
    timestamp: datetime | None = None
    host: str | None = None
    service: str | None = None    # "sshd" or "sudo"
    pid: int | None = None
    user: str | None = None
    source_ip: str | None = None
    port: int | None = None
    target_user: str | None = None # sudo only
    command: str | None = None    # sudo only


PREFIX_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>\w+)\[(?P<pid>\d+)\]:\s+"
    r"(?P<message>.*)$"
)

FAILED_PASSWORD_INVALID_RE = re.compile(
    r"^Failed password for invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)

FAILED_PASSWORD_RE = re.compile(
    r"^Failed password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$" 
)

ACCEPTED_PASSWORD_RE = re.compile(
    r"^Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)

INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)$"
)

SESSION_OPENED_RE = re.compile(
    r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^\s(]+)\(uid=\d+\) by \(uid=\d+\)$"
)

SESSION_CLOSED_RE = re.compile(
    r"^pam_unix\(sshd:session\): session closed for user (?P<user>\S+)$"
)

SUDO_COMMAND_RE = re.compile(
    r"^(?P<user>\S+) : TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target_user>\S+) ; COMMAND=(?P<command>.+)$"
)

MESSAGE_PATTERNS = [
    ("failed_password_invalid",FAILED_PASSWORD_INVALID_RE),
    ("failed_password",FAILED_PASSWORD_RE),
    ("accepted_password",ACCEPTED_PASSWORD_RE),
    ("invalid_user",INVALID_USER_RE),
    ("session_opened",SESSION_OPENED_RE),
    ("session_closed",SESSION_CLOSED_RE),
    ("sudo_command",SUDO_COMMAND_RE),
]



def parse_line(line: str) -> ParsedEvent:
    line = line.rstrip("\n")
    # 1. match the prefix regex
    prefix = PREFIX_RE.match(line) # splits the raw line from the log file
    if prefix is None:
        return ParsedEvent(action="unknown", raw=line)

    # 2. extract prefix fields (timestamp, host, service, pid)
    timestamp = datetime.strptime(f"{datetime.now().year} {prefix.group('timestamp')}", "%Y %b %d %H:%M:%S")
    host = prefix.group("host")
    service = prefix.group("service")
    pid = int(prefix.group("pid")) if prefix.group("pid") else None
    message = prefix.group("message")

    # 3. take the `message` portion and try each message pattern in order
    for action, pattern in MESSAGE_PATTERNS:
        m = pattern.match(message)
        # 4. first match wins -> build the full ParsedEvent with extracted fields
        if m:
            fields = m.groupdict()
            port = fields.get("port")
            return ParsedEvent(
                raw=line,
                action=action,
                timestamp=timestamp,
                host=host,
                service=service,
                pid=pid,
                user=fields.get("user"),
                source_ip=fields.get("ip"),
                port=int(port) if port else None,
                target_user=fields.get("target_user"),
                command=fields.get("command"),
            )
    
    # 5. No match -> action="unknown", still include prefix data
    return ParsedEvent(
        raw=line, 
        action="unknown",
        timestamp=timestamp,
        host=host,
        service=service,
        pid=pid,
    )


    