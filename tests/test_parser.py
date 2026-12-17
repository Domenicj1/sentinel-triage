from datetime import datetime

from parser import parse_line


def test_failed_password():
    # this is what an example "failed-password" line looks like
    log_line = "Dec 18 22:57:01 web01 sshd[98661]: Failed password for dave from 198.51.100.23 port 43300 ssh2"
    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "failed_password"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 18, 22, 57, 1)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 98661
    assert parsed_event.user == "dave"
    assert parsed_event.source_ip == "198.51.100.23"
    assert parsed_event.port == 43300


def test_failed_password_invalid():
    # another example line to use for the test
    log_line = "Dec 18 22:57:04 web01 sshd[90434]: Failed password for invalid user oracle from 181.1.0.75 port 49455 ssh2"

    # here is where you use the code you wrote to test
    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "failed_password_invalid"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 18, 22, 57, 4)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 90434
    assert parsed_event.user == "oracle"
    assert parsed_event.source_ip == "181.1.0.75"
    assert parsed_event.port == 49455


def test_accepted_password():
    # another example Syslog line
    log_line = "Dec 13 22:54:01 web01 sshd[19781]: Accepted password for brianna from 10.0.0.14 port 52523 ssh2"

    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "accepted_password"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 13, 22, 54, 1)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 19781
    assert parsed_event.user == "brianna"
    assert parsed_event.source_ip == "10.0.0.14"
    assert parsed_event.port == 52523


def test_invalid_user():
    log_line = "Dec 18 22:57:04 web01 sshd[88544]: Invalid user oracle from 181.1.0.75 port 49455"

    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "invalid_user"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 18, 22, 57, 4)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 88544
    assert parsed_event.user == "oracle"
    assert parsed_event.source_ip == "181.1.0.75"
    assert parsed_event.port == 49455


def test_session_opened():
    log_line = "Dec 13 22:54:01 web01 sshd[57742]: pam_unix(sshd:session): session opened for user brianna(uid=1000) by (uid=0)"

    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "session_opened"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 13, 22, 54, 1)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 57742
    assert parsed_event.user == "brianna"
    assert parsed_event.source_ip == None
    assert parsed_event.port == None


def test_session_closed():
    log_line = "Dec 13 23:02:13 web01 sshd[51173]: pam_unix(sshd:session): session closed for user brianna"

    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "session_closed"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 13, 23, 2, 13)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sshd"
    assert parsed_event.pid == 51173
    assert parsed_event.user == "brianna"
    assert parsed_event.source_ip is None
    assert parsed_event.port is None


def test_sudo_command():
    log_line = "Dec 18 22:57:20 web01 sudo[60320]: domenicj : TTY=pts/1 ; PWD=/home/domenicj ; USER=root ; COMMAND=/bin/cat /etc/shadow"

    parsed_event = parse_line(log_line)

    assert parsed_event.raw == log_line
    assert parsed_event.action == "sudo_command"
    assert parsed_event.timestamp == datetime(datetime.now().year, 12, 18, 22, 57, 20)
    assert parsed_event.host == "web01"
    assert parsed_event.service == "sudo"
    assert parsed_event.pid == 60320
    assert parsed_event.target_user == "root"
    assert parsed_event.command == "/bin/cat /etc/shadow"


def test_unknown_message():
    log_line = "Dec 18 22:57:20 web01 sshd[123]: Connection closed by 1.2.3.4"
    parsed_event = parse_line(log_line)

    assert parsed_event.action == "unknown"
    assert parsed_event.host == "web01"


def test_unknown_garbage():
    log_line = "not a log line"
    parsed_event = parse_line(log_line)

    assert parsed_event.action == "unknown"
    assert parsed_event.raw == "not a log line"
    assert parsed_event.timestamp is None
