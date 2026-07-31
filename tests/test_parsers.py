from logsentry.parsers import SSHParser, NginxParser, PamParser, AutoParser


def test_ssh_parses_failed_line():
    p = SSHParser()
    line = "Jul 18 09:00:06 server sshd[1010]: Failed password for invalid user root from 45.33.12.99 port 59005 ssh2"
    e = p.parse_line(line)
    assert e is not None
    assert e.success is False
    assert e.ip == "45.33.12.99"
    assert e.user == "root"


def test_ssh_parses_success_line():
    p = SSHParser()
    line = "Jul 18 19:42:00 server sshd[1010]: Accepted password for ubuntu from 192.168.1.10 port 52139 ssh2"
    e = p.parse_line(line)
    assert e is not None
    assert e.success is True
    assert e.ip == "192.168.1.10"


def test_ssh_ignores_unrelated_line():
    p = SSHParser()
    assert p.parse_line("Jul 18 09:00:06 server systemd[1]: Started session.") is None


def test_nginx_parses_401_as_failure():
    p = NginxParser()
    line = '203.0.113.5 - - [18/Jul/2026:09:00:06 +0000] "POST /login HTTP/1.1" 401 512'
    e = p.parse_line(line)
    assert e is not None
    assert e.success is False
    assert e.ip == "203.0.113.5"


def test_nginx_parses_200_as_success():
    p = NginxParser()
    line = '203.0.113.5 - - [18/Jul/2026:09:00:06 +0000] "GET /home HTTP/1.1" 200 1024'
    e = p.parse_line(line)
    assert e.success is True


def test_pam_parses_local_desktop_failure():
    p = PamParser()
    line = ("2026-07-29T15:23:55.283583-04:00 kali gdm-password]: pam_unix(gdm-password:auth): "
            "authentication failure; logname=krish uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=krish")
    e = p.parse_line(line)
    assert e is not None
    assert e.success is False
    assert e.user == "krish"
    assert e.ip == "local:/dev/tty1"   # no rhost -> synthetic local source


def test_pam_parses_remote_failure_with_rhost():
    p = PamParser()
    line = ("2026-07-29T15:23:55.283583-04:00 host sshd[123]: pam_unix(sshd:auth): "
            "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.33.12.99  user=root")
    e = p.parse_line(line)
    assert e is not None
    assert e.ip == "45.33.12.99"


def test_pam_ignores_unix_chkpwd_to_avoid_double_count():
    p = PamParser()
    line = "2026-07-29T15:23:55.282831-04:00 kali unix_chkpwd[26924]: password check failed for user (krish)"
    assert p.parse_line(line) is None


def test_pam_parses_keyring_unlock_as_success():
    p = PamParser()
    line = "2026-07-29T15:23:21.199863-04:00 kali gdm-password]: gkr-pam: unlocked login keyring"
    e = p.parse_line(line)
    assert e is not None
    assert e.success is True


def test_auto_detects_ssh_and_pam_in_same_scan():
    p = AutoParser()
    ssh_line = "Jul 18 09:00:06 server sshd[1010]: Failed password for invalid user root from 45.33.12.99 port 59005 ssh2"
    pam_line = ("2026-07-29T15:23:55.283583-04:00 kali gdm-password]: pam_unix(gdm-password:auth): "
                "authentication failure; logname=krish uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=krish")
    e1 = p.parse_line(ssh_line)
    e2 = p.parse_line(pam_line)
    assert e1 is not None and e1.ip == "45.33.12.99"
    assert e2 is not None and e2.ip == "local:/dev/tty1"
