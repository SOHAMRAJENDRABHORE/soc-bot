"""
linux_collector.py
──────────────────
Collects deep forensic telemetry from a Linux endpoint over SSH.
Each method returns a dict that gets merged into the EndpointSnapshot.
"""
from __future__ import annotations
import logging
from typing import TYPE_CHECKING  
if TYPE_CHECKING:
    from endpoint_agent.connector import EndpointConnector

logger = logging.getLogger(__name__)


def _run(conn, cmd: str, timeout: int = 20) -> str:
    r = conn.run(cmd, timeout=timeout)
    return r.stdout.strip() if r.ok else f"[ERROR: {r.stderr[:200]}]"


class LinuxCollector:
    def __init__(self, conn: "EndpointConnector"):
        self.conn = conn

    def collect_all(self) -> dict:
        logger.info("Starting Linux deep collection")
        return {
            "os_info":           self.os_info(),
            "hardware":          self.hardware(),
            "users":             self.users(),
            "logged_in":         self.logged_in(),
            "processes":         self.processes(),
            "network":           self.network(),
            "listening_ports":   self.listening_ports(),
            "established_conns": self.established_connections(),
            "autostart":         self.autostart(),
            "cron_jobs":         self.cron_jobs(),
            "services":          self.services(),
            "loaded_modules":    self.loaded_modules(),
            "suspicious_files":  self.suspicious_files(),
            "suid_binaries":     self.suid_binaries(),
            "recent_files":      self.recently_modified_files(),
            "open_files":        self.open_files_by_process(),
            "env_vars":          self.environment_variables(),
            "ssh_keys":          self.ssh_keys(),
            "auth_log":          self.auth_log_tail(),
            "syslog":            self.syslog_tail(),
            "bash_history":      self.bash_history(),
            "package_audit":     self.installed_packages(),
            "disk_usage":        self.disk_usage(),
            "memory":            self.memory_info(),
            "kernel_params":     self.kernel_params(),
            "iptables":          self.iptables_rules(),
            "hosts_file":        self.hosts_file(),
            "dns_resolv":        self.dns_config(),
            "sudoers":           self.sudoers(),
            "setuid_check":      self.world_writable_dirs(),
            "malware_signatures": self.malware_signatures(),
        }

    def os_info(self) -> dict:
        return {
            "uname":       _run(self.conn, "uname -a"),
            "os_release":  _run(self.conn, "cat /etc/os-release 2>/dev/null || cat /etc/issue"),
            "hostname":    _run(self.conn, "hostname -f"),
            "uptime":      _run(self.conn, "uptime"),
            "date":        _run(self.conn, "date -u"),
            "timezone":    _run(self.conn, "timedatectl 2>/dev/null || cat /etc/timezone"),
        }

    def hardware(self) -> dict:
        return {
            "cpu":    _run(self.conn, "lscpu | grep -E 'Model name|CPU\\(s\\)|Thread|Socket'"),
            "memory": _run(self.conn, "free -h"),
            "disk":   _run(self.conn, "lsblk -o NAME,SIZE,TYPE,MOUNTPOINT"),
            "dmi":    _run(self.conn, "dmidecode -t system 2>/dev/null | head -20"),
        }

    def users(self) -> dict:
        return {
            "passwd":       _run(self.conn, "cat /etc/passwd | grep -v nologin | grep -v false"),
            "shadow_check": _run(self.conn, "awk -F: '($2==\"\" || $2==\"!\"){print $1\" has no password\"}' /etc/shadow 2>/dev/null"),
            "sudoers_list": _run(self.conn, "getent group sudo wheel 2>/dev/null"),
            "uid0_users":   _run(self.conn, "awk -F: '($3==0){print $1}' /etc/passwd"),
            "recent_logins":_run(self.conn, "last -n 20 2>/dev/null"),
            "failed_logins":_run(self.conn, "lastb -n 20 2>/dev/null || grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -20"),
        }

    def logged_in(self) -> str:
        return _run(self.conn, "who -a")

    def processes(self) -> dict:
        return {
            "all":           _run(self.conn, "ps aux --sort=-%cpu | head -60"),
            "tree":          _run(self.conn, "pstree -p 2>/dev/null | head -80"),
            "deleted_exe":   _run(self.conn, "ls -la /proc/*/exe 2>/dev/null | grep deleted"),
            "hidden_procs":  _run(self.conn, "ps aux | awk '{print $1,$2,$11}' | grep -v '^USER'"),
            "high_mem":      _run(self.conn, "ps aux --sort=-%mem | head -20"),
            "cmdlines":      _run(self.conn, "for pid in $(ls /proc | grep '^[0-9]'); do cmdline=$(cat /proc/$pid/cmdline 2>/dev/null | tr '\\0' ' '); [ -n \"$cmdline\" ] && echo \"PID $pid: $cmdline\"; done | head -60"),
        }

    def network(self) -> dict:
        return {
            "interfaces":   _run(self.conn, "ip addr show"),
            "routing":      _run(self.conn, "ip route show"),
            "arp":          _run(self.conn, "arp -n 2>/dev/null || ip neigh"),
            "dns_cache":    _run(self.conn, "systemd-resolve --statistics 2>/dev/null | head -10"),
        }

    def listening_ports(self) -> str:
        return _run(self.conn, "ss -tlnup 2>/dev/null || netstat -tlnup 2>/dev/null")

    def established_connections(self) -> str:
        return _run(self.conn, "ss -tnup state established 2>/dev/null || netstat -tnup 2>/dev/null | grep ESTABLISHED")

    def autostart(self) -> dict:
        return {
            "systemd_enabled": _run(self.conn, "systemctl list-unit-files --state=enabled 2>/dev/null | head -50"),
            "rc_local":        _run(self.conn, "cat /etc/rc.local 2>/dev/null"),
            "init_d":          _run(self.conn, "ls /etc/init.d/ 2>/dev/null"),
            "xdg_autostart":   _run(self.conn, "ls /etc/xdg/autostart/ ~/.config/autostart/ 2>/dev/null"),
        }

    def cron_jobs(self) -> dict:
        return {
            "crontab_root":  _run(self.conn, "crontab -l 2>/dev/null"),
            "cron_d":        _run(self.conn, "ls -la /etc/cron.d/ && cat /etc/cron.d/* 2>/dev/null"),
            "cron_daily":    _run(self.conn, "ls /etc/cron.daily/ /etc/cron.weekly/ /etc/cron.monthly/ 2>/dev/null"),
            "all_users_cron":_run(self.conn, "for u in $(cut -f1 -d: /etc/passwd); do crontab -u $u -l 2>/dev/null && echo \"--- $u ---\"; done"),
            "at_jobs":       _run(self.conn, "atq 2>/dev/null"),
        }

    def services(self) -> dict:
        return {
            "running":  _run(self.conn, "systemctl list-units --type=service --state=running 2>/dev/null | head -40"),
            "failed":   _run(self.conn, "systemctl list-units --type=service --state=failed 2>/dev/null"),
        }

    def loaded_modules(self) -> str:
        return _run(self.conn, "lsmod | head -50")

    def suspicious_files(self) -> dict:
        return {
            "tmp_executables":  _run(self.conn, "find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null"),
            "hidden_files":     _run(self.conn, "find /tmp /var/tmp /home /root -name '.*' -type f 2>/dev/null | head -30"),
            "large_tmp":        _run(self.conn, "find /tmp /var/tmp -size +1M -type f 2>/dev/null"),
            "scripts_in_tmp":   _run(self.conn, "find /tmp /var/tmp -name '*.sh' -o -name '*.py' -o -name '*.pl' 2>/dev/null"),
        }

    def suid_binaries(self) -> str:
        return _run(self.conn, "find / -perm -4000 -type f 2>/dev/null | head -40", timeout=30)

    def recently_modified_files(self) -> dict:
        return {
            "last_24h_system": _run(self.conn, "find /etc /bin /sbin /usr/bin /usr/sbin -newer /tmp -type f 2>/dev/null | head -30", timeout=30),
            "last_24h_home":   _run(self.conn, "find /home /root -newer /tmp -type f 2>/dev/null | head -30", timeout=30),
        }

    def open_files_by_process(self) -> str:
        return _run(self.conn, "lsof -i 2>/dev/null | head -40")

    def environment_variables(self) -> str:
        return _run(self.conn, "env | sort")

    def ssh_keys(self) -> dict:
        return {
            "authorized_keys": _run(self.conn, "find /home /root -name 'authorized_keys' -exec echo '=== {} ===' \\; -exec cat {} \\; 2>/dev/null"),
            "known_hosts":     _run(self.conn, "cat ~/.ssh/known_hosts 2>/dev/null | head -20"),
        }

    def auth_log_tail(self) -> str:
        return _run(self.conn, "tail -100 /var/log/auth.log 2>/dev/null || tail -100 /var/log/secure 2>/dev/null")

    def syslog_tail(self) -> str:
        return _run(self.conn, "tail -100 /var/log/syslog 2>/dev/null || journalctl -n 100 --no-pager 2>/dev/null")

    def bash_history(self) -> dict:
        return {
            "root":    _run(self.conn, "cat /root/.bash_history 2>/dev/null | tail -50"),
            "all_users": _run(self.conn, "for h in /home/*/.bash_history; do echo \"=== $h ===\"; tail -20 $h 2>/dev/null; done"),
        }

    def installed_packages(self) -> dict:
        return {
            "recently_installed": _run(self.conn, "grep 'install' /var/log/dpkg.log 2>/dev/null | tail -30 || rpm -qa --qf '%{INSTALLTIME:date} %{NAME}\n' 2>/dev/null | sort -r | head -30"),
        }

    def disk_usage(self) -> str:
        return _run(self.conn, "df -h")

    def memory_info(self) -> str:
        return _run(self.conn, "cat /proc/meminfo | head -20")

    def kernel_params(self) -> str:
        return _run(self.conn, "sysctl -a 2>/dev/null | grep -E 'net.ipv4.ip_forward|randomize|exec-shield|dmesg_restrict|ptrace'")

    def iptables_rules(self) -> str:
        return _run(self.conn, "iptables -L -n -v 2>/dev/null || nft list ruleset 2>/dev/null | head -40")

    def hosts_file(self) -> str:
        return _run(self.conn, "cat /etc/hosts")

    def dns_config(self) -> str:
        return _run(self.conn, "cat /etc/resolv.conf")

    def sudoers(self) -> str:
        return _run(self.conn, "cat /etc/sudoers 2>/dev/null | grep -v '^#' | grep -v '^$'")

    def world_writable_dirs(self) -> str:
        return _run(self.conn, "find / -xdev -type d -perm -0002 2>/dev/null | grep -v proc | head -20", timeout=30)

    def malware_signatures(self) -> dict:
        return {
            "eicar_named_files": _run(
                self.conn,
                "find /tmp /var/tmp /dev/shm /home /root -type f \\( -iname '*eicar*' -o -iname 'eicar.com*' \\) 2>/dev/null | head -50",
                timeout=30,
            ),
            "eicar_string_hits": _run(
                self.conn,
                "grep -R -I -n -F 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' /tmp /var/tmp /dev/shm /home /root 2>/dev/null | head -50",
                timeout=30,
            ),
        }