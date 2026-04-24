"""
windows_collector.py
────────────────────
Collects deep forensic telemetry from a Windows endpoint over WinRM.
All commands are PowerShell.
"""
from __future__ import annotations
import logging
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from endpoint_agent.connector import EndpointConnector

logger = logging.getLogger(__name__)


def _run(conn, ps_cmd: str, timeout: int = 25) -> str:
    r = conn.run(ps_cmd, timeout=timeout)
    return r.stdout.strip() if r.ok else f"[ERROR: {r.stderr[:200]}]"


class WindowsCollector:
    def __init__(self, conn: "EndpointConnector"):
        self.conn = conn

    def collect_all(self) -> dict:
        logger.info("Starting Windows deep collection")
        return {
            "os_info":           self.os_info(),
            "hardware":          self.hardware(),
            "users":             self.users(),
            "logged_in":         self.logged_in(),
            "processes":         self.processes(),
            "services":          self.services(),
            "network":           self.network(),
            "listening_ports":   self.listening_ports(),
            "established_conns": self.established_connections(),
            "autostart":         self.autostart(),
            "scheduled_tasks":   self.scheduled_tasks(),
            "registry_run_keys": self.registry_run_keys(),
            "installed_software":self.installed_software(),
            "recent_files":      self.recently_modified_files(),
            "suspicious_files":  self.suspicious_files(),
            "event_logs":        self.event_logs(),
            "security_log":      self.security_log(),
            "powershell_log":    self.powershell_log(),
            "shares":            self.shares(),
            "firewall":          self.firewall_rules(),
            "env_vars":          self.environment_variables(),
            "drivers":           self.drivers(),
            "patches":           self.hotfixes(),
            "amsi_providers":    self.amsi_providers(),
            "lsa_providers":     self.lsa_providers(),
            "defender_status":   self.defender_status(),
            "wmi_subscriptions": self.wmi_subscriptions(),
            "named_pipes":       self.named_pipes(),
            "dns_cache":         self.dns_cache(),
        }

    def os_info(self) -> dict:
        return {
            "version":    _run(self.conn, "Get-ComputerInfo | Select-Object OsName,OsVersion,OsBuildNumber,CsName,TimeZone | ConvertTo-Json"),
            "uptime":     _run(self.conn, "(Get-Date) - (gcim Win32_OperatingSystem).LastBootUpTime | Select-Object Days,Hours,Minutes | ConvertTo-Json"),
            "hostname":   _run(self.conn, "$env:COMPUTERNAME"),
            "domain":     _run(self.conn, "(Get-WmiObject Win32_ComputerSystem).Domain"),
        }

    def hardware(self) -> dict:
        return {
            "cpu":    _run(self.conn, "Get-WmiObject Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors | ConvertTo-Json"),
            "memory": _run(self.conn, "[math]::Round((Get-WmiObject Win32_ComputerSystem).TotalPhysicalMemory/1GB,2)"),
            "disk":   _run(self.conn, "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free | ConvertTo-Json"),
        }

    def users(self) -> dict:
        return {
            "local_users":      _run(self.conn, "Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordNeverExpires | ConvertTo-Json"),
            "local_admins":     _run(self.conn, "Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectClass | ConvertTo-Json"),
            "recent_logins":    _run(self.conn, "Get-EventLog -LogName Security -InstanceId 4624 -Newest 20 2>$null | Select-Object TimeGenerated,Message | ConvertTo-Json"),
            "failed_logins":    _run(self.conn, "Get-EventLog -LogName Security -InstanceId 4625 -Newest 20 2>$null | Select-Object TimeGenerated,Message | ConvertTo-Json"),
            "password_changes": _run(self.conn, "Get-EventLog -LogName Security -InstanceId 4723,4724 -Newest 10 2>$null | Select-Object TimeGenerated,Message | ConvertTo-Json"),
        }

    def logged_in(self) -> str:
        return _run(self.conn, "query user 2>$null")

    def processes(self) -> dict:
        return {
            "all": _run(self.conn, "Get-Process | Select-Object Id,Name,CPU,WorkingSet,Path,StartTime | Sort-Object CPU -Descending | ConvertTo-Json | Select-Object -First 5000"),
            "with_owners": _run(self.conn, "Get-WmiObject Win32_Process | Select-Object ProcessId,Name,CommandLine,ExecutablePath | ForEach-Object { $owner = $_.GetOwner(); $_ | Add-Member -NotePropertyName Owner -NotePropertyValue \"$($owner.Domain)\\$($owner.User)\"; $_ } | Select-Object ProcessId,Name,Owner,CommandLine | ConvertTo-Json"),
            "unsigned_exes": _run(self.conn, "Get-Process | Where-Object {$_.Path} | ForEach-Object { $sig = Get-AuthenticodeSignature $_.Path 2>$null; if($sig.Status -ne 'Valid'){[pscustomobject]@{Name=$_.Name;Path=$_.Path;Status=$sig.Status}} } | ConvertTo-Json"),
            "suspicious_paths": _run(self.conn, "Get-Process | Where-Object {$_.Path -match 'Temp|AppData|Public|Downloads'} | Select-Object Id,Name,Path | ConvertTo-Json"),
        }

    def services(self) -> dict:
        return {
            "running":  _run(self.conn, "Get-Service | Where-Object Status -eq Running | Select-Object Name,DisplayName,StartType | ConvertTo-Json"),
            "all":      _run(self.conn, "Get-WmiObject Win32_Service | Select-Object Name,State,StartMode,PathName,StartName | ConvertTo-Json"),
            "unsigned": _run(self.conn, "Get-WmiObject Win32_Service | Where-Object {$_.PathName} | ForEach-Object { $p = $_.PathName -replace '\"','' -replace ' .*',''; $sig = Get-AuthenticodeSignature $p 2>$null; if($sig -and $sig.Status -ne 'Valid'){$_} } | Select-Object Name,PathName | ConvertTo-Json"),
        }

    def network(self) -> dict:
        return {
            "adapters":    _run(self.conn, "Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,PrefixLength | ConvertTo-Json"),
            "routes":      _run(self.conn, "Get-NetRoute | Select-Object DestinationPrefix,NextHop,InterfaceAlias | ConvertTo-Json"),
            "arp":         _run(self.conn, "Get-NetNeighbor | Select-Object IPAddress,LinkLayerAddress,State | ConvertTo-Json"),
            "proxy":       _run(self.conn, "Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' | Select-Object ProxyEnable,ProxyServer | ConvertTo-Json"),
        }

    def listening_ports(self) -> str:
        return _run(self.conn, "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess 2>$null).Name}} | Sort-Object LocalPort | ConvertTo-Json")

    def established_connections(self) -> str:
        return _run(self.conn, "Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,@{n='Process';e={(Get-Process -Id $_.OwningProcess 2>$null).Name}} | ConvertTo-Json")

    def autostart(self) -> dict:
        return {
            "hklm_run":     _run(self.conn, "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' | ConvertTo-Json"),
            "hkcu_run":     _run(self.conn, "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' | ConvertTo-Json"),
            "hklm_run32":   _run(self.conn, "Get-ItemProperty 'HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run' 2>$null | ConvertTo-Json"),
            "startup_dirs": _run(self.conn, "Get-ChildItem '$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup' 2>$null | Select-Object Name,FullName | ConvertTo-Json"),
        }

    def scheduled_tasks(self) -> str:
        return _run(self.conn, "Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskName,TaskPath,State,@{n='Actions';e={($_.Actions | ForEach-Object {$_.Execute + ' ' + $_.Arguments}) -join '; '}} | ConvertTo-Json")

    def registry_run_keys(self) -> str:
        return _run(self.conn, """
$keys = @(
    'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
    'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\BootExecute',
    'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options'
)
$keys | ForEach-Object { Write-Output "=== $_ ==="; Get-ItemProperty $_ 2>$null }
""")

    def installed_software(self) -> str:
        return _run(self.conn, "Get-WmiObject Win32_Product | Select-Object Name,Version,InstallDate | Sort-Object InstallDate -Descending | ConvertTo-Json")

    def recently_modified_files(self) -> dict:
        return {
            "system32_24h": _run(self.conn, "Get-ChildItem C:\\Windows\\System32 -File | Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-1)} | Select-Object Name,LastWriteTime,Length | ConvertTo-Json"),
            "temp_files":   _run(self.conn, "Get-ChildItem $env:TEMP,$env:WINDIR\\Temp -Recurse -File -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-1)} | Select-Object FullName,LastWriteTime,Length | ConvertTo-Json"),
        }

    def suspicious_files(self) -> dict:
        return {
            "temp_executables": _run(self.conn, "Get-ChildItem $env:TEMP,$env:WINDIR\\Temp -Recurse -Include *.exe,*.dll,*.ps1,*.bat,*.vbs,*.hta -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime | ConvertTo-Json"),
            "appdata_exes":     _run(self.conn, "Get-ChildItem $env:APPDATA -Recurse -Include *.exe,*.dll -ErrorAction SilentlyContinue | Select-Object FullName,Length | ConvertTo-Json"),
            "double_extension": _run(self.conn, "Get-ChildItem C:\\Users -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '\\.(pdf|docx|xlsx|jpg)\\.(exe|bat|vbs|ps1)$'} | Select-Object FullName | ConvertTo-Json"),
        }

    def event_logs(self) -> dict:
        return {
            "system_errors":   _run(self.conn, "Get-EventLog -LogName System -EntryType Error -Newest 30 2>$null | Select-Object TimeGenerated,Source,EventID,Message | ConvertTo-Json"),
            "application_err": _run(self.conn, "Get-EventLog -LogName Application -EntryType Error -Newest 20 2>$null | Select-Object TimeGenerated,Source,EventID,Message | ConvertTo-Json"),
        }

    def security_log(self) -> str:
        return _run(self.conn, "Get-WinEvent -LogName Security -MaxEvents 50 2>$null | Select-Object TimeCreated,Id,Message | ConvertTo-Json")

    def powershell_log(self) -> str:
        return _run(self.conn, "Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 30 2>$null | Select-Object TimeCreated,Id,Message | ConvertTo-Json")

    def shares(self) -> str:
        return _run(self.conn, "Get-SmbShare | Select-Object Name,Path,Description | ConvertTo-Json")

    def firewall_rules(self) -> str:
        return _run(self.conn, "Get-NetFirewallRule | Where-Object Enabled -eq True | Where-Object Direction -eq Inbound | Select-Object Name,Action,Protocol,LocalPort | ConvertTo-Json")

    def environment_variables(self) -> str:
        return _run(self.conn, "Get-ChildItem Env: | Select-Object Name,Value | ConvertTo-Json")

    def drivers(self) -> str:
        return _run(self.conn, "Get-WmiObject Win32_SystemDriver | Where-Object State -eq Running | Select-Object Name,PathName,StartMode | ConvertTo-Json")

    def hotfixes(self) -> str:
        return _run(self.conn, "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | ConvertTo-Json")

    def amsi_providers(self) -> str:
        return _run(self.conn, "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\AMSI\\Providers' 2>$null | ConvertTo-Json")

    def lsa_providers(self) -> str:
        return _run(self.conn, "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select-Object 'Authentication Packages','Security Packages','Notification Packages' | ConvertTo-Json")

    def defender_status(self) -> str:
        return _run(self.conn, "Get-MpComputerStatus 2>$null | Select-Object AMServiceEnabled,AntispywareEnabled,RealTimeProtectionEnabled,AMEngineVersion,AntivirusSignatureLastUpdated | ConvertTo-Json")

    def wmi_subscriptions(self) -> str:
        return _run(self.conn, "Get-WMIObject -Namespace root\\subscription -Class __EventFilter 2>$null; Get-WMIObject -Namespace root\\subscription -Class __EventConsumer 2>$null | Select-Object Name,CommandLineTemplate,ScriptText | ConvertTo-Json")

    def named_pipes(self) -> str:
        return _run(self.conn, "[System.IO.Directory]::GetFiles('\\\\.\\pipe\\') | Select-Object -First 30")

    def dns_cache(self) -> str:
        return _run(self.conn, "Get-DnsClientCache | Select-Object Entry,Data,TimeToLive | ConvertTo-Json")