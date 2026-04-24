"""
connector.py
────────────
Endpoint connection abstraction layer. Supports:
  - SSH with password authentication
  - SSH with RSA key authentication
  - WinRM (Windows Remote Management) / PowerShell Remoting
  - Local execution (for testing and local analysis)

Each connector provides a unified interface: connect(), run(cmd), close()
"""
from __future__ import annotations

import logging
import subprocess
import warnings
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Result of a command execution."""
    ok: bool
    stdout: str
    stderr: str
    returncode: int


class EndpointConnector(ABC):
    """Abstract base for all endpoint connectors."""

    def __init__(self, config: dict):
        self.config = config
        self.connected = False

    @staticmethod
    def from_config(config: dict) -> EndpointConnector:
        """Factory method to create appropriate connector from config."""
        os_type = config.get("os_type", "linux").lower()
        auth_type = config.get("auth", "password").lower()

        if os_type == "windows":
            if auth_type == "ntlm":
                return WinRMConnector(config)
            else:
                return WinRMConnector(config)
        elif os_type == "local":
            return LocalConnector(config)
        else:  # linux
            if auth_type == "key":
                return SSHKeyConnector(config)
            else:
                return SSHPasswordConnector(config)

    @abstractmethod
    def connect(self) -> None:
        """Establish connection to endpoint."""
        pass

    @abstractmethod
    def run(self, cmd: str, timeout: int = 20) -> CommandResult:
        """Execute command and return result."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Close connection."""
        pass


# ── SSH Password Authentication ─────────────────────────────────────────

class SSHPasswordConnector(EndpointConnector):
    """SSH connector using password authentication."""

    def __init__(self, config: dict):
        super().__init__(config)
        self.client = None
        self._ensure_paramiko()

    def _ensure_paramiko(self):
        """Ensure paramiko is available."""
        try:
            import paramiko
            self.paramiko = paramiko
        except ImportError:
            raise ImportError("paramiko not installed. Install with: pip install paramiko")

    def connect(self) -> None:
        """Establish SSH connection with password."""
        if self.connected:
            return

        host = self.config.get("host")
        port = self.config.get("port", 22)
        username = self.config.get("username", "root")
        password = self.config.get("password")
        timeout = self.config.get("timeout", 10)

        if not host:
            raise ValueError("host is required in config")
        if not password:
            raise ValueError("password is required for SSH password auth")

        try:
            self.client = self.paramiko.SSHClient()
            self.client.set_missing_host_key_policy(self.paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            self.connected = True
            logger.info("SSH (password) connected to %s:%d", host, port)
        except Exception as exc:
            logger.error("SSH connection failed: %s", exc)
            raise

    def run(self, cmd: str, timeout: int = 20) -> CommandResult:
        """Execute command over SSH."""
        if not self.connected or not self.client:
            raise RuntimeError("Not connected")

        try:
            stdin, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            rc = stdout.channel.recv_exit_status()
            return CommandResult(ok=(rc == 0), stdout=out, stderr=err, returncode=rc)
        except Exception as exc:
            logger.error("SSH command failed: %s", exc)
            return CommandResult(ok=False, stdout="", stderr=str(exc), returncode=-1)

    def close(self) -> None:
        """Close SSH connection."""
        if self.client:
            try:
                self.client.close()
                self.connected = False
                logger.info("SSH connection closed")
            except Exception as exc:
                logger.error("Error closing SSH: %s", exc)


# ── SSH Key Authentication ──────────────────────────────────────────────

class SSHKeyConnector(EndpointConnector):
    """SSH connector using RSA key authentication."""

    def __init__(self, config: dict):
        super().__init__(config)
        self.client = None
        self._ensure_paramiko()

    def _ensure_paramiko(self):
        """Ensure paramiko is available."""
        try:
            import paramiko
            self.paramiko = paramiko
        except ImportError:
            raise ImportError("paramiko not installed. Install with: pip install paramiko")

    def connect(self) -> None:
        """Establish SSH connection with RSA key."""
        if self.connected:
            return

        host = self.config.get("host")
        port = self.config.get("port", 22)
        username = self.config.get("username", "root")
        key_path = self.config.get("key_path")
        key_passphrase = self.config.get("key_passphrase", None)
        timeout = self.config.get("timeout", 10)

        if not host:
            raise ValueError("host is required in config")
        if not key_path:
            raise ValueError("key_path is required for SSH key auth")

        try:
            # Load the private key
            try:
                pkey = self.paramiko.RSAKey.from_private_key_file(
                    key_path, password=key_passphrase
                )
            except Exception:
                pkey = self.paramiko.Ed25519Key.from_private_key_file(
                    key_path, password=key_passphrase
                )

            self.client = self.paramiko.SSHClient()
            self.client.set_missing_host_key_policy(self.paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=host,
                port=port,
                username=username,
                pkey=pkey,
                timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            self.connected = True
            logger.info("SSH (key) connected to %s:%d", host, port)
        except Exception as exc:
            logger.error("SSH key connection failed: %s", exc)
            raise

    def run(self, cmd: str, timeout: int = 20) -> CommandResult:
        """Execute command over SSH."""
        if not self.connected or not self.client:
            raise RuntimeError("Not connected")

        try:
            stdin, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            rc = stdout.channel.recv_exit_status()
            return CommandResult(ok=(rc == 0), stdout=out, stderr=err, returncode=rc)
        except Exception as exc:
            logger.error("SSH command failed: %s", exc)
            return CommandResult(ok=False, stdout="", stderr=str(exc), returncode=-1)

    def close(self) -> None:
        """Close SSH connection."""
        if self.client:
            try:
                self.client.close()
                self.connected = False
                logger.info("SSH connection closed")
            except Exception as exc:
                logger.error("Error closing SSH: %s", exc)


# ── WinRM / PowerShell Remoting ─────────────────────────────────────────

class WinRMConnector(EndpointConnector):
    """WinRM connector for Windows endpoints via PowerShell Remoting."""

    def __init__(self, config: dict):
        super().__init__(config)
        self.ps_session = None
        self._ensure_pywinrm()

    def _ensure_pywinrm(self):
        """Ensure pywinrm is available."""
        try:
            from winrm.protocol import Protocol
            self.Protocol = Protocol
        except ImportError:
            raise ImportError(
                "pywinrm not installed. Install with: "
                "pip install 'pywinrm[credssp]' or pip install pywinrm"
            )

    def connect(self) -> None:
        """Establish WinRM connection."""
        if self.connected:
            return

        host = self.config.get("host")
        port = self.config.get("port", 5985)
        username = self.config.get("username")
        password = self.config.get("password")
        timeout = self.config.get("timeout", 20)
        use_ssl = self.config.get("use_ssl", False)

        if not host:
            raise ValueError("host is required in config")

        try:
            protocol = f"https" if use_ssl else "http"
            endpoint = f"{protocol}://{host}:{port}/wsman"

            self.ps_session = self.Protocol(
                endpoint=endpoint,
                transport="ntlm" if username and password else "plaintext",
                username=username,
                password=password,
                server_cert_validation="ignore" if use_ssl else None,
            )

            # Test connection with a simple command
            shell_id = self.ps_session.open_shell()
            command_id = self.ps_session.run_command(shell_id, "whoami")
            self.ps_session.cleanup_command(shell_id, command_id)
            self.ps_session.close_shell(shell_id)

            self.connected = True
            logger.info("WinRM connected to %s:%d", host, port)
        except Exception as exc:
            logger.error("WinRM connection failed: %s", exc)
            self.ps_session = None
            raise

    def run(self, cmd: str, timeout: int = 20) -> CommandResult:
        """Execute PowerShell command over WinRM."""
        if not self.connected or not self.ps_session:
            raise RuntimeError("Not connected")

        try:
            shell_id = self.ps_session.open_shell()
            command_id = self.ps_session.run_command(shell_id, f"powershell -Command \"{cmd}\"")

            stdout = ""
            stderr = ""
            while True:
                try:
                    stdout += self.ps_session.get_command_output(shell_id, command_id)
                    break
                except Exception:
                    continue

            self.ps_session.cleanup_command(shell_id, command_id)
            self.ps_session.close_shell(shell_id)

            return CommandResult(ok=True, stdout=stdout, stderr=stderr, returncode=0)
        except Exception as exc:
            logger.error("WinRM command failed: %s", exc)
            return CommandResult(ok=False, stdout="", stderr=str(exc), returncode=-1)

    def close(self) -> None:
        """Close WinRM connection."""
        self.ps_session = None
        self.connected = False
        logger.info("WinRM connection closed")


# ── Local Execution (for testing) ───────────────────────────────────────

class LocalConnector(EndpointConnector):
    """Local connector for testing or analyzing local machine."""

    def __init__(self, config: dict):
        super().__init__(config)

    def connect(self) -> None:
        """Local connector is always 'connected'."""
        self.connected = True
        logger.info("Local connector ready")

    def run(self, cmd: str, timeout: int = 20) -> CommandResult:
        """Execute command locally via subprocess."""
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return CommandResult(
                ok=(result.returncode == 0),
                stdout=result.stdout,
                stderr=result.stderr,
                returncode=result.returncode,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                ok=False,
                stdout="",
                stderr=f"Command timed out after {timeout}s",
                returncode=-1,
            )
        except Exception as exc:
            logger.error("Local command execution failed: %s", exc)
            return CommandResult(ok=False, stdout="", stderr=str(exc), returncode=-1)

    def close(self) -> None:
        """Local connector has nothing to close."""
        self.connected = False
        logger.info("Local connector closed")
