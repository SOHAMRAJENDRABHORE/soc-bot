"""
backend/logging_config.py
─────────────────────────
Centralized logging configuration for production readiness.
Supports JSON logging for log aggregation systems.
"""
import logging
import os
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler

try:
    import pythonjsonlogger.jsonlogger as jsonlogger
except ImportError:
    # Fallback if pythonjsonlogger not available
    jsonlogger = None


def configure_logging():
    """Configure application-wide logging with JSON output support."""
    log_level = os.getenv("LOG_LEVEL", "INFO").upper()
    log_format = os.getenv("LOG_FORMAT", "json").lower()
    log_dir = os.getenv("LOG_DIR", "./logs")

    # Ensure log directory exists
    os.makedirs(log_dir, exist_ok=True)

    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level))

    # Remove existing handlers
    root_logger.handlers.clear()

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, log_level))

    if log_format == "json" and jsonlogger:
        # JSON formatter for console
        formatter = jsonlogger.JsonFormatter(
            "%(timestamp)s %(level)s %(name)s %(message)s"
        )
        console_handler.setFormatter(formatter)
    else:
        # Standard formatter for console
        formatter = logging.Formatter(
            "%(asctime)s | %(name)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        console_handler.setFormatter(formatter)

    root_logger.addHandler(console_handler)

    # File handler with rotation
    log_file = os.path.join(log_dir, "analysis_bot.log")
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=10,
    )
    file_handler.setLevel(getattr(logging, log_level))

    if log_format == "json" and jsonlogger:
        # JSON formatter for file
        file_formatter = jsonlogger.JsonFormatter(
            "%(timestamp)s %(level)s %(name)s %(message)s %(filename)s %(lineno)d"
        )
    else:
        # Standard formatter for file
        file_formatter = logging.Formatter(
            "%(asctime)s | %(name)s | %(levelname)s | %(filename)s:%(lineno)d | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    file_handler.setFormatter(file_formatter)
    root_logger.addHandler(file_handler)

    # Separate error log file
    error_log_file = os.path.join(log_dir, "analysis_bot_errors.log")
    error_handler = RotatingFileHandler(
        error_log_file,
        maxBytes=5 * 1024 * 1024,  # 5 MB
        backupCount=5,
    )
    error_handler.setLevel(logging.ERROR)

    if log_format == "json" and jsonlogger:
        error_formatter = jsonlogger.JsonFormatter(
            "%(timestamp)s %(level)s %(name)s %(message)s %(filename)s %(lineno)d %(exc_info)s"
        )
    else:
        error_formatter = logging.Formatter(
            "%(asctime)s | %(name)s | %(levelname)s | %(filename)s:%(lineno)d | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    error_handler.setFormatter(error_formatter)
    root_logger.addHandler(error_handler)

    # Reduce noise from libraries
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("aiohttp").setLevel(logging.WARNING)

    root_logger.info(f"Logging configured — level: {log_level}, format: {log_format}")


class ScanLogger:
    """Context manager for logging individual scans."""

    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        self.logger = logging.getLogger(f"scan:{scan_id}")
        self.log_file = os.path.join(
            os.getenv("LOG_DIR", "./logs"), f"scan_{scan_id}.log"
        )

    def __enter__(self):
        """Create scan-specific log file."""
        handler = logging.FileHandler(self.log_file)
        handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.DEBUG)
        self.logger.info("═" * 60)
        self.logger.info(f"Scan started: {self.scan_id}")
        self.logger.info("═" * 60)
        return self.logger

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Close scan log file."""
        if exc_type:
            self.logger.error(f"Scan failed: {exc_val}", exc_info=True)
        else:
            self.logger.info(f"Scan completed: {self.scan_id}")
        self.logger.info("═" * 60)

        # Remove handler to close file
        for handler in self.logger.handlers:
            handler.close()
            self.logger.removeHandler(handler)
