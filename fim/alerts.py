"""
Alert Notification Channels and Manager for FIM (stdlib-only).
Supports Console, Log File, Slack, Telegram, Email (SMTP), Webhook, and Syslog.
"""

import datetime
import json
import logging
import smtplib
import socket
import time
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, Optional

from .baseline import ConfigManager
from .checker import Severity
from .ledger import DatabaseManager


def _time_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> bool:
    try:
        data = json.dumps(payload).encode("utf-8")
        h = headers or {"Content-Type": "application/json"}
        req = urllib.request.Request(url, data=data, headers=h)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status in (200, 201, 202, 204)
    except Exception:
        return False


class ConsoleAlertChannel:
    def send(self, alert_data: Dict[str, Any]) -> bool:
        sev = alert_data.get("severity", "INFO")
        path = alert_data.get("path", "")
        desc = alert_data.get("description", "")
        color = (
            "\033[91m"
            if sev in ("CRITICAL", "HIGH")
            else ("\033[93m" if sev == "MEDIUM" else "\033[96m")
        )
        reset = "\033[0m"
        print(f"\n{color}[!] FIM ALERT [{sev}] {path}{reset}\n    {desc}", flush=True)
        return True


class LogFileAlertChannel:
    def __init__(self, logger_instance: Optional[logging.Logger] = None):
        self.logger = logger_instance or logging.getLogger("fim.alerts")

    def send(self, alert_data: Dict[str, Any]) -> bool:
        sev = alert_data.get("severity", "INFO")
        msg = f"[FIM ALERT {sev}] {alert_data.get('path')}: {alert_data.get('description')}"
        if sev in ("CRITICAL", "HIGH"):
            self.logger.error(msg)
        elif sev == "MEDIUM":
            self.logger.warning(msg)
        else:
            self.logger.info(msg)
        return True


class SlackAlertChannel:
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    def send(self, alert_data: Dict[str, Any]) -> bool:
        if not self.webhook_url:
            return False
        sev = alert_data.get("severity", "INFO")
        color = (
            "#FF0000"
            if sev in ("CRITICAL", "HIGH")
            else ("#FFA500" if sev == "MEDIUM" else "#36A64F")
        )
        payload = {
            "attachments": [
                {
                    "color": color,
                    "title": f"FIM Alert: {sev} - {alert_data.get('change_type', 'CHANGE')}",
                    "fields": [
                        {
                            "title": "File Path",
                            "value": f"`{alert_data.get('path')}`",
                            "short": False,
                        },
                        {
                            "title": "Details",
                            "value": alert_data.get("description", ""),
                            "short": False,
                        },
                        {
                            "title": "MITRE ATT&CK",
                            "value": alert_data.get("attack_id", "N/A"),
                            "short": True,
                        },
                        {
                            "title": "New Hash",
                            "value": (
                                f"`{alert_data.get('new_hash', 'N/A')[:16]}...`"
                                if alert_data.get("new_hash")
                                else "N/A"
                            ),
                            "short": True,
                        },
                    ],
                }
            ]
        }
        return _post_json(self.webhook_url, payload)


class TelegramAlertChannel:
    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id

    def send(self, alert_data: Dict[str, Any]) -> bool:
        if not self.bot_token or not self.chat_id:
            return False
        sev = alert_data.get("severity", "INFO")
        text = (
            f"*FIM Alert [{sev}]*\n"
            f"*Path:* `{alert_data.get('path')}`\n"
            f"*Change:* {alert_data.get('change_type')}\n"
            f"*Details:* {alert_data.get('description')}\n"
            f"*MITRE:* {alert_data.get('attack_id', 'None')}"
        )
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {"chat_id": self.chat_id, "text": text, "parse_mode": "Markdown"}
        return _post_json(url, payload)


class WebhookAlertChannel:
    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None):
        self.url = url
        self.headers = headers or {"Content-Type": "application/json"}

    def send(self, alert_data: Dict[str, Any]) -> bool:
        if not self.url:
            return False
        return _post_json(self.url, alert_data, self.headers)


class EmailAlertChannel:
    def __init__(self, config: Dict[str, Any]):
        self.cfg = config

    def send(self, alert_data: Dict[str, Any]) -> bool:
        if not self.cfg.get("sender") or not self.cfg.get("recipient"):
            return False
        try:
            msg = MIMEMultipart("alternative")
            sev = alert_data.get("severity", "INFO")
            msg["Subject"] = f"[FIM ALERT {sev}] File Integrity Change on {alert_data.get('path')}"
            msg["From"] = self.cfg.get("sender")
            msg["To"] = self.cfg.get("recipient")

            body = (
                f"Security Alert from File Integrity Monitor\n\n"
                f"Severity    : {sev}\n"
                f"Path        : {alert_data.get('path')}\n"
                f"Change Type : {alert_data.get('change_type')}\n"
                f"Description : {alert_data.get('description')}\n"
                f"MITRE ID    : {alert_data.get('attack_id')}\n"
                f"New Hash    : {alert_data.get('new_hash')}\n"
            )
            msg.attach(MIMEText(body, "plain"))

            host = self.cfg.get("smtp_host", "localhost")
            port = int(self.cfg.get("smtp_port", 587))
            with smtplib.SMTP(host, port, timeout=10) as server:
                if self.cfg.get("use_tls", True):
                    server.starttls()
                if self.cfg.get("username") and self.cfg.get("password"):
                    server.login(self.cfg["username"], self.cfg["password"])
                server.sendmail(self.cfg["sender"], [self.cfg["recipient"]], msg.as_string())
            return True
        except Exception:
            return False


class SyslogAlertChannel:
    def __init__(self, host: str = "127.0.0.1", port: int = 514, protocol: str = "udp"):
        self.host = host
        self.port = port
        self.protocol = protocol.lower()

    def send(self, alert_data: Dict[str, Any]) -> bool:
        try:
            msg = f"<14>1 {_time_iso()} FIM - - - {json.dumps(alert_data)}"
            data = msg.encode("utf-8")
            if self.protocol == "tcp":
                with socket.create_connection((self.host, self.port), timeout=5) as s:
                    s.sendall(data)
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(data, (self.host, self.port))
            return True
        except Exception:
            return False


class AlertManager:
    """Manages alert routing, severity filtering, and cooldown de-duplication."""

    def __init__(
        self, config: Optional[ConfigManager] = None, db: Optional[DatabaseManager] = None
    ):
        self.config = config or ConfigManager()
        self.db = db or DatabaseManager(self.config.db_path)
        self.min_sev = self.config.get("alerts.min_severity", "MEDIUM")
        self.cooldown_seconds = float(self.config.get("alerts.cooldown_seconds", 60.0))
        self.last_sent: Dict[str, float] = {}
        self._init_channels()

    def _init_channels(self) -> None:
        self.channels: Dict[str, Any] = {}
        ch_cfg = self.config.get("alerts.channels", {})

        if ch_cfg.get("console", {}).get("enabled", True):
            self.channels["console"] = ConsoleAlertChannel()
        if ch_cfg.get("log_file", {}).get("enabled", True):
            self.channels["log_file"] = LogFileAlertChannel()

        slack_cfg = ch_cfg.get("slack", {})
        if slack_cfg.get("enabled") and slack_cfg.get("webhook_url"):
            self.channels["slack"] = SlackAlertChannel(slack_cfg["webhook_url"])

        tg_cfg = ch_cfg.get("telegram", {})
        if tg_cfg.get("enabled") and tg_cfg.get("bot_token") and tg_cfg.get("chat_id"):
            self.channels["telegram"] = TelegramAlertChannel(tg_cfg["bot_token"], tg_cfg["chat_id"])

        email_cfg = ch_cfg.get("email", {})
        if email_cfg.get("enabled"):
            self.channels["email"] = EmailAlertChannel(email_cfg)

        hook_cfg = ch_cfg.get("webhook", {})
        if hook_cfg.get("enabled") and hook_cfg.get("url"):
            self.channels["webhook"] = WebhookAlertChannel(hook_cfg["url"], hook_cfg.get("headers"))

        syslog_cfg = ch_cfg.get("syslog", {})
        if syslog_cfg.get("enabled"):
            self.channels["syslog"] = SyslogAlertChannel(
                syslog_cfg.get("host", "127.0.0.1"),
                int(syslog_cfg.get("port", 514)),
                syslog_cfg.get("protocol", "udp"),
            )

    def dispatch(
        self, finding_data: Dict[str, Any], finding_id: Optional[int] = None
    ) -> Dict[str, bool]:
        sev_str = finding_data.get("severity", "INFO")
        if Severity.rank(sev_str) < Severity.rank(self.min_sev):
            return {}

        path = finding_data.get("path", "")
        now = time.time()
        cooldown_key = f"{path}:{finding_data.get('change_type')}"
        if cooldown_key in self.last_sent and (now - self.last_sent[cooldown_key]) < self.cooldown_seconds:
            return {}

        self.last_sent[cooldown_key] = now
        results: Dict[str, bool] = {}
        for ch_name, channel in self.channels.items():
            try:
                results[ch_name] = channel.send(finding_data)
            except Exception:
                results[ch_name] = False
        return results
