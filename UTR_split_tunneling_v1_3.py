from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import socket
import sys
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Callable, Iterable

import keyring
import paramiko


APP_TITLE = "UTR split tunneling"
APP_VERSION = "1.3.0"
DEFAULT_USERNAME = "ui"
SSH_PORT = 22
CONNECT_TIMEOUT_SECONDS = 7
COMMAND_TIMEOUT_SECONDS = 20
KEYRING_SERVICE = "UTR split tunneling"
CUSTOM_CHAIN = "UTR_SPLIT"

DEFAULT_NETWORKS = [
    "192.168.2.0/24",
    "192.168.3.0/24",
    "192.168.4.0/24",
    "192.168.7.0/24",
    "44.0.0.0/8",
]


def get_config_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        if base:
            return Path(base) / "UTR_split_tunneling"
    return Path.home() / ".utr_split_tunneling"


CONFIG_DIR = get_config_dir()
CONFIG_FILE = CONFIG_DIR / "config.json"
LOG_DIR = CONFIG_DIR / "logs"
BACKUP_DIR = CONFIG_DIR / "backups"


def resource_path(relative_name: str) -> Path:
    """
    Return a resource path that works both from Python source and from a
    PyInstaller --onefile executable.
    """
    base_path = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_path / relative_name


@dataclass
class CommandResult:
    command: str
    stdout: str
    stderr: str
    exit_status: int


@dataclass
class VerificationItem:
    passed: bool
    description: str
    details: str = ""


@dataclass
class DeviceSnapshot:
    hostname: str = ""
    firmware: str = ""
    kernel: str = ""
    wg_interface: str = ""
    wg_endpoint: str = ""
    wg_client_ip: str = ""
    wg_state: str = ""
    wan_interface: str = ""
    wan_gateway: str = ""
    wan_source_ip: str = ""
    server_fingerprint: str = ""


class UTRSSH:
    def __init__(self, logger: Callable[[str], None]) -> None:
        self._logger = logger
        self._client: paramiko.SSHClient | None = None
        self.server_fingerprint = ""

    def connect(
        self,
        host: str,
        username: str,
        password: str,
        expected_fingerprint: str = "",
    ) -> None:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._logger(f"Connecting to {username}@{host}:{SSH_PORT} ...")

        client.connect(
            hostname=host,
            port=SSH_PORT,
            username=username,
            password=password,
            timeout=CONNECT_TIMEOUT_SECONDS,
            banner_timeout=CONNECT_TIMEOUT_SECONDS,
            auth_timeout=CONNECT_TIMEOUT_SECONDS,
            look_for_keys=False,
            allow_agent=False,
        )

        transport = client.get_transport()
        if transport is None:
            client.close()
            raise RuntimeError("SSH transport was not created.")

        server_key = transport.get_remote_server_key()
        fingerprint = ":".join(
            f"{byte:02x}" for byte in server_key.get_fingerprint()
        )
        self.server_fingerprint = f"{server_key.get_name()} {fingerprint}"

        if expected_fingerprint and expected_fingerprint != self.server_fingerprint:
            client.close()
            raise RuntimeError(
                "The SSH server fingerprint has changed.\n\n"
                f"Saved:   {expected_fingerprint}\n"
                f"Current: {self.server_fingerprint}\n\n"
                "Do not continue until you have confirmed that this is the same UTR."
            )

        self._client = client
        self._logger(f"SSH connected. Server key: {self.server_fingerprint}")

    def run(self, command: str, check: bool = True) -> CommandResult:
        if self._client is None:
            raise RuntimeError("SSH is not connected.")

        self._logger(f"\n$ {command}")
        stdin, stdout, stderr = self._client.exec_command(
            command,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        stdin.close()

        out_text = stdout.read().decode("utf-8", errors="replace")
        err_text = stderr.read().decode("utf-8", errors="replace")
        exit_status = stdout.channel.recv_exit_status()

        if out_text:
            self._logger(out_text.rstrip())
        if err_text:
            self._logger("[stderr]\n" + err_text.rstrip())
        self._logger(f"[exit status: {exit_status}]")

        result = CommandResult(command, out_text, err_text, exit_status)
        if check and exit_status != 0:
            detail = err_text.strip() or out_text.strip() or "No error text returned."
            raise RuntimeError(
                f"Remote command failed with exit status {exit_status}:\n"
                f"{command}\n\n{detail}"
            )
        return result

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
            self._logger("SSH connection closed.")


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def parse_networks(raw_text: str) -> list[str]:
    normalized = raw_text.replace(",", "\n").replace(";", "\n")
    entries = [entry.strip() for entry in normalized.splitlines() if entry.strip()]
    if not entries:
        raise ValueError("Enter at least one IPv4 network in CIDR notation.")

    networks: list[ipaddress.IPv4Network] = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise ValueError(f"Invalid network '{entry}': {exc}") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError(f"IPv6 is not supported: {entry}")
        networks.append(network)

    return [str(network) for network in ipaddress.collapse_addresses(networks)]


def validate_ipv4(value: str, field_name: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError(f"Enter the {field_name}.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"The {field_name} must be a valid IPv4 address.") from exc
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"The {field_name} must be an IPv4 address.")
    return str(address)


def probe_ssh_port(host: str) -> bool:
    try:
        with socket.create_connection((host, SSH_PORT), timeout=CONNECT_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


def load_json_config() -> dict:
    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return {}


def save_json_config(data: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    temporary = CONFIG_FILE.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    temporary.replace(CONFIG_FILE)


def credential_name(host: str, username: str) -> str:
    return f"{username}@{host}:{SSH_PORT}"


def parse_default_route(route_text: str) -> tuple[str, str, str]:
    interface = ""
    gateway = ""
    source_ip = ""
    dev_match = re.search(r"\bdev\s+(\S+)", route_text)
    via_match = re.search(r"\bvia\s+(\S+)", route_text)
    src_match = re.search(r"\bsrc\s+(\S+)", route_text)
    if dev_match:
        interface = dev_match.group(1)
    if via_match:
        gateway = via_match.group(1)
    if src_match:
        source_ip = src_match.group(1)
    return interface, gateway, source_ip


def describe_wan(interface: str) -> str:
    if interface == "usb0":
        return "USB tethering (usb0)"
    if interface == "eth0":
        return "Ethernet WAN (eth0)"
    if interface.startswith("ath"):
        return f"Wi-Fi WAN ({interface})"
    return interface or "Unknown"


class UTRSplitTunnelingApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_TITLE} {APP_VERSION}")
        self._set_window_icon()
        self.geometry("920x760")
        self.minsize(800, 680)

        self._raw_log: list[str] = []
        self._ui_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._busy = False
        self._saved_config = load_json_config()
        self._raw_windows: list[scrolledtext.ScrolledText] = []

        self.host_var = tk.StringVar(value=str(self._saved_config.get("host", "192.168.40.1")))
        self.username_var = tk.StringVar(value=str(self._saved_config.get("username", DEFAULT_USERNAME)))
        self.password_var = tk.StringVar()
        self.remember_settings_var = tk.BooleanVar(value=bool(self._saved_config.get("remember_settings", True)))
        self.store_password_var = tk.BooleanVar(value=bool(self._saved_config.get("store_password", False)))
        self.auto_save_logs_var = tk.BooleanVar(value=bool(self._saved_config.get("auto_save_logs", True)))
        self.show_password_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready")
        self.device_var = tk.StringVar(value="Not connected")
        self.wan_var = tk.StringVar(value="Unknown")
        self.vpn_var = tk.StringVar(value="Unknown")
        self.fingerprint_var = tk.StringVar(value=str(self._saved_config.get("server_fingerprint", "Not saved")))

        self._build_ui()
        self._load_networks()
        self._load_saved_password()
        self.after(100, self._process_ui_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _set_window_icon(self) -> None:
        """Set the title-bar and taskbar icon on Windows."""
        icon_file = resource_path("favicon.ico")
        try:
            if icon_file.exists():
                self.iconbitmap(default=str(icon_file))
            else:
                self._append_log(f"Window icon not found: {icon_file}")
        except tk.TclError as exc:
            self._append_log(f"Could not load window icon: {exc}")

    def _build_ui(self) -> None:
        outer = ttk.Frame(self, padding=16)
        outer.pack(fill=tk.BOTH, expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        header = ttk.Frame(outer)
        header.grid(row=0, column=0, sticky=tk.EW)
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text=APP_TITLE, font=("Segoe UI", 19, "bold")).grid(row=0, column=0, sticky=tk.W)
        ttk.Label(header, text=f"Version {APP_VERSION}", foreground="gray").grid(row=0, column=1, sticky=tk.E)

        ttk.Label(
            outer,
            text="After reboot default settings apply, settings do not stick.",
            foreground="#a05a00",
            font=("Segoe UI", 10, "bold"),
        ).grid(row=1, column=0, sticky=tk.W, pady=(8, 14))

        notebook = ttk.Notebook(outer)
        notebook.grid(row=3, column=0, sticky=tk.NSEW)
        config_tab = ttk.Frame(notebook, padding=14)
        status_tab = ttk.Frame(notebook, padding=14)
        notebook.add(config_tab, text="Configuration")
        notebook.add(status_tab, text="Status and verification")
        self._build_config_tab(config_tab)
        self._build_status_tab(status_tab)

        ttk.Label(
            outer,
            text="unofficial unsupported, at your own risk",
            foreground="gray",
            font=("Segoe UI", 8),
        ).grid(row=4, column=0, pady=(12, 0))

    def _build_config_tab(self, tab: ttk.Frame) -> None:
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(6, weight=1)

        ttk.Label(tab, text="UTR IP address:").grid(row=0, column=0, sticky=tk.W, padx=(0, 10), pady=5)
        ttk.Entry(tab, textvariable=self.host_var).grid(row=0, column=1, sticky=tk.EW, pady=5)

        ttk.Label(tab, text="SSH username:").grid(row=1, column=0, sticky=tk.W, padx=(0, 10), pady=5)
        ttk.Entry(tab, textvariable=self.username_var).grid(row=1, column=1, sticky=tk.EW, pady=5)

        ttk.Label(tab, text="Device password:").grid(row=2, column=0, sticky=tk.W, padx=(0, 10), pady=5)
        password_frame = ttk.Frame(tab)
        password_frame.grid(row=2, column=1, sticky=tk.EW, pady=5)
        password_frame.columnconfigure(0, weight=1)
        self.password_entry = ttk.Entry(password_frame, textvariable=self.password_var, show="•")
        self.password_entry.grid(row=0, column=0, sticky=tk.EW)
        ttk.Checkbutton(password_frame, text="Show", variable=self.show_password_var, command=self._toggle_password).grid(row=0, column=1, padx=(8, 0))

        options = ttk.Frame(tab)
        options.grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(6, 12))
        ttk.Checkbutton(
            options,
            text="Remember address, username and networks",
            variable=self.remember_settings_var,
        ).pack(side=tk.LEFT)
        ttk.Checkbutton(
            options,
            text="Store password in the operating-system credential store",
            variable=self.store_password_var,
        ).pack(side=tk.LEFT, padx=(18, 0))
        ttk.Checkbutton(
            options,
            text="Automatically save operation logs",
            variable=self.auto_save_logs_var,
        ).pack(side=tk.LEFT, padx=(18, 0))

        ttk.Label(tab, text="Networks routed through WireGuard (one IPv4 CIDR per line):").grid(row=5, column=0, columnspan=2, sticky=tk.W, pady=(6, 5))
        self.networks_text = scrolledtext.ScrolledText(tab, height=14, wrap=tk.NONE, font=("Consolas", 10))
        self.networks_text.grid(row=6, column=0, columnspan=2, sticky=tk.NSEW, pady=(0, 12))

        buttons = ttk.Frame(tab)
        buttons.grid(row=7, column=0, columnspan=2, sticky=tk.EW)
        for column in range(5):
            buttons.columnconfigure(column, weight=1)

        self.test_button = ttk.Button(buttons, text="Test SSH", command=self._start_test)
        self.test_button.grid(row=0, column=0, sticky=tk.EW, padx=(0, 4), pady=(0, 4))
        self.apply_button = ttk.Button(buttons, text="Apply split tunneling", command=self._start_apply)
        self.apply_button.grid(row=0, column=1, sticky=tk.EW, padx=4, pady=(0, 4))
        self.verify_button = ttk.Button(buttons, text="Verify", command=self._start_verify)
        self.verify_button.grid(row=0, column=2, sticky=tk.EW, padx=4, pady=(0, 4))
        self.route_test_button = ttk.Button(buttons, text="Ping and route test", command=self._start_route_test)
        self.route_test_button.grid(row=0, column=3, sticky=tk.EW, padx=4, pady=(0, 4))
        self.restore_button = ttk.Button(buttons, text="Restore full tunnel", command=self._start_restore)
        self.restore_button.grid(row=0, column=4, sticky=tk.EW, padx=(4, 0), pady=(0, 4))

        self.save_button = ttk.Button(buttons, text="Save settings", command=self._save_settings_clicked)
        self.save_button.grid(row=1, column=0, sticky=tk.EW, padx=(0, 4), pady=(4, 0))
        self.import_button = ttk.Button(buttons, text="Import configuration", command=self._import_configuration)
        self.import_button.grid(row=1, column=1, sticky=tk.EW, padx=4, pady=(4, 0))
        self.export_button = ttk.Button(buttons, text="Export configuration", command=self._export_configuration)
        self.export_button.grid(row=1, column=2, sticky=tk.EW, padx=4, pady=(4, 0))
        self.backup_button = ttk.Button(buttons, text="Create runtime backup", command=self._start_backup)
        self.backup_button.grid(row=1, column=3, sticky=tk.EW, padx=4, pady=(4, 0))
        self.about_button = ttk.Button(buttons, text="About", command=self._show_about)
        self.about_button.grid(row=1, column=4, sticky=tk.EW, padx=(4, 0), pady=(4, 0))

    def _build_status_tab(self, tab: ttk.Frame) -> None:
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(7, weight=1)

        rows = [
            ("Application status:", self.status_var),
            ("Device:", self.device_var),
            ("Local WAN:", self.wan_var),
            ("WireGuard:", self.vpn_var),
            ("SSH fingerprint:", self.fingerprint_var),
        ]
        for row, (label, variable) in enumerate(rows):
            ttk.Label(tab, text=label).grid(row=row, column=0, sticky=tk.NW, padx=(0, 12), pady=4)
            ttk.Label(tab, textvariable=variable, wraplength=650, font=("Segoe UI", 10, "bold" if row == 0 else "normal")).grid(row=row, column=1, sticky=tk.W, pady=4)

        self.progress = ttk.Progressbar(tab, mode="indeterminate")
        self.progress.grid(row=5, column=0, columnspan=2, sticky=tk.EW, pady=(12, 14))
        ttk.Label(tab, text="Latest verification report:").grid(row=6, column=0, columnspan=2, sticky=tk.W, pady=(0, 5))

        self.report_text = scrolledtext.ScrolledText(tab, height=18, wrap=tk.WORD, font=("Consolas", 9))
        self.report_text.grid(row=7, column=0, columnspan=2, sticky=tk.NSEW)
        self.report_text.insert("1.0", "No verification has been run.")
        self.report_text.configure(state=tk.DISABLED)

        buttons = ttk.Frame(tab)
        buttons.grid(row=8, column=0, columnspan=2, sticky=tk.EW, pady=(12, 0))
        for column in range(3):
            buttons.columnconfigure(column, weight=1)
        ttk.Button(buttons, text="Show raw data", command=self._show_raw_data).grid(row=0, column=0, sticky=tk.EW, padx=(0, 4))
        ttk.Button(buttons, text="Export raw data", command=self._export_raw_data).grid(row=0, column=1, sticky=tk.EW, padx=4)
        ttk.Button(buttons, text="Clear raw data", command=self._clear_raw_data).grid(row=0, column=2, sticky=tk.EW, padx=(4, 0))

    def _load_networks(self) -> None:
        networks = self._saved_config.get("networks", DEFAULT_NETWORKS)
        if not isinstance(networks, list):
            networks = DEFAULT_NETWORKS
        self.networks_text.delete("1.0", tk.END)
        self.networks_text.insert("1.0", "\n".join(str(item) for item in networks))

    def _load_saved_password(self) -> None:
        if not self.store_password_var.get():
            return
        host = self.host_var.get().strip()
        username = self.username_var.get().strip()
        if not host or not username:
            return
        try:
            saved = keyring.get_password(KEYRING_SERVICE, credential_name(host, username))
            if saved:
                self.password_var.set(saved)
        except Exception as exc:
            self._append_log(f"Could not read stored password: {exc}")

    def _save_log_automatically(self) -> Path:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        filename = LOG_DIR / f"UTR_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        filename.write_text("\n".join(self._raw_log), encoding="utf-8")
        return filename

    def _show_about(self) -> None:
        messagebox.showinfo(
            "About",
            f"{APP_TITLE} {APP_VERSION}\n\n"
            "Unofficial runtime split-tunnel configurator for UniFi UTR.\n"
            "Designed for firmware 6.6.x and tested against 6.6.115.\n\n"
            "Settings on the router are temporary and may be lost after reboot, "
            "VPN reconnect or changes in the UniFi app.\n\n"
            "unofficial unsupported, at your own risk",
            parent=self,
        )

    def _export_configuration(self) -> None:
        try:
            host = validate_ipv4(self.host_var.get(), "UTR IP address")
            username = self.username_var.get().strip()
            networks = parse_networks(self.networks_text.get("1.0", tk.END))
            data = {
                "format": "UTR split tunneling configuration",
                "version": 1,
                "host": host,
                "username": username or DEFAULT_USERNAME,
                "networks": networks,
            }
            filename = filedialog.asksaveasfilename(
                parent=self, title="Export configuration", defaultextension=".json",
                initialfile="UTR_split_tunneling_config.json",
                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            )
            if filename:
                Path(filename).write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc), parent=self)

    def _import_configuration(self) -> None:
        filename = filedialog.askopenfilename(
            parent=self, title="Import configuration",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not filename:
            return
        try:
            data = json.loads(Path(filename).read_text(encoding="utf-8"))
            host = validate_ipv4(str(data.get("host", "")), "UTR IP address")
            username = str(data.get("username", DEFAULT_USERNAME)).strip() or DEFAULT_USERNAME
            networks = parse_networks("\n".join(str(x) for x in data.get("networks", [])))
            self.host_var.set(host)
            self.username_var.set(username)
            self.networks_text.delete("1.0", tk.END)
            self.networks_text.insert("1.0", "\n".join(networks))
            messagebox.showinfo("Import complete", "Configuration imported. The password is never imported.", parent=self)
        except Exception as exc:
            messagebox.showerror("Import failed", str(exc), parent=self)

    def _toggle_password(self) -> None:
        self.password_entry.configure(show="" if self.show_password_var.get() else "•")

    def _append_log(self, text: str) -> None:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self._raw_log.append(f"[{timestamp}] {text}")
        self._ui_queue.put(("raw_refresh", None))

    def _set_status(self, text: str) -> None:
        self._ui_queue.put(("status", text))

    def _set_report(self, text: str) -> None:
        self._ui_queue.put(("report", text))

    def _set_snapshot(self, snapshot: DeviceSnapshot) -> None:
        self._ui_queue.put(("snapshot", snapshot))

    def _set_busy(self, busy: bool) -> None:
        if not busy and self.auto_save_logs_var.get() and self._raw_log:
            try:
                self._save_log_automatically()
            except OSError as exc:
                self._append_log(f"Could not automatically save log: {exc}")
        self._ui_queue.put(("busy", busy))

    def _popup(self, kind: str, title: str, message: str) -> None:
        self._ui_queue.put(("popup", (kind, title, message)))

    def _process_ui_queue(self) -> None:
        try:
            while True:
                action, payload = self._ui_queue.get_nowait()
                if action == "status":
                    self.status_var.set(str(payload))
                elif action == "busy":
                    self._busy = bool(payload)
                    state = tk.DISABLED if self._busy else tk.NORMAL
                    for button in (self.test_button, self.apply_button, self.verify_button, self.route_test_button, self.restore_button, self.save_button, self.import_button, self.export_button, self.backup_button, self.about_button):
                        button.configure(state=state)
                    if self._busy:
                        self.progress.start(10)
                    else:
                        self.progress.stop()
                elif action == "popup":
                    kind, title, message = payload
                    if kind == "info":
                        messagebox.showinfo(title, message, parent=self)
                    elif kind == "warning":
                        messagebox.showwarning(title, message, parent=self)
                    else:
                        messagebox.showerror(title, message, parent=self)
                elif action == "report":
                    self.report_text.configure(state=tk.NORMAL)
                    self.report_text.delete("1.0", tk.END)
                    self.report_text.insert("1.0", str(payload))
                    self.report_text.configure(state=tk.DISABLED)
                elif action == "snapshot":
                    snapshot = payload
                    device_text = snapshot.hostname or "Unknown"
                    if snapshot.firmware:
                        device_text += f" — firmware {snapshot.firmware}"
                    if snapshot.kernel:
                        device_text += f" — kernel {snapshot.kernel}"
                    self.device_var.set(device_text)

                    wan_text = describe_wan(snapshot.wan_interface)
                    if snapshot.wan_gateway:
                        wan_text += f" via {snapshot.wan_gateway}"
                    if snapshot.wan_source_ip:
                        wan_text += f", source {snapshot.wan_source_ip}"
                    self.wan_var.set(wan_text)

                    vpn_text = snapshot.wg_state or "Unknown"
                    if snapshot.wg_interface:
                        vpn_text += f" ({snapshot.wg_interface})"
                    if snapshot.wg_client_ip:
                        vpn_text += f", client {snapshot.wg_client_ip}"
                    if snapshot.wg_endpoint:
                        vpn_text += f", endpoint {snapshot.wg_endpoint}"
                    self.vpn_var.set(vpn_text)

                    if snapshot.server_fingerprint:
                        self.fingerprint_var.set(snapshot.server_fingerprint)
                elif action == "raw_refresh":
                    full_text = "\n".join(self._raw_log)
                    for widget in list(self._raw_windows):
                        try:
                            widget.configure(state=tk.NORMAL)
                            widget.delete("1.0", tk.END)
                            widget.insert("1.0", full_text or "No SSH data yet.")
                            widget.see(tk.END)
                            widget.configure(state=tk.DISABLED)
                        except tk.TclError:
                            self._raw_windows.remove(widget)
        except queue.Empty:
            pass
        self.after(100, self._process_ui_queue)

    def _get_connection_inputs(self) -> tuple[str, str, str]:
        host = validate_ipv4(self.host_var.get(), "UTR IP address")
        username = self.username_var.get().strip()
        password = self.password_var.get()
        if not username:
            raise ValueError("Enter the SSH username.")
        if not password:
            raise ValueError("Enter the device password.")
        return host, username, password

    def _get_all_inputs(self) -> tuple[str, str, str, list[str]]:
        host, username, password = self._get_connection_inputs()
        networks = parse_networks(self.networks_text.get("1.0", tk.END))
        return host, username, password, networks

    def _start_worker(self, function: Callable[[], None]) -> None:
        if self._busy:
            return
        self._raw_log.clear()
        self._set_busy(True)
        threading.Thread(target=function, daemon=True).start()

    def _start_test(self) -> None:
        self._start_worker(self._test_worker)

    def _start_apply(self) -> None:
        self._start_worker(self._apply_worker)

    def _start_verify(self) -> None:
        self._start_worker(self._verify_worker)

    def _start_route_test(self) -> None:
        self._start_worker(self._route_test_worker)

    def _start_backup(self) -> None:
        self._start_worker(self._backup_worker)

    def _start_restore(self) -> None:
        if not messagebox.askyesno(
            "Restore full tunnel",
            "This restores the original runtime behaviour:\n\n"
            "All LAN traffic will be sent through WireGuard.\n\n"
            "Continue?",
            parent=self,
        ):
            return
        self._start_worker(self._restore_worker)

    def _open_ssh(self, host: str, username: str, password: str) -> UTRSSH:
        self._set_status("Checking TCP port 22...")
        if not probe_ssh_port(host):
            raise ConnectionError("Turn on SSH first with App version 10.33.1 or 10.33.2")
        expected = str(self._saved_config.get("server_fingerprint", ""))
        ssh = UTRSSH(self._append_log)
        self._set_status("Authenticating over SSH...")
        ssh.connect(host, username, password, expected_fingerprint=expected)
        return ssh

    def _save_current_settings(self, server_fingerprint: str = "", show_popup: bool = False) -> None:
        host = validate_ipv4(self.host_var.get(), "UTR IP address")
        username = self.username_var.get().strip()
        networks = parse_networks(self.networks_text.get("1.0", tk.END))
        if not username:
            raise ValueError("Enter the SSH username.")

        previous_host = str(self._saved_config.get("host", ""))
        previous_username = str(self._saved_config.get("username", ""))

        data = {
            "app_version": APP_VERSION,
            "remember_settings": self.remember_settings_var.get(),
            "store_password": self.store_password_var.get(),
            "auto_save_logs": self.auto_save_logs_var.get(),
            "host": host if self.remember_settings_var.get() else "",
            "username": username if self.remember_settings_var.get() else DEFAULT_USERNAME,
            "networks": networks if self.remember_settings_var.get() else DEFAULT_NETWORKS,
            "server_fingerprint": server_fingerprint or str(self._saved_config.get("server_fingerprint", "")),
        }
        save_json_config(data)

        if self.store_password_var.get():
            password = self.password_var.get()
            if not password:
                raise ValueError("Enter the password before enabling secure password storage.")
            keyring.set_password(KEYRING_SERVICE, credential_name(host, username), password)
        elif previous_host and previous_username:
            try:
                keyring.delete_password(KEYRING_SERVICE, credential_name(previous_host, previous_username))
            except keyring.errors.PasswordDeleteError:
                pass

        self._saved_config = data
        if server_fingerprint:
            self.fingerprint_var.set(server_fingerprint)

        if show_popup:
            messagebox.showinfo(
                "Settings saved",
                f"Settings saved to:\n{CONFIG_FILE}\n\n"
                "The password is stored separately in the operating-system credential store.",
                parent=self,
            )

    def _save_settings_clicked(self) -> None:
        try:
            self._save_current_settings(show_popup=True)
        except Exception as exc:
            messagebox.showerror("Could not save settings", str(exc), parent=self)

    def _on_close(self) -> None:
        try:
            if self.remember_settings_var.get() or self.store_password_var.get():
                self._save_current_settings(show_popup=False)
        except Exception:
            pass
        self.destroy()

    def _handle_worker_error(self, exc: Exception) -> None:
        self._append_log(f"\nERROR: {type(exc).__name__}: {exc}")
        self._set_status("FAIL")
        if isinstance(exc, ConnectionError):
            self._popup("error", "SSH unavailable", str(exc))
        elif isinstance(exc, paramiko.AuthenticationException):
            self._popup("error", "Authentication failed", "SSH answered, but the username or device password was rejected.")
        elif isinstance(exc, ValueError):
            self._popup("error", "Invalid input", str(exc))
        else:
            self._popup("error", "FAIL", str(exc))

    def _collect_snapshot(self, ssh: UTRSSH) -> DeviceSnapshot:
        hostname = ssh.run("hostname 2>/dev/null || true", check=False).stdout.strip()
        firmware_result = ssh.run(
            "cat /etc/version 2>/dev/null || "
            "grep '^VERSION=' /etc/os-release 2>/dev/null | head -n 1 || true",
            check=False,
        )
        firmware = firmware_result.stdout.strip().replace('VERSION="', "").rstrip('"')
        kernel = ssh.run("uname -r 2>/dev/null || true", check=False).stdout.strip()

        status_result = ssh.run("/usr/bin/wireguard-client-cli status 2>/dev/null || true", check=False)
        status_data: dict = {}
        try:
            status_data = json.loads(status_result.stdout)
        except json.JSONDecodeError:
            pass

        route_result = ssh.run("ip route get 8.8.8.8 2>/dev/null || true", check=False)
        wan_interface, wan_gateway, wan_source_ip = parse_default_route(route_result.stdout)

        return DeviceSnapshot(
            hostname=hostname,
            firmware=firmware,
            kernel=kernel,
            wg_interface=str(status_data.get("ifname", "")),
            wg_endpoint=str(status_data.get("endpoint", "")),
            wg_client_ip=str(status_data.get("client_ip", "")),
            wg_state=str(status_data.get("state", "")),
            wan_interface=wan_interface,
            wan_gateway=wan_gateway,
            wan_source_ip=wan_source_ip,
            server_fingerprint=ssh.server_fingerprint,
        )

    def _validate_device(self, ssh: UTRSSH) -> list[str]:
        warnings: list[str] = []
        result = ssh.run(
            "printf 'HOST='; hostname; printf '\nOS='; . /etc/os-release 2>/dev/null; "
            "printf '%s %s' \"$NAME\" \"$VERSION_ID\"; printf '\nCLIENT='; "
            "test -x /usr/bin/wireguard-client && echo yes || echo no",
            check=False,
        )
        text = result.stdout
        if "CLIENT=yes" not in text:
            raise RuntimeError("This device does not expose the expected UTR wireguard-client service.")
        if "OS=LEDE 17.01.6" not in text:
            warnings.append("Unexpected operating-system version; commands may behave differently.")
        hostname_match = re.search(r"HOST=([^\r\n]+)", text)
        if hostname_match and not hostname_match.group(1).upper().startswith("UTR"):
            warnings.append(f"Hostname '{hostname_match.group(1)}' does not start with UTR.")
        firmware = ssh.run("cat /etc/version 2>/dev/null || true", check=False).stdout.strip()
        if firmware and not firmware.startswith("6.6."):
            warnings.append(f"Firmware {firmware} is outside the tested 6.6.x range.")
        return warnings

    def _create_runtime_backup(self, ssh: UTRSSH, host: str) -> Path:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        safe_host = host.replace(".", "_")
        path = BACKUP_DIR / f"UTR_runtime_{safe_host}_{stamp}.json"
        commands = {
            "wg_show": "wg show 2>/dev/null || true",
            "wg_dump": "wg show wg0 dump 2>/dev/null || true",
            "mangle": "iptables-save -t mangle 2>/dev/null || true",
            "nat": "iptables-save -t nat 2>/dev/null || true",
            "routes_main": "ip route 2>/dev/null || true",
            "routes_table_100": "ip route show table 100 2>/dev/null || true",
            "rules": "ip rule 2>/dev/null || true",
            "status": "/usr/bin/wireguard-client-cli status 2>/dev/null || true",
        }
        data = {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "host": host, "app_version": APP_VERSION, "data": {}}
        for name, command in commands.items():
            data["data"][name] = ssh.run(command, check=False).stdout
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        self._append_log(f"Runtime backup saved locally: {path}")
        return path

    def _test_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password = self._get_connection_inputs()
            ssh = self._open_ssh(host, username, password)
            warnings = self._validate_device(ssh)
            for warning in warnings:
                self._append_log("WARNING: " + warning)
            snapshot = self._collect_snapshot(ssh)
            self._set_snapshot(snapshot)
            if snapshot.wg_interface != "wg0":
                self._set_status("SSH connected; WireGuard is not active")
                self._popup("warning", "SSH connected", "SSH works, but WireGuard interface wg0 is not active.")
            else:
                self._set_status("SSH connection successful")
                self._popup(
                    "info",
                    "Success",
                    "SSH connection successful.\n\n"
                    f"Device: {snapshot.hostname or 'Unknown'}\n"
                    f"WAN: {describe_wan(snapshot.wan_interface)}\n"
                    f"WireGuard: {snapshot.wg_state or 'Unknown'}",
                )
            self._save_current_settings(server_fingerprint=ssh.server_fingerprint, show_popup=False)
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _remove_legacy_direct_rules(self, ssh: UTRSSH) -> None:
        script = r'''
iptables-save -t mangle 2>/dev/null |
awk '
/^-A PREROUTING / &&
/ -i br-lan / &&
/ -d [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+ / &&
/ -j MARK / &&
/--set-xmark 0x1000\/0xffffffff/ {
    sub(/^-A PREROUTING /, "");
    print;
}' |
while IFS= read -r rule; do
    [ -n "$rule" ] || continue
    iptables -t mangle -D PREROUTING $rule || exit 1
done
'''.strip()
        ssh.run(script)

    def _prepare_custom_chain(self, ssh: UTRSSH, networks: list[str]) -> None:
        broad_rule = "-i br-lan -j MARK --set-xmark 0x1000/0xffffffff"
        ssh.run(
            f"while iptables -t mangle -C PREROUTING {broad_rule} 2>/dev/null; "
            f"do iptables -t mangle -D PREROUTING {broad_rule} || exit 1; done"
        )
        self._remove_legacy_direct_rules(ssh)
        ssh.run(f"iptables -t mangle -N {CUSTOM_CHAIN} 2>/dev/null || true")
        ssh.run(f"iptables -t mangle -F {CUSTOM_CHAIN}")

        jump_rule = f"-i br-lan -j {CUSTOM_CHAIN}"
        ssh.run(
            f"while iptables -t mangle -C PREROUTING {jump_rule} 2>/dev/null; "
            f"do iptables -t mangle -D PREROUTING {jump_rule} || exit 1; done"
        )
        ssh.run(f"iptables -t mangle -I PREROUTING 1 {jump_rule}")

        for network in networks:
            ssh.run(
                f"iptables -t mangle -A {CUSTOM_CHAIN} "
                f"-d {network} -j MARK --set-xmark 0x1000/0xffffffff"
            )
        ssh.run(f"iptables -t mangle -A {CUSTOM_CHAIN} -j RETURN")

    def _apply_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password, networks = self._get_all_inputs()
            ssh = self._open_ssh(host, username, password)
            warnings = self._validate_device(ssh)
            for warning in warnings:
                self._append_log("WARNING: " + warning)
            backup_path = self._create_runtime_backup(ssh, host)
            self._set_status("Applying runtime split-tunnel rules...")

            ssh.run("command -v wg >/dev/null && command -v iptables >/dev/null && command -v ip >/dev/null")
            ssh.run("ip link show wg0 >/dev/null 2>&1")
            peer_result = ssh.run("wg show wg0 peers")
            peers = [line.strip() for line in peer_result.stdout.splitlines() if line.strip()]
            if len(peers) != 1:
                raise RuntimeError(f"Expected exactly one WireGuard peer on wg0, found {len(peers)}.")
            peer = peers[0]

            allowed_ips = ",".join(networks)
            ssh.run(f"wg set wg0 peer {shell_quote(peer)} allowed-ips {shell_quote(allowed_ips)}")
            self._prepare_custom_chain(ssh, networks)
            ssh.run("ip route flush cache 2>/dev/null || true", check=False)

            snapshot = self._collect_snapshot(ssh)
            self._set_snapshot(snapshot)
            success, report = self._verify_over_ssh(ssh, networks)
            self._set_report(report)
            self._append_log("\nVERIFY REPORT\n" + report)
            self._save_current_settings(server_fingerprint=ssh.server_fingerprint, show_popup=False)

            if success:
                self._set_status("SUCCESS")
                self._popup(
                    "info",
                    "Success",
                    "Split tunneling is active.\n\n"
                    f"Local WAN: {describe_wan(snapshot.wan_interface)}\n"
                    f"VPN networks: {len(networks)}\n"
                    f"Backup: {backup_path}\n\n"
                    "After reboot default settings apply, settings do not stick.",
                )
            else:
                raise RuntimeError("Settings were applied, but verification failed.\n\n" + report)
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _verify_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password, networks = self._get_all_inputs()
            ssh = self._open_ssh(host, username, password)
            warnings = self._validate_device(ssh)
            for warning in warnings:
                self._append_log("WARNING: " + warning)
            self._set_status("Verifying current runtime configuration...")
            snapshot = self._collect_snapshot(ssh)
            self._set_snapshot(snapshot)
            success, report = self._verify_over_ssh(ssh, networks)
            self._set_report(report)
            self._append_log("\nVERIFY REPORT\n" + report)

            if success:
                self._set_status("SUCCESS")
                self._popup(
                    "info",
                    "Success",
                    "Split tunneling passed all checks.\n\n"
                    f"Local WAN: {describe_wan(snapshot.wan_interface)}\n"
                    f"WireGuard: {snapshot.wg_state or 'Unknown'}",
                )
            else:
                self._set_status("FAIL")
                self._popup(
                    "error",
                    "FAIL",
                    "One or more verification checks failed.\n\n"
                    "See the Status and verification tab for details.",
                )
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _backup_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password = self._get_connection_inputs()
            ssh = self._open_ssh(host, username, password)
            self._validate_device(ssh)
            path = self._create_runtime_backup(ssh, host)
            self._set_status("Runtime backup created")
            self._popup("info", "Backup created", f"Runtime information saved to:\n{path}")
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _route_test_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password, networks = self._get_all_inputs()
            ssh = self._open_ssh(host, username, password)
            self._validate_device(ssh)
            self._set_status("Running ping and route tests...")
            lines = []
            internet = ssh.run("ip route get 8.8.8.8; ping -c 2 -W 2 8.8.8.8 2>/dev/null || true", check=False)
            lines.extend(["INTERNET TEST", internet.stdout.strip() or "No output", ""] )
            for network_text in networks:
                network = ipaddress.ip_network(network_text, strict=True)
                test_ip = str(network.network_address if network.num_addresses <= 2 else network.network_address + 1)
                result = ssh.run(
                    f"echo 'Route:'; ip route get {test_ip} mark 0x1000 2>/dev/null; "
                    f"echo 'Ping:'; ping -c 2 -W 2 {test_ip} 2>/dev/null || true",
                    check=False,
                )
                lines.extend([f"VPN NETWORK {network_text} (test address {test_ip})", result.stdout.strip() or "No output", ""] )
            report = "\n".join(lines)
            self._set_report(report)
            self._append_log("\nPING AND ROUTE TEST\n" + report)
            self._set_status("Ping and route test completed")
            self._popup("info", "Test complete", "Ping and route tests completed. See the status tab and raw data.")
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _restore_worker(self) -> None:
        ssh: UTRSSH | None = None
        try:
            host, username, password = self._get_connection_inputs()
            ssh = self._open_ssh(host, username, password)
            self._validate_device(ssh)
            self._create_runtime_backup(ssh, host)
            self._set_status("Restoring original runtime full-tunnel behaviour...")

            peer_result = ssh.run("wg show wg0 peers")
            peers = [line.strip() for line in peer_result.stdout.splitlines() if line.strip()]
            if len(peers) != 1:
                raise RuntimeError(f"Expected exactly one WireGuard peer on wg0, found {len(peers)}.")

            ssh.run(f"wg set wg0 peer {shell_quote(peers[0])} allowed-ips 0.0.0.0/0")

            jump_rule = f"-i br-lan -j {CUSTOM_CHAIN}"
            ssh.run(
                f"while iptables -t mangle -C PREROUTING {jump_rule} 2>/dev/null; "
                f"do iptables -t mangle -D PREROUTING {jump_rule} || exit 1; done"
            )
            ssh.run(f"iptables -t mangle -F {CUSTOM_CHAIN} 2>/dev/null || true")
            ssh.run(f"iptables -t mangle -X {CUSTOM_CHAIN} 2>/dev/null || true")
            self._remove_legacy_direct_rules(ssh)

            broad_rule = "-i br-lan -j MARK --set-xmark 0x1000/0xffffffff"
            ssh.run(
                f"while iptables -t mangle -C PREROUTING {broad_rule} 2>/dev/null; "
                f"do iptables -t mangle -D PREROUTING {broad_rule} || exit 1; done"
            )
            ssh.run(f"iptables -t mangle -A PREROUTING {broad_rule}")
            ssh.run("ip route flush cache 2>/dev/null || true", check=False)

            snapshot = self._collect_snapshot(ssh)
            self._set_snapshot(snapshot)
            report = (
                "PASS: WireGuard AllowedIPs restored to 0.0.0.0/0\n"
                "PASS: Custom UTR_SPLIT chain removed\n"
                "PASS: Catch-all LAN-to-VPN mark rule restored\n\n"
                "All LAN traffic is now sent through WireGuard."
            )
            self._set_report(report)
            self._set_status("Original full tunnel restored")
            self._popup("info", "Full tunnel restored", "The original runtime full-tunnel behaviour has been restored.")
        except Exception as exc:
            self._handle_worker_error(exc)
        finally:
            if ssh is not None:
                ssh.close()
            self._set_busy(False)

    def _read_allowed_ips(self, ssh: UTRSSH) -> set[str]:
        result = ssh.run("wg show wg0 dump", check=False)
        if result.exit_status != 0:
            return set()

        lines = [line for line in result.stdout.splitlines() if line.strip()]
        if len(lines) < 2:
            return set()

        allowed: set[str] = set()
        for peer_line in lines[1:]:
            fields = peer_line.split("\t")
            if len(fields) < 4:
                fields = peer_line.split()
            if len(fields) < 4:
                continue
            for item in fields[3].split(","):
                item = item.strip()
                if item:
                    allowed.add(item)
        return allowed

    def _verify_over_ssh(self, ssh: UTRSSH, networks: Iterable[str]) -> tuple[bool, str]:
        networks = list(networks)
        checks: list[VerificationItem] = []

        status_result = ssh.run("/usr/bin/wireguard-client-cli status 2>/dev/null || true", check=False)
        status_data: dict = {}
        try:
            status_data = json.loads(status_result.stdout)
        except json.JSONDecodeError:
            pass

        connected = bool(status_data.get("connected", False))
        checks.append(VerificationItem(connected, "WireGuard client reports connected", str(status_data.get("state", "No valid status returned"))))

        active_allowed = self._read_allowed_ips(ssh)
        expected_allowed = set(networks)
        checks.append(
            VerificationItem(
                active_allowed == expected_allowed,
                "WireGuard AllowedIPs exactly match the entered networks",
                f"Expected: {sorted(expected_allowed)} | Active: {sorted(active_allowed)}",
            )
        )

        broad = ssh.run(
            "iptables -t mangle -C PREROUTING -i br-lan -j MARK --set-xmark 0x1000/0xffffffff",
            check=False,
        )
        checks.append(VerificationItem(broad.exit_status != 0, "No catch-all LAN-to-VPN mark rule exists"))

        jump = ssh.run(
            f"iptables -t mangle -C PREROUTING -i br-lan -j {CUSTOM_CHAIN}",
            check=False,
        )
        checks.append(VerificationItem(jump.exit_status == 0, f"PREROUTING sends LAN traffic to {CUSTOM_CHAIN}"))

        for network in networks:
            result = ssh.run(
                f"iptables -t mangle -C {CUSTOM_CHAIN} -d {network} "
                "-j MARK --set-xmark 0x1000/0xffffffff",
                check=False,
            )
            checks.append(VerificationItem(result.exit_status == 0, f"VPN mark rule exists for {network}"))

        internet_route = ssh.run("ip route get 8.8.8.8 2>/dev/null", check=False)
        wan_interface, wan_gateway, source_ip = parse_default_route(internet_route.stdout)
        internet_is_local = internet_route.exit_status == 0 and bool(wan_interface) and wan_interface != "wg0"
        checks.append(
            VerificationItem(
                internet_is_local,
                "Unmarked internet traffic uses the local WAN",
                f"Interface: {describe_wan(wan_interface)}, gateway: {wan_gateway or 'direct'}, source: {source_ip or 'unknown'}",
            )
        )

        for network_text in networks:
            network = ipaddress.ip_network(network_text, strict=True)
            test_ip = str(network.network_address if network.num_addresses <= 2 else network.network_address + 1)
            route_result = ssh.run(f"ip route get {test_ip} mark 0x1000 2>/dev/null", check=False)
            checks.append(
                VerificationItem(
                    route_result.exit_status == 0 and "dev wg0" in route_result.stdout,
                    f"Marked route for {network_text} selects wg0",
                    route_result.stdout.strip(),
                )
            )

        rules_result = ssh.run(
            f"iptables -t mangle -L PREROUTING -n -v --line-numbers; "
            f"echo '--- {CUSTOM_CHAIN} ---'; "
            f"iptables -t mangle -L {CUSTOM_CHAIN} -n -v --line-numbers 2>/dev/null || true",
            check=False,
        )
        routes_result = ssh.run("ip route show table 100", check=False)

        passed = all(item.passed for item in checks)
        report_lines: list[str] = []
        for item in checks:
            report_lines.append(("PASS: " if item.passed else "FAIL: ") + item.description)
            if item.details:
                report_lines.append(f"      {item.details}")

        report_lines.extend(
            [
                "",
                "Current mangle rules:",
                rules_result.stdout.strip() or "(no output)",
                "",
                "Routing table 100:",
                routes_result.stdout.strip() or "(no output)",
                "",
                "WireGuard client status:",
                status_result.stdout.strip() or "(no output)",
            ]
        )
        return passed, "\n".join(report_lines)

    def _show_raw_data(self) -> None:
        window = tk.Toplevel(self)
        window.title("Raw SSH data")
        window.geometry("980x700")

        text = scrolledtext.ScrolledText(window, wrap=tk.NONE, font=("Consolas", 9))
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 5))
        text.insert("1.0", "\n".join(self._raw_log) or "No SSH data yet.")
        text.configure(state=tk.DISABLED)
        self._raw_windows.append(text)

        button_frame = ttk.Frame(window)
        button_frame.pack(fill=tk.X, padx=10, pady=(0, 10))

        def copy_all() -> None:
            self.clipboard_clear()
            self.clipboard_append("\n".join(self._raw_log))
            self.update()

        def close_window() -> None:
            if text in self._raw_windows:
                self._raw_windows.remove(text)
            window.destroy()

        ttk.Button(button_frame, text="Copy all", command=copy_all).pack(side=tk.LEFT)
        ttk.Button(button_frame, text="Export", command=self._export_raw_data).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(button_frame, text="Close", command=close_window).pack(side=tk.RIGHT)
        window.protocol("WM_DELETE_WINDOW", close_window)

    def _export_raw_data(self) -> None:
        if not self._raw_log:
            messagebox.showinfo("Nothing to export", "No raw SSH data is available.", parent=self)
            return

        default_name = f"UTR_split_tunneling_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        filename = filedialog.asksaveasfilename(
            parent=self,
            title="Export raw SSH data",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not filename:
            return

        Path(filename).write_text("\n".join(self._raw_log), encoding="utf-8")
        messagebox.showinfo("Export complete", f"Raw SSH data saved to:\n{filename}", parent=self)

    def _clear_raw_data(self) -> None:
        self._raw_log.clear()
        self._ui_queue.put(("raw_refresh", None))


def main() -> None:
    app = UTRSplitTunnelingApp()
    app.mainloop()


if __name__ == "__main__":
    main()
