#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, global-statement

"""
Non-Qt Components that are shared between Tor Control Panel and Anon Connection
Wizard. Can be used by other applications that need to interact with Tor for
some reason.
"""

import copy
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

whonix_gw_flag_file: Path = Path("/usr/share/anon-gw-base-files/gateway")

tcpl_priv_executor_map: dict[str, dict[str, list[str]]] = {
    "/usr/bin/leaprun": {
        "tor-config-sane": ["tor-config-sane"],
        "tcp-tor-control-restart": ["tcp-tor-control-restart"],
        "tcp-tor-control-stop": ["tcp-tor-control-stop"],
        "tcp-write-torrc": ["tcp-write-torrc"],
        "tor-control-panel-read-tor-default-log": [
            "tor-control-panel-read-tor-default-log"
        ],
        "anon-dns-add": ["anon-dns-add"],
        "anon-dns-remove": ["anon-dns-remove"],
    },
    "/usr/bin/pkexec": {
        "tor-config-sane": [
            "/usr/libexec/anon-gw-anonymizer-config/tor-config-sane"
        ],
        "tcp-tor-control-restart": [
            "/usr/libexec/tor-control-panel/tcp-tor-control",
            "restart",
        ],
        "tcp-tor-control-stop": [
            "/usr/libexec/tor-control-panel/tcp-tor-control",
            "stop",
        ],
        "tcp-write-torrc": ["/usr/libexec/tor-control-panel/tcp-write-torrc"],
        "tor-control-panel-read-tor-default-log": [
            "journalctl",
            "-n",
            "200",
            "-u",
            "tor@default.service",
        ],
        "anon-dns-add": ["/usr/bin/anon-dns", "add"],
        "anon-dns-remove": ["/usr/bin/anon-dns", "remove"],
    },
    ## Maybe if some users want sudo support?
    # "/usr/bin/sudo": { ... },
}
tcpl_priv_executor: str | None = None
tcpl_torrc_dir: Path = Path("/usr/local/etc/torrc.d")
tcpl_torrc_file: Path = Path(tcpl_torrc_dir, "40_tor_control_panel.conf")
tcpl_torrc_comm_fifo: Path = Path("/run/tor-control-panel/tcp-write-torrc.fifo")
tcpl_system_path: Path = Path(
    "/usr/lib/python3/dist-packages/tor_control_panel_lib.py"
)
tcpl_bridges_default_path: Path
if Path(__file__).resolve() == tcpl_system_path:
    tcpl_bridges_default_path = Path(
        "/usr/share/tor-control-panel/bridges_default"
    )
else:
    tcpl_bridges_default_path = Path(
        Path(__file__).parent.parent.parent.parent.parent,
        "share/tor-control-panel/bridges_default",
    )


tcpl_bridge_type_none_str: str = "None"
tcpl_proxy_type_none_str: str = "None"
tcpl_bridge_type_custom_str: str = "Custom bridges"
## These must be strings as they are displayed in the UI as well as used
## internally. The first item of both these lists MUST be "None" and they both
## MUST contain more than one item. The last item of the bridge type list MUST
## be "Custom bridges".
tcpl_bridge_type_list: list[str] = [
    tcpl_bridge_type_none_str,
    "obfs4",
    "snowflake",
    "meek_lite",
    tcpl_bridge_type_custom_str,
]
tcpl_clearnet_dns_bridge_type_list: list[str] = [
    "snowflake",
    "meek_lite",
]
tcpl_proxy_type_list: list[str] = [
    tcpl_proxy_type_none_str,
    "HTTP / HTTPS",
    "SOCKS4",
    "SOCKS5",
]


tcpl_bridge_transport_dict: dict[str, str] = {
    "obfs4": "exec /usr/bin/obfs4proxy",
    "snowflake": "exec /usr/bin/snowflake-client",
    "meek_lite": "exec /usr/bin/obfs4proxy",
}


tcpl_tor_run_path_str: str = "/run/tor"
tcpl_tor_run_path: Path = Path(tcpl_tor_run_path_str)
tcpl_tor_pid_path: Path = Path(tcpl_tor_run_path, "tor.pid")
tcpl_tor_control_path: Path = Path(tcpl_tor_run_path, "control")
tcpl_tor_auth_path: Path = Path(tcpl_tor_run_path, "control.authcookie")
tcpl_tor_log_path: Path = Path(tcpl_tor_run_path, "log")


class TcplTorStatus(Enum):
    """
    Enum values for the tor status map.
    """

    UNKNOWN = 1
    RUNNING = 2
    STOPPED = 3
    DISABLED = 4
    DISABLED_RUNNING = 5
    ACQUIRING = 6
    NO_CONTROLLER = 7


class TcplTorStatusField(Enum):
    """
    Enum values for the items of the tor status map.
    """

    NAME = 1
    COLOR = 2
    STATUS_TEXT = 3


tcpl_tor_status_map: dict[TcplTorStatus, dict[TcplTorStatusField, str]] = {
    TcplTorStatus.UNKNOWN: {
        TcplTorStatusField.NAME: "unknown",
        TcplTorStatusField.COLOR: "orange",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Tor status unknown.</b></p>
<p>The application is still loading information about Tor status.</p>""",
    },
    TcplTorStatus.RUNNING: {
        TcplTorStatusField.NAME: "running",
        TcplTorStatusField.COLOR: "green",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Tor is running.</b></p>
<p>Everything looks good.</p>""",
    },
    TcplTorStatus.STOPPED: {
        TcplTorStatusField.NAME: "stopped",
        TcplTorStatusField.COLOR: "#AF0000",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Tor is not running.</b></p>
<p>If Tor was stopped intentionally, you can restart it using the [Restart Tor]
button below.</p>
<p>Hints:<br>
In the <b>Logs</b> tab, check the content of torrc and inspect the Tor log and
systemd journal.</p>""",
    },
    TcplTorStatus.DISABLED: {
        TcplTorStatusField.NAME: "disabled",
        TcplTorStatusField.COLOR: "#AF0000",
        TcplTorStatusField.STATUS_TEXT: """<p><b>The network is disabled.</b></p>
<p>A line <i>DisableNetwork 1</i> exists in torrc.</p>
<p>The network can be enabled by clicking:</p>
<p><b>Configure</b> -&gt; check <b>Enable network?</b> -&gt;
<b>Accept</b></p>""",
    },
    TcplTorStatus.DISABLED_RUNNING: {
        TcplTorStatusField.NAME: "disabled_running",
        TcplTorStatusField.COLOR: "orange",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Tor is running but the network
is disabled.</b></p>
<p>A line <i>DisableNetwork 1</i> exists in torrc.</p>
<p>Therefore, you most likely cannot connect to the internet.</p>
<p>The network can be enabled by:</p>
<p><b>Configure</b> -&gt; check <b>Enable network?</b> -&gt;
<b>Accept</b></p>""",
    },
    TcplTorStatus.ACQUIRING: {
        TcplTorStatusField.NAME: "acquiring",
        TcplTorStatusField.COLOR: "orange",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Connecting...</b></p>
<p>Tor is acquiring a connection to the network. Please wait.</p>""",
    },
    TcplTorStatus.NO_CONTROLLER: {
        TcplTorStatusField.NAME: "no_controller",
        TcplTorStatusField.COLOR: "#AF0000",
        TcplTorStatusField.STATUS_TEXT: """<p><b>Tor Controller Not
Constructed</b></p>
<p>This is very likely because you have a <i>DisableNetwork 1</i> line in
torrc.</p>
<p>Remove or comment it out and restart Tor.</p>""",
    },
}


## The only field we could reasonably remove from this is bridge_type_set, and
## then we'd have to recalculate it from bridge_line_list when we need it.
# pylint: disable=too-many-instance-attributes
@dataclass
class TcplTorConfInfo:
    """
    Tor configuration info relevant to Tor Control Panel.
    """

    ## REMINDER: It is possible to configure multiple Tor bridges at once. Both
    ## Tor Control Panel and Anon Connection Wizard can only show one Tor
    ## bridge type, and fall back to displaying "Custom bridges" if multiple
    ## bridge types are configured at once.
    network_enabled: bool | None
    bridges_enabled: bool | None
    bridge_type_set: set[str]
    bridge_line_list: list[str]
    proxy_type: str | None
    proxy_host: str | None
    proxy_port: int | None
    proxy_username: str | None
    proxy_password: str | None

    def __repr__(self) -> str:
        ## Redact proxy_password so printing / logging this object cannot leak
        ## the credential (CWE-532). The development trace in
        ## tor_control_panel.py prints this object, and stdout/stderr of a
        ## .desktop-launched GUI is captured by the systemd user journal. None
        ## stays visible so "is a password set?" survives; a set value is
        ## masked. Only __repr__ is redacted: field access (torrc generation),
        ## __eq__ and the fields themselves are untouched.
        password_repr: str = (
            "None" if self.proxy_password is None else "'[REDACTED]'"
        )
        return (
            f"{type(self).__name__}("
            f"network_enabled={self.network_enabled!r}, "
            f"bridges_enabled={self.bridges_enabled!r}, "
            f"bridge_type_set={self.bridge_type_set!r}, "
            f"bridge_line_list={self.bridge_line_list!r}, "
            f"proxy_type={self.proxy_type!r}, "
            f"proxy_host={self.proxy_host!r}, "
            f"proxy_port={self.proxy_port!r}, "
            f"proxy_username={self.proxy_username!r}, "
            f"proxy_password={password_repr})"
        )


tcpl_blank_tor_conf_info: TcplTorConfInfo = TcplTorConfInfo(
    network_enabled=None,
    bridges_enabled=None,
    bridge_type_set=set(),
    bridge_line_list=[],
    proxy_type=None,
    proxy_host=None,
    proxy_port=None,
    proxy_username=None,
    proxy_password=None,
)


tcpl_torrc_header: str = """\
## This file is generated by and should ONLY be used by tor-control-panel.
## User configuration should go to /usr/local/etc/torrc.d/50_user.conf, not
## here, because:
##   1. This file will be overwritten automatically by Tor Control Panel and
##      Anon Connection Wizard.
##   2. Even a single character change in this file may cause errors.
## However, you may delete this file to undo all Tor configuration set by Tor
## Control Panel and Anon Connection Wizard.
"""


def tcpl_get_privileged_task(task_name: str) -> list[str]:
    """
    Gets the command and arguments to pass to it to run a specified privileged
    command.
    """

    global tcpl_priv_executor

    if tcpl_priv_executor is None:
        for priv_executor_candidate in tcpl_priv_executor_map:
            if os.access(priv_executor_candidate, os.X_OK):
                tcpl_priv_executor = priv_executor_candidate
                break

    if tcpl_priv_executor is None:
        print(
            "ERROR: Could not find a privileged execution tool! Searched for "
            + "tools: "
            + ", ".join(list(tcpl_priv_executor_map.keys())),
            file=sys.stderr,
        )
        sys.exit(1)

    executor_map: dict[str, list[str]] = tcpl_priv_executor_map[
        tcpl_priv_executor
    ]
    if task_name not in executor_map:
        print(
            f"ERROR: Unknown task name '{task_name}' for executor "
            + f"'{tcpl_priv_executor}'!",
            file=sys.stderr,
        )
        sys.exit(1)

    executor_param_list: list[str] = [tcpl_priv_executor]
    executor_param_list.extend(executor_map[task_name])
    return executor_param_list


def tcpl_run_privileged_task_async(task_name: str) -> subprocess.Popen[str]:
    """
    Runs a privileged task asynchronously and returns the running process.
    """

    # pylint: disable=consider-using-with
    run_proc_obj: subprocess.Popen[str] = subprocess.Popen(
        tcpl_get_privileged_task(task_name),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
    )

    return run_proc_obj


def tcpl_run_privileged_task_sync(
    task_name: str,
) -> subprocess.CompletedProcess[str]:
    """
    Runs a privileged task and returns the result.
    """

    completed_process_obj: subprocess.CompletedProcess[str] = subprocess.run(
        tcpl_get_privileged_task(task_name),
        check=False,
        capture_output=True,
        encoding="utf-8",
    )
    return completed_process_obj


def tcpl_tor_config_sane() -> tuple[bool, str | None]:
    """
    Ensures that Tor is configured in a way that allows these apps to function.
    Will exit the script with an error message if Tor is misconfigured. Returns
    True if the configuration is good, False otherwise. If False is returned,
    the output of the tor-config-sane action will be returned.
    """

    check_proc_result: subprocess.CompletedProcess[str] = (
        tcpl_run_privileged_task_sync("tor-config-sane")
    )
    if check_proc_result.returncode == 0:
        return (True, None)

    error_str: str = check_proc_result.stdout + check_proc_result.stderr
    return (False, error_str)


# pylint: disable=too-many-return-statements, too-many-branches
def tcpl_make_tor_conf_info_sane(
    tor_conf_info: TcplTorConfInfo, proxy_auth_type: str | None = None
) -> TcplTorConfInfo | str:
    """
    Validates tor_conf_info and adjusts its values to be internally consistent
    if needed. If the object has issues that cannot be fixed, returns a string
    describing what is wrong.
    """

    if proxy_auth_type is None:
        proxy_auth_type = tor_conf_info.proxy_type

    out_tor_conf_info: TcplTorConfInfo = copy.deepcopy(tor_conf_info)

    ## If bridges aren't enabled, ignore them.
    if not out_tor_conf_info.bridges_enabled:
        out_tor_conf_info.bridge_type_set.clear()
        out_tor_conf_info.bridge_line_list.clear()

    ## Canonicalize each bridge line's whitespace the way Tor's own tokenizer
    ## does: strip the ends and collapse interior runs of ASCII spaces to a
    ## single space (dropping the empty tokens they create). This is the one
    ## place the stored line is rewritten, so every later parse site -- the
    ## bridge-type check below, tcpl_serialize_torrc, tcpl_adjust_etc_resolv_conf,
    ## and the torrc reloader -- then reads token[1] as the transport Tor will
    ## actually use, and an interior double space the GUI produced survives as a
    ## valid, canonical directive instead of a desynchronized split. NOT
    ## str.split() (no arg): that also splits on U+00A0, which Tor keeps literal.
    for idx, bridge_line in enumerate(out_tor_conf_info.bridge_line_list):
        out_tor_conf_info.bridge_line_list[idx] = " ".join(
            token for token in bridge_line.strip().split(" ") if token
        )

    ## Don't allow unrecognized proxy or bridge types.
    for bridge_type in out_tor_conf_info.bridge_type_set:
        if bridge_type not in tcpl_bridge_type_list[1:-1]:
            return f"Unrecognized bridge type '{bridge_type}' found!"
    if (
        out_tor_conf_info.proxy_type is not None
        and out_tor_conf_info.proxy_type not in tcpl_proxy_type_list[1:]
    ):
        return (
            f"Unrecognized proxy type '{out_tor_conf_info.proxy_type}' found! "
            + "This should never happen, please report this bug!"
        )

    ## Don't allow mismatched proxy_type and proxy_auth_type.
    if (
        out_tor_conf_info.proxy_type is None and proxy_auth_type is not None
    ) or (
        proxy_auth_type is not None
        ## out_tor_conf_info.proxy_type is certainly set if we get this far.
        and out_tor_conf_info.proxy_type != proxy_auth_type
    ):
        return "Mismatch between proxy type and proxy auth type!"

    ## Don't allow mismatched bridge type info.
    for bridge_line in out_tor_conf_info.bridge_line_list:
        bridge_bit_list: list[str] = bridge_line.split(" ")
        assert len(bridge_bit_list) > 1
        if bridge_bit_list[1] not in out_tor_conf_info.bridge_type_set:
            return (
                "Bridge line for unconfigured bridge type "
                + f"'{bridge_bit_list[1]}' found!"
            )

    ## Don't allow a SOCKS5 username without a password, or vice-versa. Also
    ## disallow overly long SOCKS5 credentials.
    if proxy_auth_type == "SOCKS5":
        if (
            tor_conf_info.proxy_username is None
            and tor_conf_info.proxy_password is not None
        ):
            return "SOCKS5 password present without username!"
        if (
            tor_conf_info.proxy_username is not None
            and tor_conf_info.proxy_password is None
        ):
            return "SOCKS5 username present without password!"
        if (
            tor_conf_info.proxy_username is not None
            and not 1 <= len(tor_conf_info.proxy_username) <= 255
        ):
            return "SOCKS5 username too long!"
        if (
            tor_conf_info.proxy_password is not None
            and not 1 <= len(tor_conf_info.proxy_password) <= 255
        ):
            return "SOCKS5 password too long!"

    return out_tor_conf_info


def tcpl_default_port_for_protocol(protocol: str) -> int:
    """
    Returns the default port number for a proxy protocol.
    """

    match protocol:
        case "HTTP / HTTPS":
            return 443
        case "SOCKS4" | "SOCKS5":
            return 1080
        case _:
            raise ValueError(f"Unrecognized protocol '{protocol}'!")


## Config parser, splitting up would make it less readable.
## TODO: Consider making it less painful to change our proxy name strings like
## "HTTP / HTTPS" in the future.
# pylint: disable=too-many-return-statements, too-many-branches, too-many-statements
def tcpl_parse_torrc(
    torrc_file: Path = tcpl_torrc_file,
) -> TcplTorConfInfo | str:
    """
    Parses the Tor Control Panel torrc file. Note that this does NOT include
    information about any other configuration files, including files that may
    override Tor Control Panel's file. If the file is not valid, returns a
    string indicating what is wrong.
    """

    proxy_auth_type: str | None = None
    tor_conf_info: TcplTorConfInfo | str = copy.deepcopy(
        tcpl_blank_tor_conf_info
    )
    assert isinstance(tor_conf_info, TcplTorConfInfo)

    if not torrc_file.is_file():
        return (
            f"Cannot read Tor configuration, file '{str(torrc_file)}' does "
            + "not exist!"
        )

    comment_re: re.Pattern[str] = re.compile(r"\s*#")
    torrc_contents: str = torrc_file.read_text(encoding="utf-8")
    for torrc_line in torrc_contents.split("\n"):
        if comment_re.match(torrc_line):
            continue
        torrc_line = torrc_line.strip()
        if torrc_line == "":
            continue
        ## Not all torrc options can be safely split this way, some of them use
        ## quoted values. However, all the options we care about can be safely
        ## split this way.
        torrc_bit_list: list[str] = torrc_line.split(" ")

        match torrc_bit_list[0]:
            case "DisableNetwork":
                if len(torrc_bit_list) != 2:
                    return "Invalid number of arguments for DisableNetwork!"
                if tor_conf_info.network_enabled is not None:
                    return "Multiple DisableNetwork lines found!"
                match torrc_bit_list[1]:
                    case "0":
                        tor_conf_info.network_enabled = True
                    case "1":
                        tor_conf_info.network_enabled = False
                    case _:
                        return (
                            "Unexpected DisableNetwork value "
                            + f"'{torrc_bit_list[1]}'!"
                        )
            case "UseBridges":
                if len(torrc_bit_list) != 2:
                    return "Invalid number of arguments for UseBridges!"
                if tor_conf_info.bridges_enabled is not None:
                    return "Multiple UseBridges lines found!"
                match torrc_bit_list[1]:
                    case "0":
                        tor_conf_info.bridges_enabled = False
                    case "1":
                        tor_conf_info.bridges_enabled = True
                    case _:
                        return (
                            "Unexpected UseBridges value "
                            + f"'{torrc_bit_list[1]}'!"
                        )
            case "ClientTransportPlugin":
                if not len(torrc_bit_list) > 1:
                    return "Insufficient arguments for ClientTransportPlugin!"
                transport_name: str = torrc_bit_list[1]
                ## Only transports the panel itself emits are valid. Reject
                ## any unknown transport, and pin the command (the exec path)
                ## to the exact string the panel writes, so an attacker-chosen
                ## `exec /tmp/evil` cannot ride in on a ClientTransportPlugin
                ## line (config injection -> Tor launches an arbitrary binary).
                if transport_name not in tcpl_bridge_transport_dict:
                    return (
                        "Unrecognized ClientTransportPlugin transport "
                        + f"'{transport_name}'!"
                    )
                transport_command: str = " ".join(torrc_bit_list[2:])
                if (
                    transport_command
                    != tcpl_bridge_transport_dict[transport_name]
                ):
                    return (
                        "Unexpected ClientTransportPlugin command for "
                        + f"transport '{transport_name}'!"
                    )
                tor_conf_info.bridge_type_set.add(transport_name)
            case "Bridge":
                if not len(torrc_bit_list) > 1:
                    return "Insufficient arguments for Bridge line!"
                tor_conf_info.bridge_line_list.append(torrc_line)
            case "HTTPSProxy" | "Socks4Proxy" | "Socks5Proxy":
                if not len(torrc_bit_list) == 2:
                    return (
                        "Invalid number of arguments for "
                        + f"{torrc_bit_list[0]}!"
                    )
                if tor_conf_info.proxy_type is not None:
                    return "Multiple proxies configured!"
                match torrc_bit_list[0]:
                    case "HTTPSProxy":
                        tor_conf_info.proxy_type = "HTTP / HTTPS"
                    case "Socks4Proxy":
                        tor_conf_info.proxy_type = "SOCKS4"
                        ## Suppresses any kind of proxy authentication setting
                        ## being specified since SOCKS4 does not support
                        ## authentication.
                        proxy_auth_type = "SOCKS4"
                    case "Socks5Proxy":
                        tor_conf_info.proxy_type = "SOCKS5"
                tor_conf_info.proxy_port = tcpl_default_port_for_protocol(
                    tor_conf_info.proxy_type
                )
                ## TODO: Consider validating hostnames / IP addresses here.
                host_str: str = torrc_bit_list[1]
                host_bit_list: list[str] = host_str.split(":")
                if len(host_bit_list) > 1:
                    try:
                        tor_conf_info.proxy_port = int(host_bit_list[-1])
                        host_str = ":".join(host_bit_list[:-1])
                    except Exception:
                        ## The bit after the last colon wasn't a port number.
                        ## Might be part of an IPv6 address, so ignore.
                        pass
                tor_conf_info.proxy_host = host_str
            case "HTTPSProxyAuthenticator":
                if not len(torrc_bit_list) == 2:
                    return (
                        "Invalid number of arguments for "
                        + "HTTPSProxyAuthenticator!"
                    )
                if proxy_auth_type is not None:
                    return (
                        "Proxy authentication configured multiple times, or "
                        + "when inappropriate!"
                    )
                auth_info: str = " ".join(torrc_bit_list[1:])
                auth_bit_list: list[str] = auth_info.split(":", maxsplit=1)
                if len(auth_bit_list) != 2:
                    return (
                        "No password provided to " + "HTTPSProxyAuthenticator!"
                    )
                proxy_auth_type = "HTTP / HTTPS"
                tor_conf_info.proxy_username = auth_bit_list[0]
                tor_conf_info.proxy_password = auth_bit_list[1]
            case "Socks5ProxyUsername":
                if not len(torrc_bit_list) == 2:
                    return (
                        "Invalid number of arguments for "
                        + "Socks5ProxyUsername!"
                    )
                ## We have to tolerate proxy_auth_type already being set to
                ## SOCKS5 since Tor uses separate config options for SOCKS5
                ## username and password.
                if proxy_auth_type is not None and proxy_auth_type != "SOCKS5":
                    return (
                        "Proxy authentication configured multiple times, or "
                        + "when inappropriate!"
                    )
                if tor_conf_info.proxy_username is not None:
                    return "Proxy authentication configured multiple times!"
                proxy_auth_type = "SOCKS5"
                tor_conf_info.proxy_username = " ".join(torrc_bit_list[1:])
            case "Socks5ProxyPassword":
                if not len(torrc_bit_list) == 2:
                    return (
                        "Invalid number of arguments for "
                        + "Socks5ProxyPassword!"
                    )
                if proxy_auth_type is not None and proxy_auth_type != "SOCKS5":
                    return (
                        "Proxy authentication configured multiple times, or "
                        + "when inappropriate!"
                    )
                if tor_conf_info.proxy_password is not None:
                    return "Proxy authentication configured multiple times!"
                proxy_auth_type = "SOCKS5"
                tor_conf_info.proxy_password = " ".join(torrc_bit_list[1:])
            case _:
                return f"Unrecognized config command '{torrc_bit_list[0]}'!"

    tor_conf_info = tcpl_make_tor_conf_info_sane(tor_conf_info, proxy_auth_type)

    return tor_conf_info


## Fields the client sends to the privileged generator. bridges_enabled and
## bridge_type_set are intentionally NOT transmitted: the generator derives
## them from the bridge line list, so the client cannot assert an inconsistent
## pair.
tcpl_payload_field_list: list[str] = [
    "network_enabled",
    "bridge_line_list",
    "proxy_type",
    "proxy_host",
    "proxy_port",
    "proxy_username",
    "proxy_password",
]


def tcpl_field_has_torrc_unsafe_char(value: str) -> bool:
    """
    Reports whether a string carries a character Tor would treat specially when
    the panel re-emits it into a torrc line, so the written file would mean
    something other than the client's typed value:
      - a control character (newline/CR/NUL/tab/...) could inject a second
        directive;
      - '#' anywhere starts a comment, silently TRUNCATING the rest of the
        line (a host, a credential, or a bridge's trailing options vanish).
    Two more are special only by POSITION; an interior one is literal to Tor
    and MUST be preserved (e.g. a `DOMAIN\\user` SOCKS5 name, or `ab"cd`), so
    reject only the dangerous position:
      - a TRAILING '\\' is a line continuation that splices the next line in,
        producing a file Tor refuses to load;
      - a LEADING '"' opens a quoted, C-escaped value and re-lexes it (an
        unterminated quote makes the file unloadable).
    Reject these at the write boundary rather than install a torrc Tor reads
    differently than intended.
    """

    if any(
        ord(char) < 0x20 or ord(char) == 0x7F or char == "#"
        for char in value
    ):
        return True
    ## Judge the position hazards (trailing '\', leading '"') on the STRIPPED
    ## form, because the stripped form is what round-trips: make-sane strips a
    ## bridge line before writing it, and the reloader strips every torrc line it
    ## reads back (tcpl_parse_torrc). So a hazard masked by surrounding
    ## whitespace -- including a Unicode space str.strip() removes but Tor does
    ## not (U+00A0) -- re-appears on the written or reloaded line and must be
    ## caught. A non-ASCII-padded value is independently refused downstream by
    ## the writer's unicode-show, so judging the raw form would only accept here
    ## what the pipeline rejects later (or reloads as a bare trailing '\'). The
    ## control-char/'#' check stays on the raw value: an interior one is unsafe
    ## regardless of position.
    stripped: str = value.strip()
    return stripped.endswith("\\") or stripped.startswith('"')


def tcpl_serialize_torrc(tor_conf_info: TcplTorConfInfo) -> str:
    """
    Builds the Tor Control Panel torrc text from already-validated conf info.
    Runs privileged (the generator), NOT in the unprivileged client: the
    ClientTransportPlugin command is taken from tcpl_bridge_transport_dict
    keyed by the bridge type, so an attacker-chosen exec path can never appear
    in the output.
    """

    ## REMINDER: This routine intentionally ignores
    ## tor_conf_info.bridges_enabled. Bridges are considered enabled if there
    ## are bridge lines available.
    ##
    ## REMINDER: This routine intentionally ignores
    ## tor_conf_info.bridge_type_set. Client transport plugins are configured
    ## based on the bridge types specified in the bridge line list.

    torrc_contents: str = f"""{tcpl_torrc_header}
DisableNetwork {"0"
if tor_conf_info.network_enabled
or tor_conf_info.network_enabled is None
else "1"}
UseBridges {"1" if len(tor_conf_info.bridge_line_list) > 0 else "0"}
"""

    seen_bridge_type_list: list[str] = []
    client_transport_block: str = ""
    bridge_block: str = ""
    for bridge_line in tor_conf_info.bridge_line_list:
        bridge_bit_list: list[str] = bridge_line.split(" ", maxsplit=2)
        bridge_type: str = bridge_bit_list[1]
        assert bridge_type in tcpl_bridge_transport_dict
        if bridge_type not in seen_bridge_type_list:
            seen_bridge_type_list.append(bridge_type)
            client_transport_block += f"""\
ClientTransportPlugin {bridge_type} {tcpl_bridge_transport_dict[bridge_type]}
"""
        bridge_block += f"{bridge_line}\n"
    torrc_contents += f"{client_transport_block}{bridge_block}"
    match tor_conf_info.proxy_type:
        case "HTTP / HTTPS":
            assert tor_conf_info.proxy_host is not None
            assert tor_conf_info.proxy_port is not None
            torrc_contents += f"""\
HTTPSProxy {tor_conf_info.proxy_host}:{str(tor_conf_info.proxy_port)}
"""
            if (
                tor_conf_info.proxy_username is not None
                or tor_conf_info.proxy_password is not None
            ):
                torrc_contents += f"""\
HTTPSProxyAuthenticator {tor_conf_info.proxy_username
if tor_conf_info.proxy_username is not None
else ""}:{tor_conf_info.proxy_password
if tor_conf_info.proxy_password is not None
else ""}
"""
        case "SOCKS4":
            assert tor_conf_info.proxy_host is not None
            assert tor_conf_info.proxy_port is not None
            torrc_contents += f"""\
Socks4Proxy {tor_conf_info.proxy_host}:{str(tor_conf_info.proxy_port)}
"""
        case "SOCKS5":
            assert tor_conf_info.proxy_host is not None
            assert tor_conf_info.proxy_port is not None
            torrc_contents += f"""\
Socks5Proxy {tor_conf_info.proxy_host}:{str(tor_conf_info.proxy_port)}
"""
            if (
                tor_conf_info.proxy_username is not None
                and tor_conf_info.proxy_password is not None
            ):
                torrc_contents += f"""\
Socks5ProxyUsername {tor_conf_info.proxy_username}
Socks5ProxyPassword {tor_conf_info.proxy_password}
"""

    return torrc_contents


def tcpl_marshal_tor_conf_info(tor_conf_info: TcplTorConfInfo) -> str:
    """
    Serializes conf info to the JSON payload the client sends to the privileged
    generator. Only structured, typed fields cross the privilege boundary --
    never torrc text -- so the privileged side, not the client, decides what
    torrc directives get written.
    """

    payload: dict[str, object] = {
        field_name: getattr(tor_conf_info, field_name)
        for field_name in tcpl_payload_field_list
    }
    return json.dumps(payload)


def tcpl_unmarshal_tor_conf_info(payload: str) -> TcplTorConfInfo | str:
    """
    Rebuilds conf info from an UNTRUSTED client JSON payload, strictly checking
    every field's type and rejecting any string that carries a control
    character (a directive-injection attempt). bridges_enabled and
    bridge_type_set are DERIVED from the bridge line list, never taken from the
    client. Returns an error string on any problem.
    """

    try:
        raw_payload: object = json.loads(payload)
    except (ValueError, TypeError) as parse_exc:
        return f"Malformed configuration payload: {parse_exc}"
    if not isinstance(raw_payload, dict):
        return "Configuration payload is not an object!"
    if set(raw_payload.keys()) != set(tcpl_payload_field_list):
        return "Configuration payload has unexpected fields!"

    network_enabled: object = raw_payload["network_enabled"]
    if network_enabled is not None and not isinstance(network_enabled, bool):
        return "Field 'network_enabled' must be a boolean or null!"

    bridge_line_list: object = raw_payload["bridge_line_list"]
    if not isinstance(bridge_line_list, list):
        return "Field 'bridge_line_list' must be a list!"
    bridge_type_set: set[str] = set()
    for bridge_line in bridge_line_list:
        if not isinstance(bridge_line, str):
            return "Field 'bridge_line_list' must contain only strings!"
        if tcpl_field_has_torrc_unsafe_char(bridge_line):
            return "Bridge line contains a torrc-unsafe character!"
        ## Tokenize the STRIPPED form (what make-sane writes) the way Tor does:
        ## collapse runs of ASCII spaces and DROP the empty tokens they produce
        ## (Tor's SPLIT_IGNORE_BLANK). An interior double space is then accepted
        ## (Tor accepts it), while a leading/trailing/missing token can neither
        ## inflate the count nor shift the transport index. Tab/newline are
        ## already rejected as control chars, so only ASCII spaces reach here --
        ## do NOT use str.split() (no arg): it also breaks on U+00A0, which Tor
        ## does not treat as whitespace, desynchronizing the tokens from Tor's.
        bridge_bit_list: list[str] = [
            token for token in bridge_line.strip().split(" ") if token
        ]
        ## A bridge line is re-emitted VERBATIM, so it must be a real `Bridge`
        ## directive -- otherwise a client could smuggle any directive whose
        ## second token is a known transport, above all a second
        ## `ClientTransportPlugin ... exec <attacker path>`, past the pinned
        ## line the generator writes. Check the length first so the index reads
        ## below are safe on a too-short (or empty) token list.
        if len(bridge_bit_list) < 3 or bridge_bit_list[0] != "Bridge":
            return "Bridge line is not a well-formed Bridge directive!"
        bridge_type_set.add(bridge_bit_list[1])

    proxy_type: object = raw_payload["proxy_type"]
    if proxy_type is not None and (
        not isinstance(proxy_type, str)
        or proxy_type not in tcpl_proxy_type_list[1:]
    ):
        return "Field 'proxy_type' is not a recognized proxy type!"

    proxy_port: object = raw_payload["proxy_port"]
    if proxy_port is not None and (
        not isinstance(proxy_port, int)
        or isinstance(proxy_port, bool)
        or not 1 <= proxy_port <= 65535
    ):
        return "Field 'proxy_port' must be a port number or null!"

    for str_field_name in (
        "proxy_host",
        "proxy_username",
        "proxy_password",
    ):
        str_field_value: object = raw_payload[str_field_name]
        if str_field_value is None:
            continue
        if not isinstance(str_field_value, str):
            return f"Field '{str_field_name}' must be a string or null!"
        if tcpl_field_has_torrc_unsafe_char(str_field_value):
            return f"Field '{str_field_name}' contains a torrc-unsafe character!"
        ## Each of these is written as a single torrc-directive value
        ## (`Socks5ProxyUsername <v>`, `HTTPSProxy <host>:<port>`, ...). A
        ## space splits that into extra tokens: Tor accepts it, but the
        ## panel's reader then rejects the line and loses the value on reload,
        ## so refuse it at the write boundary rather than install an unreadable
        ## file.
        if " " in str_field_value:
            return f"Field '{str_field_name}' must not contain a space!"

    return TcplTorConfInfo(
        network_enabled=network_enabled,
        bridges_enabled=len(bridge_line_list) > 0,
        bridge_type_set=bridge_type_set,
        bridge_line_list=list(bridge_line_list),
        proxy_type=proxy_type,
        proxy_host=raw_payload["proxy_host"],
        proxy_port=proxy_port,
        proxy_username=raw_payload["proxy_username"],
        proxy_password=raw_payload["proxy_password"],
    )


def tcpl_write_torrc(tor_conf_info: TcplTorConfInfo) -> None:
    """
    Pushes the Tor configuration to the privileged generator over the
    root-owned comm FIFO as a structured JSON payload. The privileged side
    validates it and generates the torrc; this unprivileged client never sends
    torrc text.
    """

    payload: str = tcpl_marshal_tor_conf_info(tor_conf_info)

    write_exec_obj: subprocess.Popen[str] = tcpl_run_privileged_task_async(
        "tcp-write-torrc"
    )
    try:
        fifo_wait_count: int = 0
        ## Technically this should be a tri-state but this is easier.
        fifo_found: bool = False
        fifo_writable: bool = False
        while fifo_wait_count < 10:
            time.sleep(0.1)
            fifo_wait_count += 1
            if tcpl_torrc_comm_fifo.is_fifo():
                fifo_found = True
                if os.access(tcpl_torrc_comm_fifo, os.W_OK):
                    fifo_writable = True
                    break
        if not fifo_found:
            raise FileNotFoundError(
                f"No comm FIFO at '{str(tcpl_torrc_comm_fifo)}'!"
            )
        if not fifo_writable:
            raise PermissionError(
                f"Cannot write to comm FIFO at '{str(tcpl_torrc_comm_fifo)}'!"
            )
        tcpl_torrc_comm_fifo.write_text(payload, encoding="utf-8")

        stdout_data: str
        stderr_data: str
        try:
            stdout_data, stderr_data = write_exec_obj.communicate(timeout=1)
        except Exception:
            # pylint: disable=raise-missing-from
            raise RuntimeError("Torrc file write timed out!")
        if write_exec_obj.returncode != 0:
            raise RuntimeError(
                f"Torrc file write failed: {stdout_data + stderr_data}"
            )
    finally:
        write_exec_obj.terminate()


def tcpl_adjust_etc_resolv_conf(bridge_line_list: list[str]) -> str | None:
    """
    Enables clearnet DNS resolution in Whonix if necessary for one of the
    chosen bridge types, otherwise disables it. Returns None if successful,
    an error message string otherwise.
    """

    if not whonix_gw_flag_file.is_file():
        return None

    do_enable_clearnet_dns: bool = False
    for bridge_line in bridge_line_list:
        bridge_bit_list: list[str] = bridge_line.split(" ", maxsplit=2)
        assert len(bridge_bit_list) > 1
        bridge_type: str = bridge_bit_list[1]
        if bridge_type in tcpl_clearnet_dns_bridge_type_list:
            do_enable_clearnet_dns = True
            break

    dns_adjust_info: subprocess.CompletedProcess[str]
    if do_enable_clearnet_dns:
        dns_adjust_info = tcpl_run_privileged_task_sync("anon-dns-add")
    else:
        dns_adjust_info = tcpl_run_privileged_task_sync("anon-dns-remove")

    if dns_adjust_info.returncode == 0:
        return None
    return dns_adjust_info.stdout + dns_adjust_info.stderr


## Tor's config file starts each bridge line with the configuration command
## 'Bridge', but the bridge lines supplied by BridgesDB do not start with
## 'Bridge'. Therefore we must convert between the two forms as needed.
def tcpl_bridge_lines_add_prefix(bridge_line_list: list[str]) -> list[str]:
    """
    Adds 'Bridge' prefixes to each line in bridge_line_list. Raises ValueError
    if a line already contains a prefix.
    """

    out_line_list: list[str] = []
    for bridge_line in bridge_line_list:
        if bridge_line.startswith("Bridge ") and bridge_line != "":
            raise ValueError(
                f"Bridge line '{bridge_line}' already starts with a 'Bridge' "
                + "prefix."
            )
        if bridge_line == "":
            continue
        out_line_list.append(f"Bridge {bridge_line}")
    return out_line_list


def tcpl_bridge_lines_remove_prefix(bridge_line_list: list[str]) -> list[str]:
    """
    Strips 'Bridge' prefixes from each line in bridge_line_list. Raises
    ValueError if a line does not contain a prefix.
    """

    out_line_list: list[str] = []
    for bridge_line in bridge_line_list:
        if not bridge_line.startswith("Bridge ") and bridge_line != "":
            raise ValueError(
                f"Bridge line '{bridge_line}' does not start with a 'Bridge' "
                + "prefix."
            )
        out_line_list.append(bridge_line.removeprefix("Bridge "))
    return out_line_list
