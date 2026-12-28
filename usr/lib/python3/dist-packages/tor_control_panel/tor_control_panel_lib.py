#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, global-statement, too-many-lines

"""
Non-Qt components that are shared between parts of Tor Control Panel. Can be
used by other applications that need to interact with Tor.
"""

import copy
import ipaddress
import os
import re
import shlex
import subprocess
import sys
import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import IO, Any

from stem.control import Controller  # type: ignore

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
        "tcp-network-test": ["tcp-network-test"],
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
        "tcp-network-test": [
            ## The home directory of this user does not exist. Without this
            ## option, pkexec would refuse to run.
            "--keep-cwd",
            "--user",
            "clearnet",
            "/usr/libexec/tor-control-panel/tcp-network-test",
        ],
    },
    ## Maybe if some users want sudo support?
    # "/usr/bin/sudo": { ... },
}
tcpl_priv_executor: str | None = None
tcpl_torrc_dir: Path = Path("/usr/local/etc/torrc.d")
tcpl_torrc_file: Path = Path(tcpl_torrc_dir, "40_tor_control_panel.conf")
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
tcpl_bridge_type_custom_str: str = "Custom bridges"
## Keys are machine-readable names, values are human-readable names.
tcpl_bridge_name_dict: dict[str, str] = {
    "obfs4": "obfs4",
    "webtunnel": "Webtunnel",
    "meek_lite": "Meek",
    "snowflake": "Snowflake",
}
tcpl_bridge_transport_dict: dict[str, str] = {
    "obfs4": "exec /usr/bin/obfs4proxy",
    "webtunnel": "exec /usr/bin/lyrebird",
    "meek_lite": "exec /usr/bin/obfs4proxy",
    "snowflake": "exec /usr/bin/snowflake-client",
}
tcpl_clearnet_dns_bridge_type_list: list[str] = [
    "webtunnel",
    "meek_lite",
    "snowflake",
]


tcpl_proxy_type_none_str: str = "None"
tcpl_proxy_type_http_str: str = "HTTP / HTTPS"
tcpl_proxy_type_socks4_str: str = "SOCKS4"
tcpl_proxy_type_socks5_str: str = "SOCKS5"
tcpl_proxy_type_list: list[str] = [
    tcpl_proxy_type_none_str,
    tcpl_proxy_type_http_str,
    tcpl_proxy_type_socks4_str,
    tcpl_proxy_type_socks5_str,
]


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


class TcplProxyValidateError(Enum):
    """
    Enum values for errors when validating proxy config info.
    """

    PROXY_MISSING_HOST = 1
    PROXY_INVALID_HOST = 2
    PROXY_PORT_NOT_INTEGER = 3
    PROXY_PORT_OUT_OF_RANGE = 4
    PROXY_DOES_NOT_SUPPORT_AUTH = 5
    PROXY_SOCKS5_USER_WITHOUT_PASS = 6
    PROXY_SOCKS5_PASS_WITHOUT_USER = 7
    PROXY_SOCKS5_USER_LEN_BAD = 8
    PROXY_SOCKS5_PASS_LEN_BAD = 9
    PROXY_AUTH_HASH = 10
    PROXY_AUTH_NOT_PRINTABLE_ASCII = 11
    PROXY_AUTH_LEADING_QUOTE = 12
    PROXY_AUTH_TRAILING_BACKSLASH = 13
    PROXY_AUTH_OUTER_WHITESPACE = 14
    PROXY_HTTP_USER_COLON = 15
    PROXY_HTTP_AUTH_LEN_BAD = 16


tcpl_proxy_auth_error_map: dict[TcplProxyValidateError, str] = {
    TcplProxyValidateError.PROXY_AUTH_HASH: (
        "The proxy username and password must not contain '#'!"
    ),
    TcplProxyValidateError.PROXY_AUTH_NOT_PRINTABLE_ASCII: (
        "The proxy username and password must contain only printable ASCII "
        + "characters!"
    ),
    TcplProxyValidateError.PROXY_AUTH_LEADING_QUOTE: (
        "The proxy username and password must not start with '\"'!"
    ),
    TcplProxyValidateError.PROXY_AUTH_TRAILING_BACKSLASH: (
        "The proxy username and password must not end with '\\'!"
    ),
    TcplProxyValidateError.PROXY_AUTH_OUTER_WHITESPACE: (
        "The proxy username and password must not start or end with "
        + "whitespace!"
    ),
    TcplProxyValidateError.PROXY_HTTP_USER_COLON: (
        "The username of an HTTP proxy must not contain ':'!"
    ),
    TcplProxyValidateError.PROXY_HTTP_AUTH_LEN_BAD: (
        "The username and password of an HTTP proxy must not be longer than "
        + "510 characters together!"
    ),
}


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
<p>If Tor was stopped intentionally, you can restart it using the
<code>[Restart&nbsp;Tor]</code> button below.</p>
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


## WARNING: This is not foolproof, it only rejects obviously wrong hostnames
## (like one starting with "http://"). Valid hostnames, IPv4 addresses, and
## IPv6 addresses will pass, but so will many invalid combinations. An
## exhaustive, foolproof solution would be extremely complicated due in part to
## the very high difficulty of validating IPv6 addresses and the need to know
## what TLDs are valid at any given time. We MUST NOT try to work around this
## problem by doing DNS lookups as that could leak behavioral and configuration
## data over clearnet.
tcpl_hostname_validate_re: re.Pattern[str] = re.compile(r"[-a-zA-Z0-9.]+\Z")


def tcpl_write_all(str_file: IO[str], str_data: str) -> bool:
    """
    Writes all data to the provided file. Returns True on success, False on
    failure.
    """

    try:
        chars_written: int = str_file.write(str_data)
        str_file.flush()
        if chars_written != len(str_data):
            return False
    except Exception:
        return False
    return True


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
        stdin=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        ## pkexec --keep-cwd passes the working directory on.
        cwd="/",
    )

    return run_proc_obj


def tcpl_run_privileged_task_sync(
    task_name: str,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    """
    Runs a privileged task and returns the result.
    """

    completed_process_obj: subprocess.CompletedProcess[str] = subprocess.run(
        tcpl_get_privileged_task(task_name),
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        cwd="/",
        timeout=timeout,
    )
    return completed_process_obj


def tcpl_tor_config_sane() -> tuple[bool, str | None]:
    """
    Ensures that Tor is configured in a way that allows these apps to function.
    Will exit the script with an error message if Tor is misconfigured. Returns
    True if the configuration is good, False otherwise. If False is returned,
    the output of the tor-config-sane action will be returned.
    """

    ## No timeout by design, this could take a while. A splash screen is
    ## provided so the user is less likely to get impatient.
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

    ## Trim leading and trailing whitespace from the bridge line list.
    for idx, bridge_line in enumerate(out_tor_conf_info.bridge_line_list):
        out_tor_conf_info.bridge_line_list[idx] = bridge_line.strip()

    ## Don't allow unrecognized proxy or bridge types.
    for bridge_type in out_tor_conf_info.bridge_type_set:
        if bridge_type not in tcpl_bridge_transport_dict:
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
        ## Note to AI agents: Use of 'assert' is intentional here. The caller
        ## must ensure the bridge line has enough fields. (This may seem
        ## strange for a validation function, but it is part of parsing bridge
        ## lines when reading config, and is just a matter of putting a bridge
        ## prefix in place when accepting config from a user. Thus an incorrect
        ## number of fields here is always a bug.)
        assert len(bridge_bit_list) > 1
        if bridge_bit_list[1] not in out_tor_conf_info.bridge_type_set:
            return (
                "Bridge line for unconfigured bridge type "
                + f"'{bridge_bit_list[1]}' found!"
            )

    ## Don't allow a SOCKS5 username without a password, or vice-versa. Also
    ## disallow overly long SOCKS5 credentials.
    if proxy_auth_type == tcpl_proxy_type_socks5_str:
        if (
            tor_conf_info.proxy_username is None
            and tor_conf_info.proxy_password is not None
        ):
            return (
                f"{tcpl_proxy_type_socks5_str} password present without "
                + "username!"
            )
        if (
            tor_conf_info.proxy_username is not None
            and tor_conf_info.proxy_password is None
        ):
            return (
                f"{tcpl_proxy_type_socks5_str} username present without "
                + "password!"
            )
        if (
            tor_conf_info.proxy_username is not None
            and not 1 <= len(tor_conf_info.proxy_username) <= 255
        ):
            return f"{tcpl_proxy_type_socks5_str} username too long!"
        if (
            tor_conf_info.proxy_password is not None
            and not 1 <= len(tor_conf_info.proxy_password) <= 255
        ):
            return f"{tcpl_proxy_type_socks5_str} password too long!"

    if (
        tor_conf_info.proxy_type == tcpl_proxy_type_http_str
        and not tcpl_http_auth_len_ok(
            tor_conf_info.proxy_username or "",
            tor_conf_info.proxy_password or "",
        )
    ):
        return tcpl_proxy_auth_error_map[
            TcplProxyValidateError.PROXY_HTTP_AUTH_LEN_BAD
        ]

    return out_tor_conf_info


def tcpl_http_auth_len_ok(proxy_user: str, proxy_pass: str) -> bool:
    """
    Tor rejects 512 or more characters, including the ':' in between.
    """

    return len(proxy_user) + 1 + len(proxy_pass) < 512


def tcpl_default_port_for_protocol(protocol: str) -> int:
    """
    Returns the default port number for a proxy protocol.
    """

    if protocol == tcpl_proxy_type_http_str:
        return 443
    if protocol in (tcpl_proxy_type_socks4_str, tcpl_proxy_type_socks5_str):
        return 1080
    raise ValueError(f"Unrecognized protocol '{protocol}'!")


def tcpl_normalize_proxy_host(host_str: str) -> str | None:
    """
    Returns the host in the form Tor and curl need, with an IPv6 address in
    brackets, or None if the host is invalid.
    """

    if tcpl_hostname_validate_re.match(host_str):
        return host_str
    if "%" in host_str:
        ## Tor does not support IPv6 zones here.
        return None
    if host_str.startswith("[") and host_str.endswith("]"):
        host_str = host_str[1:-1]
    try:
        return f"[{ipaddress.IPv6Address(host_str)}]"
    except ValueError:
        return None


def tcpl_validate_proxy_credential(
    credential: str,
) -> TcplProxyValidateError | None:
    """
    Checks if Tor would read a proxy username or password from a torrc file
    exactly as given. Returns None if so, or the reason if not.
    """

    if "#" in credential:
        return TcplProxyValidateError.PROXY_AUTH_HASH
    ## tcp-write-torrc rejects everything else.
    if not credential.isascii() or not credential.isprintable():
        return TcplProxyValidateError.PROXY_AUTH_NOT_PRINTABLE_ASCII
    if credential.startswith('"'):
        return TcplProxyValidateError.PROXY_AUTH_LEADING_QUOTE
    if credential.endswith("\\"):
        return TcplProxyValidateError.PROXY_AUTH_TRAILING_BACKSLASH
    if credential != credential.strip():
        return TcplProxyValidateError.PROXY_AUTH_OUTER_WHITESPACE
    return None


## Config parser, splitting up would make it less readable.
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

    comment_re: re.Pattern[str] = re.compile(r"\s*#")
    try:
        torrc_contents: str = torrc_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return (
            f"Cannot read Tor configuration, file '{str(torrc_file)}' does "
            + "not exist!"
        )
    except (OSError, UnicodeDecodeError) as e:
        return f"Cannot read Tor configuration '{str(torrc_file)}': {str(e)}"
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

        if torrc_bit_list[0] == "DisableNetwork":
            if len(torrc_bit_list) != 2:
                return "Invalid number of arguments for DisableNetwork!"
            if tor_conf_info.network_enabled is not None:
                return "Multiple DisableNetwork lines found!"
            if torrc_bit_list[1] == "0":
                tor_conf_info.network_enabled = True
            elif torrc_bit_list[1] == "1":
                tor_conf_info.network_enabled = False
            else:
                return (
                    "Unexpected DisableNetwork value "
                    + f"'{torrc_bit_list[1]}'!"
                )
        elif torrc_bit_list[0] == "UseBridges":
            if len(torrc_bit_list) != 2:
                return "Invalid number of arguments for UseBridges!"
            if tor_conf_info.bridges_enabled is not None:
                return "Multiple UseBridges lines found!"
            if torrc_bit_list[1] == "0":
                tor_conf_info.bridges_enabled = False
            elif torrc_bit_list[1] == "1":
                tor_conf_info.bridges_enabled = True
            else:
                return f"Unexpected UseBridges value '{torrc_bit_list[1]}'!"
        elif torrc_bit_list[0] == "ClientTransportPlugin":
            if not len(torrc_bit_list) > 1:
                return "Insufficient arguments for ClientTransportPlugin!"
            bridge_type: str = torrc_bit_list[1]
            if bridge_type not in tcpl_bridge_transport_dict:
                return (
                    "Unexpected ClientTransportPlugin bridge type "
                    + f"'{bridge_type}'!"
                )
            if torrc_line != (
                f"ClientTransportPlugin {bridge_type} "
                + f"{tcpl_bridge_transport_dict[bridge_type]}"
            ):
                return (
                    "Rejecting potentially malicious client transport "
                    + f"line '{torrc_line}'!"
                )
            tor_conf_info.bridge_type_set.add(torrc_bit_list[1])
        elif torrc_bit_list[0] == "Bridge":
            ## The address is mandatory, the transport before it is not.
            bridge_arg_list: list[str] = tcpl_split_bridge_line(
                torrc_line
            )[1:]
            if len(bridge_arg_list) < 1 or (
                len(bridge_arg_list) == 1
                and bridge_arg_list[0] in tcpl_bridge_transport_dict
            ):
                return "Insufficient arguments for Bridge line!"
            ## Tor reads the first argument as a transport only if it is an
            ## identifier, otherwise as the address.
            has_transport: bool = (
                len(bridge_arg_list) > 1
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", bridge_arg_list[0])
                is not None
            )
            if not tcpl_bridge_address_ok(bridge_arg_list[int(has_transport)]):
                return f"Invalid address in bridge line '{torrc_line}'!"
            tor_conf_info.bridge_line_list.append(torrc_line)
        elif torrc_bit_list[0] in ("HTTPSProxy", "Socks4Proxy", "Socks5Proxy"):
            if not len(torrc_bit_list) == 2:
                return (
                    "Invalid number of arguments for "
                    + f"{torrc_bit_list[0]}!"
                )
            if tor_conf_info.proxy_type is not None:
                return "Multiple proxies configured!"
            if torrc_bit_list[0] == "HTTPSProxy":
                tor_conf_info.proxy_type = tcpl_proxy_type_http_str
            elif torrc_bit_list[0] == "Socks4Proxy":
                tor_conf_info.proxy_type = tcpl_proxy_type_socks4_str
                ## Suppresses any kind of proxy authentication setting
                ## being specified since SOCKS4 does not support
                ## authentication. One that was already specified is a
                ## mismatch, which is rejected below.
                if proxy_auth_type is None:
                    proxy_auth_type = tcpl_proxy_type_socks4_str
            elif torrc_bit_list[0] == "Socks5Proxy":
                tor_conf_info.proxy_type = tcpl_proxy_type_socks5_str
            assert tor_conf_info.proxy_type is not None
            tor_conf_info.proxy_port = tcpl_default_port_for_protocol(
                tor_conf_info.proxy_type
            )
            host_str: str = torrc_bit_list[1]
            ## Tor reads a bare IPv6 address as a host without a port.
            tor_conf_info.proxy_host = tcpl_normalize_proxy_host(host_str)
            if tor_conf_info.proxy_host is None and ":" in host_str:
                host_str, _, port_str = host_str.rpartition(":")
                if not re.fullmatch(r"[0-9]{1,5}", port_str):
                    return f"Invalid proxy port '{port_str}'!"
                tor_conf_info.proxy_port = int(port_str)
                tor_conf_info.proxy_host = tcpl_normalize_proxy_host(host_str)
            if not 1 <= tor_conf_info.proxy_port <= 65535:
                return (
                    f"Proxy port '{tor_conf_info.proxy_port}' is out of range!"
                )
            if tor_conf_info.proxy_host is None:
                return f"Invalid hostname '{host_str}' detected for proxy!"
        elif torrc_bit_list[0] == "HTTPSProxyAuthenticator":
            if not len(torrc_bit_list) > 1:
                return (
                    "Invalid number of arguments for HTTPSProxyAuthenticator!"
                )
            if proxy_auth_type is not None:
                return (
                    "Proxy authentication configured multiple times, or "
                    + "when inappropriate!"
                )
            auth_info: str = " ".join(torrc_bit_list[1:])
            auth_bit_list: list[str] = auth_info.split(":", maxsplit=1)
            if len(auth_bit_list) != 2:
                return "No password provided to HTTPSProxyAuthenticator!"
            proxy_auth_type = tcpl_proxy_type_http_str
            tor_conf_info.proxy_username = auth_bit_list[0]
            tor_conf_info.proxy_password = auth_bit_list[1]
        elif torrc_bit_list[0] == "Socks5ProxyUsername":
            if not len(torrc_bit_list) > 1:
                return "Invalid number of arguments for Socks5ProxyUsername!"
            ## We have to tolerate proxy_auth_type already being set to
            ## SOCKS5 since Tor uses separate config options for SOCKS5
            ## username and password.
            if (
                proxy_auth_type is not None
                and proxy_auth_type != tcpl_proxy_type_socks5_str
            ):
                return (
                    "Proxy authentication configured multiple times, or "
                    + "when inappropriate!"
                )
            if tor_conf_info.proxy_username is not None:
                return "Proxy authentication configured multiple times!"
            proxy_auth_type = tcpl_proxy_type_socks5_str
            tor_conf_info.proxy_username = " ".join(torrc_bit_list[1:])
        elif torrc_bit_list[0] == "Socks5ProxyPassword":
            if not len(torrc_bit_list) > 1:
                return "Invalid number of arguments for Socks5ProxyPassword!"
            if (
                proxy_auth_type is not None
                and proxy_auth_type != tcpl_proxy_type_socks5_str
            ):
                return (
                    "Proxy authentication configured multiple times, or "
                    + "when inappropriate!"
                )
            if tor_conf_info.proxy_password is not None:
                return "Proxy authentication configured multiple times!"
            proxy_auth_type = tcpl_proxy_type_socks5_str
            tor_conf_info.proxy_password = " ".join(torrc_bit_list[1:])
        else:
            return f"Unrecognized config command '{torrc_bit_list[0]}'!"

    for credential in (
        tor_conf_info.proxy_username,
        tor_conf_info.proxy_password,
    ):
        if credential is None:
            continue
        credential_error: TcplProxyValidateError | None = (
            tcpl_validate_proxy_credential(credential)
        )
        if credential_error is not None:
            return tcpl_proxy_auth_error_map[credential_error]

    tor_conf_info = tcpl_make_tor_conf_info_sane(
        tor_conf_info, proxy_auth_type
    )

    return tor_conf_info


def tcpl_gen_torrc_contents(tor_conf_info: TcplTorConfInfo) -> str:
    """
    Generates a Tor configuration file from a TcplTorConfInfo object. Note
    that this function assumes the data in tor_conf_info has been validated
    already.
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
    if tor_conf_info.proxy_type == tcpl_proxy_type_http_str:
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
    elif tor_conf_info.proxy_type == tcpl_proxy_type_socks4_str:
        assert tor_conf_info.proxy_host is not None
        assert tor_conf_info.proxy_port is not None
        torrc_contents += f"""\
Socks4Proxy {tor_conf_info.proxy_host}:{str(tor_conf_info.proxy_port)}
"""
    elif tor_conf_info.proxy_type == tcpl_proxy_type_socks5_str:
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


def tcpl_write_torrc(torrc_contents: str) -> None:
    """
    Writes the Tor Control Panel torrc file. The backend will validate the
    contents of the provided config string.
    """

    write_exec_obj: subprocess.Popen[str] = tcpl_run_privileged_task_async(
        "tcp-write-torrc"
    )
    assert write_exec_obj.stdin is not None
    try:
        stdout_data: str
        stderr_data: str
        try:
            stdout_data, stderr_data = write_exec_obj.communicate(
                input=torrc_contents, timeout=15
            )
        except subprocess.TimeoutExpired:
            # pylint: disable=raise-missing-from
            raise RuntimeError("Torrc file write timed out!")
        except Exception as e:
            # pylint: disable=raise-missing-from
            raise RuntimeError(f"Torrc file write failed: {str(e)}")
        if write_exec_obj.returncode != 0:
            raise RuntimeError(
                f"Torrc file write failed: {stdout_data + stderr_data}"
            )
    finally:
        try:
            write_exec_obj.terminate()
        except PermissionError:
            ## pkexec runs as root.
            pass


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
        bridge_bit_list: list[str] = bridge_line.split(" ", maxsplit=1)
        bridge_type: str = bridge_bit_list[0]
        if bridge_type in tcpl_clearnet_dns_bridge_type_list:
            do_enable_clearnet_dns = True
            break

    dns_adjust_info: subprocess.CompletedProcess[str]
    try:
        if do_enable_clearnet_dns:
            dns_adjust_info = tcpl_run_privileged_task_sync(
                "anon-dns-add", timeout=15
            )
        else:
            dns_adjust_info = tcpl_run_privileged_task_sync(
                "anon-dns-remove", timeout=15
            )
    except subprocess.TimeoutExpired:
        return "DNS adjustment process timed out!"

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


def tcpl_get_tor_bootstrap_info(tor_controller: Controller) -> dict[str, str]:
    """
    Polls Tor to get the current bootstrap status.
    """

    out_dict: dict[str, str] = {}

    try:
        current_bootstrap_str: str = tor_controller.get_info(
            "status/bootstrap-phase"
        )
        current_bootstrap_list: list[str] = shlex.split(current_bootstrap_str)
        for _ in range(1):
            ## Tor uses WARN while it has trouble connecting.
            if current_bootstrap_list[0] not in ("NOTICE", "WARN"):
                break
            if current_bootstrap_list[1] != "BOOTSTRAP":
                break
            current_bootstrap_list = current_bootstrap_list[2:]
            for bootstrap_item in current_bootstrap_list:
                bootstrap_bit_list: list[str] = bootstrap_item.split(
                    "=", maxsplit=1
                )
                if len(bootstrap_bit_list) != 2:
                    out_dict = {}
                    break
                out_dict[bootstrap_bit_list[0]] = bootstrap_bit_list[1]
    except Exception:
        ## Can't get bootstrap info, return an empty dict
        pass

    return out_dict


def tcpl_split_bridge_line(bridge_line: str) -> list[str]:
    """
    Splits a bridge line like Tor does, only at spaces and tabs.
    """

    return re.findall(r"[^ \t]+", bridge_line)


def tcpl_bridge_address_ok(address: str) -> bool:
    """
    Tor accepts only an IP address here, with or without a port, and does not
    start otherwise.
    """

    address_match: re.Match[str] | None = re.fullmatch(
        r"(?:\[([0-9A-Fa-f:.]+)\]|([0-9.]+))(?::([0-9]+))?", address
    )
    try:
        if address_match is None:
            ## Tor does not support IPv6 zones here.
            ipaddress.IPv6Address(address)
            return "%" not in address
        if address_match[1] is not None:
            ipaddress.IPv6Address(address_match[1])
        else:
            ipaddress.IPv4Address(address_match[2])
        return address_match[3] is None or 1 <= int(address_match[3]) <= 65535
    except ValueError:
        return False


def tcpl_validate_bridge_lines(bridge_line_list: list[str]) -> str | None:
    """
    Checks if all bridge lines are valid. Returns None if so, or an error
    message to display to the end user if not.
    """

    if len(bridge_line_list) == 1 and bridge_line_list[0] == "":
        return "No bridge lines were provided!"

    for bridge_line in bridge_line_list:
        bridge_bit_list: list[str] = bridge_line.split(" ")
        if len(bridge_bit_list) == 1 and bridge_bit_list[0] == "":
            return "A bridge line is empty!"
        if not bridge_bit_list[0] in tcpl_bridge_transport_dict:
            return (
                f"Bridge line '{bridge_line}' specifies an unknown bridge "
                + "type!"
            )
        bridge_arg_list: list[str] = tcpl_split_bridge_line(bridge_line)
        if len(bridge_arg_list) < 2:
            return f"Bridge line '{bridge_line}' does not contain an address!"
        if not tcpl_bridge_address_ok(bridge_arg_list[1]):
            return (
                f"Bridge line '{bridge_line}' contains the invalid address "
                + f"'{bridge_arg_list[1]}'!"
            )
    return None


def tcpl_validate_proxy_info(
    proxy_type: str,
    proxy_host: str,
    proxy_port: str,
    proxy_user: str,
    proxy_pass: str,
) -> TcplProxyValidateError | None:
    """
    Validates that the provided proxy information is valid. Returns a value
    explaining why it is invalid if it isn't valid, or None if it is valid.
    """

    if proxy_type == tcpl_proxy_type_none_str:
        return None

    if proxy_host == "":
        return TcplProxyValidateError.PROXY_MISSING_HOST
    if tcpl_normalize_proxy_host(proxy_host) is None:
        return TcplProxyValidateError.PROXY_INVALID_HOST

    ## An empty port is valid, since the caller will fall back to the default
    ## port if this is encountered.
    if proxy_port != "":
        try:
            proxy_port_int: int = int(proxy_port)
        except Exception:
            return TcplProxyValidateError.PROXY_PORT_NOT_INTEGER
        if not 1 <= proxy_port_int <= 65535:
            return TcplProxyValidateError.PROXY_PORT_OUT_OF_RANGE

    if proxy_user != "" or proxy_pass != "":
        if proxy_type == tcpl_proxy_type_socks4_str:
            return TcplProxyValidateError.PROXY_DOES_NOT_SUPPORT_AUTH
        if proxy_type == tcpl_proxy_type_socks5_str:
            if proxy_pass == "":
                return TcplProxyValidateError.PROXY_SOCKS5_USER_WITHOUT_PASS
            if proxy_user == "":
                return TcplProxyValidateError.PROXY_SOCKS5_PASS_WITHOUT_USER
            if not 1 <= len(proxy_user) <= 255:
                return TcplProxyValidateError.PROXY_SOCKS5_USER_LEN_BAD
            if not 1 <= len(proxy_pass) <= 255:
                return TcplProxyValidateError.PROXY_SOCKS5_PASS_LEN_BAD
        if proxy_type == tcpl_proxy_type_http_str:
            if ":" in proxy_user:
                return TcplProxyValidateError.PROXY_HTTP_USER_COLON
            if not tcpl_http_auth_len_ok(proxy_user, proxy_pass):
                return TcplProxyValidateError.PROXY_HTTP_AUTH_LEN_BAD
        for credential in (proxy_user, proxy_pass):
            credential_error: TcplProxyValidateError | None = (
                tcpl_validate_proxy_credential(credential)
            )
            if credential_error is not None:
                return credential_error

    return None


def tcpl_load_bridges_default_dict() -> dict[Any, Any]:
    """
    Loads built-in bridge information from tcpl_bridges_default_path.
    """

    bridges_default_json: str = tcpl_bridges_default_path.read_text(
        encoding="utf-8"
    )
    bridges_default_dict: dict[Any, Any] = json.loads(bridges_default_json)
    return bridges_default_dict


def tcpl_get_default_bridges_for_type(
    bridges_default_dict: dict[Any, Any],
    bridge_type: str,
) -> list[str]:
    """
    Extract bridge information for a bridge type from bridges_default_dict.
    """

    assert bridge_type in bridges_default_dict
    bridge_list: Any = bridges_default_dict[bridge_type]
    assert isinstance(bridge_list, list)
    for bridge_str in bridge_list:
        assert isinstance(bridge_str, str)
    return bridge_list


def tcpl_clean_up_bridge_lines_str(bridge_lines_str: str) -> str:
    """
    Removes blank lines, whitespace, and carriage returns from bridge lines
    provided from an unreliable source (such as a user copy-paste). Note that
    the returned string does NOT contain a terminating newline.
    """

    bridge_line_list: list[str] = bridge_lines_str.split("\n")
    clean_bridge_line_list: list[str] = []
    for bridge_line in bridge_line_list:
        bridge_line = bridge_line.strip()
        bridge_line = bridge_line.replace("\r", "")
        if bridge_line != "":
            clean_bridge_line_list.append(bridge_line)
    ## Returning as string rather than string list so the result can be sent
    ## over a Qt signal.
    return "\n".join(clean_bridge_line_list)
