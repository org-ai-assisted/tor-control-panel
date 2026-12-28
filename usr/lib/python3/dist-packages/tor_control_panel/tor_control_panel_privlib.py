#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, too-many-lines

"""
Components that are shared between parts of Tor Control Panel but are likely
not useful outside of Tor Control Panel itself. Shared Qt code belongs here.
"""

import sys
import copy
import functools
import html
import threading
import time
import subprocess
from collections.abc import Callable
from pathlib import Path
from enum import Enum
from typing import Any

from PyQt6.QtCore import (
    Qt,
    QObject,
    QFileSystemWatcher,
    QUrl,
    QPoint,
    QThread,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QDesktopServices,
    QPainter,
    QPaintEvent,
    QPalette,
    QBrush,
    QColor,
    QPolygon,
    QFont,
)
from PyQt6.QtWidgets import (
    QMessageBox,
    QWidget,
    QComboBox,
    QGridLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QApplication,
)

from sanitize_string.sanitize_string_lib import sanitize_string

from stem.control import Controller, EventType  # type: ignore
from stem.response.events import StatusEvent  # type: ignore

from .tor_control_panel_lib import (
    TcplTorConfInfo,
    TcplProxyValidateError,
    tcpl_tor_run_path_str,
    tcpl_tor_run_path,
    tcpl_tor_pid_path,
    tcpl_tor_control_path,
    tcpl_tor_auth_path,
    tcpl_parse_torrc,
    tcpl_blank_tor_conf_info,
    tcpl_run_privileged_task_sync,
    tcpl_get_tor_bootstrap_info,
    tcpl_proxy_type_list,
    tcpl_default_port_for_protocol,
    tcpl_normalize_proxy_host,
    tcpl_validate_proxy_info,
    tcpl_proxy_auth_error_map,
    tcpl_proxy_type_none_str,
    tcpl_proxy_type_http_str,
    tcpl_proxy_type_socks4_str,
    tcpl_proxy_type_socks5_str,
    tcpl_load_bridges_default_dict,
    tcpl_bridges_default_path,
    whonix_gw_flag_file,
)

tcp_window_title: str = "Tor Control Panel"
tcp_system_path: Path = Path(
    "/usr/lib/python3/dist-packages/tor_control_panel.py"
)
tcp_base_path: Path
if Path(__file__).resolve() == tcp_system_path:
    tcp_base_path = Path("/usr/share/tor-control-panel")
else:
    tcp_base_path = Path(
        Path(__file__).parent.parent.parent.parent.parent,
        "share/tor-control-panel",
    )
tcp_base_icon_path: Path = Path(tcp_base_path, "icons")

tcp_monospace_font: QFont = QFont("Monospace")
tcp_monospace_font.setStyleHint(QFont.StyleHint.TypeWriter)


# pylint: disable=too-many-instance-attributes
class TcpProxyConfigWidget(QWidget):
    """
    A widget containing a grid of proxy configuration fields.
    """

    def __init__(
        self, proxy_type: str | None, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)

        self.proxy_type: str | None = None

        self.proxy_config_layout: QGridLayout = QGridLayout()
        self.proxy_host_label: QLabel = QLabel("Host:")
        self.proxy_config_layout.addWidget(
            self.proxy_host_label, 0, 0, Qt.AlignmentFlag.AlignRight
        )

        self.proxy_host_line_edit: QLineEdit = QLineEdit()
        self.proxy_host_line_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.proxy_config_layout.addWidget(self.proxy_host_line_edit, 0, 1)

        self.proxy_port_label: QLabel = QLabel("Port:")
        self.proxy_config_layout.addWidget(
            self.proxy_port_label, 0, 2, Qt.AlignmentFlag.AlignRight
        )

        self.proxy_port_line_edit: QLineEdit = QLineEdit()
        self.proxy_port_line_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.proxy_config_layout.addWidget(self.proxy_port_line_edit, 0, 3)

        self.proxy_user_label: QLabel = QLabel("User:")
        self.proxy_config_layout.addWidget(
            self.proxy_user_label, 1, 0, Qt.AlignmentFlag.AlignRight
        )

        self.proxy_user_line_edit: QLineEdit = QLineEdit()
        self.proxy_user_line_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.proxy_user_line_edit.textEdited.connect(
            self.set_proxy_fields_state
        )
        self.proxy_config_layout.addWidget(self.proxy_user_line_edit, 1, 1)

        self.proxy_pass_label: QLabel = QLabel("Pass:")
        self.proxy_config_layout.addWidget(
            self.proxy_pass_label, 1, 2, Qt.AlignmentFlag.AlignRight
        )

        self.proxy_pass_line_edit: QLineEdit = QLineEdit()
        self.proxy_pass_line_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.proxy_pass_line_edit.textEdited.connect(
            self.set_proxy_fields_state
        )
        self.proxy_config_layout.addWidget(self.proxy_pass_line_edit, 1, 3)

        self.set_proxy_type(proxy_type)
        self.setLayout(self.proxy_config_layout)

    def set_proxy_type(self, proxy_type: str | None) -> None:
        """
        Adjusts the internal proxy type and adjusts config fields accordingly.
        """

        if proxy_type is None:
            proxy_type = tcpl_proxy_type_none_str
        if proxy_type not in tcpl_proxy_type_list:
            raise ValueError(f"Invalid proxy_type value '{proxy_type}'!")
        self.proxy_type = proxy_type
        self.set_proxy_fields_state()

    def get_host(self) -> str:
        """
        Gets the current proxy host.
        """

        return self.proxy_host_line_edit.text()

    def set_host(self, host: str | None) -> None:
        """
        Sets the current proxy host.
        """

        self.proxy_host_line_edit.setText(host if host is not None else "")

    def get_port(self) -> str:
        """
        Gets the current proxy port.
        """

        return self.proxy_port_line_edit.text()

    def set_port(self, port: str | None) -> None:
        """
        Sets the current proxy port.
        """

        self.proxy_port_line_edit.setText(port if port is not None else "")

    def get_user(self) -> str:
        """
        Gets the current proxy user.
        """

        return self.proxy_user_line_edit.text()

    def set_user(self, user: str | None) -> None:
        """
        Sets the current proxy user.
        """

        self.proxy_user_line_edit.setText(user if user is not None else "")
        self.set_proxy_fields_state()

    def get_pass(self) -> str:
        """
        Gets the current proxy password.
        """

        return self.proxy_pass_line_edit.text()

    def set_pass(self, passwd: str | None) -> None:
        """
        Sets the current proxy password.
        """

        self.proxy_pass_line_edit.setText(passwd if passwd is not None else "")
        self.set_proxy_fields_state()

    def disable_line_edit(self, line_edit: QLineEdit) -> None:
        """
        Clears, locks, and marks as not-applicable the specified line edit.
        """

        line_edit.clear()
        line_edit.setEnabled(False)
        line_edit.setPlaceholderText("N/A")

    def enable_line_edit(
        self, line_edit: QLineEdit, placeholder_text: str
    ) -> None:
        """
        Enables the specified line edit and adjusts its placeholder text.
        """

        line_edit.setEnabled(True)
        line_edit.setPlaceholderText(placeholder_text)

    def set_proxy_fields_state(self) -> None:
        """
        Adjusts the contents, placeholder text, and editability of the proxy
        fields depending on their contents and the proxy type.
        """

        assert self.proxy_type is not None

        if self.proxy_type == tcpl_proxy_type_none_str:
            self.disable_line_edit(self.proxy_host_line_edit)
            self.disable_line_edit(self.proxy_port_line_edit)
            self.disable_line_edit(self.proxy_user_line_edit)
            self.disable_line_edit(self.proxy_pass_line_edit)
        elif self.proxy_type == tcpl_proxy_type_http_str:
            self.enable_line_edit(self.proxy_host_line_edit, "Address/domain")
            self.enable_line_edit(self.proxy_port_line_edit, "1-65535")
            self.enable_line_edit(self.proxy_user_line_edit, "Optional")
            self.enable_line_edit(self.proxy_pass_line_edit, "Optional")
        elif self.proxy_type == tcpl_proxy_type_socks4_str:
            self.enable_line_edit(self.proxy_host_line_edit, "Address/domain")
            self.enable_line_edit(self.proxy_port_line_edit, "1-65535")
            self.disable_line_edit(self.proxy_user_line_edit)
            self.disable_line_edit(self.proxy_pass_line_edit)
        elif self.proxy_type == tcpl_proxy_type_socks5_str:
            self.enable_line_edit(self.proxy_host_line_edit, "Address/domain")
            self.enable_line_edit(self.proxy_port_line_edit, "1-65535")
            placeholder_text = "Optional"
            if (
                self.proxy_user_line_edit.text() != ""
                or self.proxy_pass_line_edit.text() != ""
            ):
                placeholder_text = "Required"
            self.enable_line_edit(self.proxy_user_line_edit, placeholder_text)
            self.enable_line_edit(self.proxy_pass_line_edit, placeholder_text)
        else:
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                f"""\
<p>ERROR: Proxy type '{html.escape(self.proxy_type)}' could not be handled!
Please report this bug!</p>""",
                self,
            )
            sys.exit(1)


tcp_light_blue: QColor = QColor(155, 205, 255)
tcp_dark_blue: QColor = QColor(0, 87, 200)
tcp_light_green: QColor = QColor(155, 255, 155)
tcp_dark_green: QColor = QColor(0, 120, 0)
tcp_light_yellow: QColor = QColor(255, 231, 95)
tcp_dark_yellow: QColor = QColor(212, 192, 79)
tcp_light_red: QColor = QColor(255, 155, 155)
tcp_dark_red: QColor = QColor(204, 0, 0)


def tcp_using_light_theme() -> bool:
    """
    Returns True if a light theme is configured, False otherwise.
    """

    return (
        QApplication.palette()
        .color(QPalette.ColorGroup.Normal, QPalette.ColorRole.Text)
        .value()
        < 128
    )


tcp_light_arrowhead_down_icon_path: Path = Path(
    tcp_base_icon_path, "arrowhead-down-lighttheme.svg"
)
tcp_dark_arrowhead_down_icon_path: Path = Path(
    tcp_base_icon_path, "arrowhead-down-darktheme.svg"
)
tcp_light_arrowhead_right_icon_path: Path = Path(
    tcp_base_icon_path, "arrowhead-right-lighttheme.svg"
)
tcp_dark_arrowhead_right_icon_path: Path = Path(
    tcp_base_icon_path, "arrowhead-right-darktheme.svg"
)


class TcpProgressStepState(Enum):
    """
    States that each step of a TcpProgressStepBar can be in.
    """

    DORMANT = 0
    IN_PROGRESS = 1
    COMPLETED = 2
    WARNING = 3
    ERROR = 4


LIGHT_STATE_BRUSH_MAP: dict[TcpProgressStepState, QBrush] = {
    TcpProgressStepState.DORMANT: QBrush(Qt.BrushStyle.NoBrush),
    TcpProgressStepState.IN_PROGRESS: QBrush(tcp_light_blue),
    TcpProgressStepState.COMPLETED: QBrush(tcp_light_green),
    TcpProgressStepState.WARNING: QBrush(tcp_light_yellow),
    TcpProgressStepState.ERROR: QBrush(tcp_light_red),
}
DARK_STATE_BRUSH_MAP: dict[TcpProgressStepState, QBrush] = {
    TcpProgressStepState.DORMANT: QBrush(Qt.BrushStyle.NoBrush),
    TcpProgressStepState.IN_PROGRESS: QBrush(tcp_dark_blue),
    TcpProgressStepState.COMPLETED: QBrush(tcp_dark_green),
    TcpProgressStepState.WARNING: QBrush(tcp_dark_yellow),
    TcpProgressStepState.ERROR: QBrush(tcp_dark_red),
}


class TcpProgressStepBar(QWidget):
    """
    Draws a line punctuated by empty or filled circles of varying colors.
    Mainly useful for showing what steps of a process have been completed and
    which are still in progress. An arrow is drawn below the currently
    "active" step. The widget looks a bit like this:

    o----o----o
    ^
    """

    punct_circle_diameter: int = 15

    def __init__(
        self,
        step_state_list: list[TcpProgressStepState],
        active_step: int,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setContentsMargins(0, 0, 0, 0)
        self.setMinimumHeight((self.punct_circle_diameter * 2) + 2)
        self.step_state_list: list[TcpProgressStepState] = step_state_list
        self.active_step: int = 0
        self.set_active_step(active_step)

    def get_step_state(self, state_idx: int) -> TcpProgressStepState:
        """
        Gets the TcpProgressStepState at the specified index.
        """

        return self.step_state_list[state_idx]

    def set_step_state(
        self, state_idx: int, state: TcpProgressStepState
    ) -> None:
        """
        Sets the TcpProgressStepState at the specified index and redraws the
        widget.
        """

        self.step_state_list[state_idx] = state
        self.update()

    def get_active_step(self) -> int:
        """
        Returns the currently active step.
        """

        return self.active_step

    def set_active_step(self, active_step: int) -> None:
        """
        Sets the currently active step. If set to a value larger than
        len(self.step_state_list), no step will be marked as active.
        """

        self.active_step = active_step
        self.update()

    # pylint: disable=too-many-arguments, too-many-positional-arguments
    @staticmethod
    def __draw_ellipse_for_state(
        painter: QPainter,
        x: int,
        y: int,
        width: int,
        height: int,
        state: TcpProgressStepState,
    ) -> None:
        """
        Determines the appropriate color to use to fill each ellipse from the
        provided step state, then draws the ellipse.
        """

        if tcp_using_light_theme():
            painter.setBrush(LIGHT_STATE_BRUSH_MAP[state])
        else:
            painter.setBrush(DARK_STATE_BRUSH_MAP[state])
        painter.drawEllipse(x, y, width, height)
        painter.setBrush(Qt.BrushStyle.NoBrush)

    # pylint: disable=invalid-name, unused-argument
    def paintEvent(self, paint_event: QPaintEvent | None) -> None:
        """
        Draws the widget. Overrides QWidget.paintEvent.
        """

        painter: QPainter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(
            QApplication.palette().color(
                QPalette.ColorGroup.Normal, QPalette.ColorRole.Text
            )
        )

        half_circle_diameter: int = int(self.punct_circle_diameter / 2)
        vertical_center: int = int(self.height() / 2) - half_circle_diameter
        top_y: int = vertical_center - half_circle_diameter

        line_len: int = 0
        step_count: int = len(self.step_state_list)
        if step_count > 1:
            line_len = max(
                int(
                    (
                        (self.width() - 2)
                        - (self.punct_circle_diameter * step_count)
                    )
                    / (step_count - 1)
                ),
                0,
            )

        cur_x: int = 1
        if step_count == 1:
            cur_x = int((self.width() / 2) - half_circle_diameter)

        longer_line_count: int = (
            int(
                self.width()
                - (
                    (self.punct_circle_diameter * step_count)
                    + (line_len * (step_count - 1))
                )
            )
            - 2
        )

        ellipse_pos_list: list[int] = [cur_x]
        self.__draw_ellipse_for_state(
            painter,
            cur_x,
            top_y,
            self.punct_circle_diameter,
            self.punct_circle_diameter,
            self.step_state_list[0],
        )
        cur_x += self.punct_circle_diameter
        for i in range(step_count - 1):
            cur_line_len: int = line_len + (1 if i < longer_line_count else 0)
            if cur_line_len != 0:
                painter.drawLine(
                    cur_x,
                    vertical_center,
                    cur_x + cur_line_len,
                    vertical_center,
                )
                cur_x += cur_line_len
            self.__draw_ellipse_for_state(
                painter,
                cur_x,
                top_y,
                self.punct_circle_diameter,
                self.punct_circle_diameter,
                self.step_state_list[i + 1],
            )
            ellipse_pos_list.append(cur_x)
            cur_x += self.punct_circle_diameter

        if self.active_step < step_count:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(
                QApplication.palette().color(
                    QPalette.ColorGroup.Normal, QPalette.ColorRole.Text
                )
            )
            ## Adding a pixel here makes the arrow not look misaligned, not
            ## sure why. Antialiasing on the circles may be having an effect.
            active_step_arrow_x: int = ellipse_pos_list[self.active_step] + 1
            active_step_arrow_y: int = top_y + (
                self.punct_circle_diameter + half_circle_diameter
            )
            painter.drawPolygon(
                QPolygon(
                    [
                        QPoint(
                            active_step_arrow_x,
                            active_step_arrow_y + half_circle_diameter,
                        ),
                        QPoint(
                            active_step_arrow_x + half_circle_diameter,
                            active_step_arrow_y,
                        ),
                        QPoint(
                            active_step_arrow_x + self.punct_circle_diameter,
                            active_step_arrow_y + half_circle_diameter,
                        ),
                    ],
                )
            )


def tcp_parse_torrc(parent: QWidget) -> TcplTorConfInfo:
    """
    Parses the Tor Control Panel torrc file. Pops up a warning disalog if the
    file cannot be parsed.
    """

    tmp_tor_conf_info: TcplTorConfInfo | str = tcpl_parse_torrc()
    if isinstance(tmp_tor_conf_info, TcplTorConfInfo):
        return tmp_tor_conf_info

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        f"""\
<p>WARNING: Tor configuration could not be loaded! Details:</p>
<blockquote><pre>{html.escape(tmp_tor_conf_info)}</pre></blockquote>""",
        parent,
    )
    return copy.deepcopy(tcpl_blank_tor_conf_info)


def tcp_show_tor_restart_error(parent: QWidget, error_str: str) -> None:
    """
    Shows an error when Tor fails to restart.
    """

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        f"""\
<p>ERROR: Could not restart Tor! Details:</p>
<blockquote><pre>{sanitize_string(error_str)}</pre></blockquote>""",
        parent,
    )


def tcp_stop_tor(parent: QWidget) -> bool:
    """
    Attempts to stop Tor. Pops up a warning and returns False if this fails.
    """

    try:
        tor_stop_info: subprocess.CompletedProcess[str] = (
            tcpl_run_privileged_task_sync("tcp-tor-control-stop", timeout=15)
        )
    except subprocess.TimeoutExpired:
        tcp_show_message_box(
            QMessageBox.Icon.Warning,
            tcp_window_title,
            "<p>ERROR: Stopping Tor timed out!</p>",
            parent,
        )
        return False

    if tor_stop_info.returncode != 0:
        tor_stop_log: str = tor_stop_info.stdout + tor_stop_info.stderr
        tcp_show_message_box(
            QMessageBox.Icon.Warning,
            tcp_window_title,
            f"""\
<p>ERROR: Could not stop Tor! Details:</p>
<blockquote><pre>{sanitize_string(tor_stop_log)}</pre></blockquote>""",
            parent,
        )
        return False

    return True


def tcp_get_tor_journal_logs(parent: QWidget) -> str:
    """
    Reads logs from the Tor journal and returns them. Pops up an error message
    if the logs cannot be read.
    """

    try:
        tor_journal_info: subprocess.CompletedProcess[str] = (
            tcpl_run_privileged_task_sync(
                "tor-control-panel-read-tor-default-log", timeout=15
            )
        )
    except subprocess.TimeoutExpired:
        tcp_show_message_box(
            QMessageBox.Icon.Warning,
            tcp_window_title,
            "<p>ERROR: Timed out trying to get Tor-related journal logs!",
            parent,
        )
        return ""

    if tor_journal_info.returncode != 0:
        tcp_show_message_box(
            QMessageBox.Icon.Warning,
            tcp_window_title,
            f"""\
<p>ERROR: Could not get Tor-related journal logs! Details:</p>
<blockquote><pre>{sanitize_string(
    tor_journal_info.stdout + tor_journal_info.stderr
)}</pre></blockquote>""",
            parent,
        )
        return ""

    return tor_journal_info.stdout


def tcp_show_proxy_validate_error(
    parent: QWidget, proxy_validate_error: TcplProxyValidateError
) -> None:
    """
    Displays an error message for a proxy configuration issue.
    """

    error_text: str | None = None
    if proxy_validate_error == TcplProxyValidateError.PROXY_MISSING_HOST:
        error_text = """\
<p>ERROR: Proxy use was enabled, but no proxy server was specified in the \
'Host' field!</p>"""
    elif proxy_validate_error == TcplProxyValidateError.PROXY_INVALID_HOST:
        error_text = "<p>ERROR: The specified proxy hostname is invalid!</p>"
    elif proxy_validate_error == TcplProxyValidateError.PROXY_PORT_NOT_INTEGER:
        error_text = """\
<p>ERROR: The proxy port specified in the 'Port' field is not an \
integer!</p>"""
    elif (
        proxy_validate_error == TcplProxyValidateError.PROXY_PORT_OUT_OF_RANGE
    ):
        error_text = """\
<p>ERROR: The proxy port specified in the 'Port' field is out of range! It \
must be between 1 and 65535 inclusive.</p>"""
    elif (
        proxy_validate_error
        == TcplProxyValidateError.PROXY_DOES_NOT_SUPPORT_AUTH
    ):
        error_text = """\
<p>ERROR: The specified proxy type does not support authentication! Please \
clear the 'User' and 'Pass' fields and try again.</p>"""
    elif (
        proxy_validate_error
        == TcplProxyValidateError.PROXY_SOCKS5_USER_WITHOUT_PASS
    ):
        error_text = f"""\
<p>ERROR: A proxy username was provided, but no password!
{tcpl_proxy_type_socks5_str} requires both when authenticating."""
    elif (
        proxy_validate_error
        == TcplProxyValidateError.PROXY_SOCKS5_PASS_WITHOUT_USER
    ):
        error_text = f"""\
<p>ERROR: A proxy password was provided, but no username!
{tcpl_proxy_type_socks5_str} requires both when authenticating."""
    elif (
        proxy_validate_error
        == TcplProxyValidateError.PROXY_SOCKS5_USER_LEN_BAD
    ):
        error_text = """\
<p>ERROR: The proxy username's length is out of range! It must be between 1 \
and 255 characters long."""
    elif (
        proxy_validate_error
        == TcplProxyValidateError.PROXY_SOCKS5_PASS_LEN_BAD
    ):
        error_text = """\
<p>ERROR: The proxy password's length is out of range! It must be between 1 \
and 255 characters long."""
    elif proxy_validate_error in tcpl_proxy_auth_error_map:
        error_text = f"""\
<p>ERROR: {html.escape(tcpl_proxy_auth_error_map[proxy_validate_error])}\
</p>"""

    if error_text is None:
        return

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        error_text,
        parent,
    )


def tcp_show_bridge_validate_error(parent: QWidget, bridge_error: str) -> None:
    """
    Displays an error message for a bridge configuration issue.
    """

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        f"""\
<p>ERROR: Custom bridge configuration is invalid! Details:</p>
<blockquote><pre>{html.escape(bridge_error)}</pre></blockquote>""",
        parent,
    )


def tcp_show_torrc_write_error(parent: QWidget, e: Exception) -> None:
    """
    Displays an error message when the torrc file cannot be written.
    """

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        f"""\
<p>ERROR: The Tor configuration file could not be written! Details:</p>
<blockquote><pre>{html.escape(str(e))}</pre></blockquote>""",
        parent,
    )


def tcp_show_dns_adjust_error(
    parent: QWidget | None, dns_adjust_result: str
) -> None:
    """
    Displays an error message when the gateway's DNS configuration can not be
    adjusted.
    """

    tcp_show_message_box(
        QMessageBox.Icon.Warning,
        tcp_window_title,
        f"""\
<p>ERROR: Gateway DNS configuration could not be adjusted! Details:</p>
<blockquote><pre>{html.escape(dns_adjust_result)}</pre></blockquote>""",
        parent,
    )


def tcp_create_proxy_type_combo_box() -> QComboBox:
    """
    Creates a combo box with proxy types prepopulated.
    """

    proxy_type_combo_box: QComboBox = QComboBox()
    proxy_type_combo_box.addItem(tcpl_proxy_type_list[0])
    proxy_type_combo_box.insertSeparator(1)
    for proxy_type_str in tcpl_proxy_type_list[1:]:
        proxy_type_combo_box.addItem(proxy_type_str)
    return proxy_type_combo_box


def tcp_validate_and_extract_proxy_config(
    parent: QWidget,
    proxy_type_combo_box: QComboBox,
    proxy_config_widget: TcpProxyConfigWidget,
) -> tuple[str | None, str | None, int | None, str | None, str | None] | None:
    """
    Validates the proxy configuration in the provided widgets and unpacks it
    into a form suitable for placing in a TcplTorConfInfo object.
    """

    proxy_type: str = proxy_type_combo_box.currentText()
    proxy_host: str = proxy_config_widget.get_host()
    proxy_port: str = proxy_config_widget.get_port()
    proxy_user: str = proxy_config_widget.get_user()
    proxy_pass: str = proxy_config_widget.get_pass()

    validate_proxy_result: TcplProxyValidateError | None = (
        tcpl_validate_proxy_info(
            proxy_type, proxy_host, proxy_port, proxy_user, proxy_pass
        )
    )
    if validate_proxy_result is not None:
        tcp_show_proxy_validate_error(parent, validate_proxy_result)
        return None

    if proxy_type == tcpl_proxy_type_none_str:
        return None, None, None, None, None

    proxy_port_int: int
    if proxy_port == "":
        proxy_port_int = tcpl_default_port_for_protocol(proxy_type)
    else:
        proxy_port_int = int(proxy_port)

    return (
        proxy_type,
        tcpl_normalize_proxy_host(proxy_host),
        proxy_port_int,
        None if proxy_user == "" else proxy_user,
        None if proxy_pass == "" else proxy_pass,
    )


def tcp_open_link_maybe(link: str, parent: QWidget | None = None) -> None:
    """
    If running under Whonix-Gateway, displays a popup with isntructions on how
    to open a link somewhere else. Otherwise, opens the link in the user's
    default web browser.
    """

    if whonix_gw_flag_file.is_file():
        tcp_show_message_box(
            QMessageBox.Icon.Information,
            tcp_window_title,
            f"""\
<p>INFO: Whonix-Gateway cannot open links. Copy or type the following URL \
into a web browser on the host or in a Whonix-Workstation machine:</p>
<b>{html.escape(link)}</b>""",
            parent,
        )
    else:
        QDesktopServices.openUrl(QUrl(link))


def tcp_create_thread_for_object(obj: QObject) -> QThread:
    """
    Creates and starts a QThread for a QObject with a "run" method.
    """

    if not callable(getattr(obj, "run", None)):
        raise ValueError("Object has no 'run' method")
    assert hasattr(obj, "run")
    out_thread: QThread = QThread()
    obj.moveToThread(out_thread)
    out_thread.started.connect(obj.run)
    out_thread.start()
    return out_thread


def tcp_load_default_bridges_or_die(parent: QWidget) -> dict[Any, Any]:
    """
    Loads built-in bridge information or terminates the process.
    """

    try:
        out_json: dict[Any, Any] = tcpl_load_bridges_default_dict()
    except Exception:
        tcp_show_message_box(
            QMessageBox.Icon.Critical,
            tcp_window_title,
            f"""\
<p>ERROR: Could not load default bridges from
'{html.escape(str(tcpl_bridges_default_path))}'!</p>""",
            parent,
        )
        sys.exit(1)
    return out_json


def tcp_show_message_box(
    icon: QMessageBox.Icon, title: str, msg: str, parent: QWidget | None
) -> None:
    """
    Displays a QMessageBox. Needed because the static API does not allow
    setting the text format.
    """

    disp_box: QMessageBox = QMessageBox(icon, title, msg, parent=parent)
    disp_box.setTextFormat(Qt.TextFormat.RichText)
    disp_box.exec()


def tcp_path_check(check: Callable[[], bool]) -> bool:
    """
    Runs a check such as Path.is_file. A path that may not be accessed counts
    as missing, pathlib raises PermissionError then.
    """

    try:
        return check()
    except OSError:
        return False


class TcpTorMonitor(QObject):
    """
    Watches for changes to Tor's status and reports on them as they arrive.

    torActiveChanged's argument is a boolean representing whether Tor is now
    running or stopped.

    torBootstrapChanged's arguments are:
      * An integer specifying bootstrap progress percentage.
      * A string containing the bootstrap stage tag.
      * A string containing the bootstrap stage summary.
    """

    torActiveChanged = pyqtSignal(bool)
    torBootstrapChanged = pyqtSignal(int, str, str)
    torControllerConnectFailed = pyqtSignal()

    ## Internal, brings an event from stem's thread to the thread of this
    ## object. Arguments: the Controller it came from, the event's arguments.
    bootstrapEventReceived = pyqtSignal(object, object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)

        self.bootstrapEventReceived.connect(self.handle_bootstrap_event)
        self.file_watcher: QFileSystemWatcher | None = None
        self.tor_is_running: bool | None = None
        self.tor_controller: Controller | None = None
        self.bootstrap_lock: threading.Lock = threading.Lock()
        self.bootstrap_event_seen: bool = False

    def start_watch(self) -> None:
        """
        Starts watching Tor's status.
        """

        self.file_watcher = QFileSystemWatcher()
        self.file_watcher.directoryChanged.connect(self.tor_run_changed)

        self.tor_run_changed(tcpl_tor_run_path_str)

    def stop_watch(self) -> None:
        """
        Stops watching Tor's status. Must be called before the object is
        dropped, the threads of the Tor controller keep it alive otherwise.
        """

        if self.file_watcher is not None:
            self.file_watcher.directoryChanged.disconnect(self.tor_run_changed)
            self.file_watcher.deleteLater()
            self.file_watcher = None
        if self.tor_controller is not None:
            self.tor_controller.close()
            self.tor_controller = None

    def refresh(self) -> None:
        """
        Reports Tor's current status again. Does nothing if Tor's status is
        not being watched.
        """

        if self.file_watcher is None:
            return
        self.tor_is_running = None
        self.tor_run_changed(tcpl_tor_run_path_str)
        if self.tor_controller is not None:
            self.query_bootstrap_status(self.tor_controller)
            ## It may have been the connection to the previous Tor process,
            ## which only the query found to be closed. Reconnects then.
            self.tor_run_changed(tcpl_tor_run_path_str)

    def query_bootstrap_status(self, tor_controller: Controller) -> None:
        """
        Asks Tor for its bootstrap status and reports it.
        """

        with self.bootstrap_lock:
            self.bootstrap_event_seen = False
        current_bootstrap_dict: dict[str, str] = tcpl_get_tor_bootstrap_info(
            tor_controller
        )
        ## Events arrive on another thread. One that is already here is at
        ## least as recent as the reply.
        with self.bootstrap_lock:
            if (
                len(current_bootstrap_dict) != 0
                and not self.bootstrap_event_seen
            ):
                self.emit_bootstrap_event_maybe(current_bootstrap_dict)

    def update_watched_dirs(self) -> None:
        """
        Watches Tor's runtime dir. While it is missing, watches its parent
        directory to notice its creation. Not otherwise, other programs change
        the parent directory often.
        """

        if self.file_watcher is None:
            return
        parent_path_str: str = str(tcpl_tor_run_path.parent)
        ## Qt stops watching a directory that is deleted.
        if tcpl_tor_run_path_str not in self.file_watcher.directories():
            ## The parent first, so that no creation is missed in between.
            self.file_watcher.addPath(parent_path_str)
            if tcp_path_check(tcpl_tor_run_path.is_dir):
                self.file_watcher.addPath(tcpl_tor_run_path_str)
        watched_list: list[str] = self.file_watcher.directories()
        if (
            tcpl_tor_run_path_str in watched_list
            and parent_path_str in watched_list
        ):
            self.file_watcher.removePath(parent_path_str)

    def tor_run_changed(self, path: str) -> None:
        """
        Callback for when the contents of Tor's runtime dir or of its parent
        directory changes. A missing runtime dir means that Tor is not running.
        """

        if path not in (tcpl_tor_run_path_str, str(tcpl_tor_run_path.parent)):
            return

        self.update_watched_dirs()

        if not tcp_path_check(tcpl_tor_pid_path.is_file):
            ## Before the signal, so that no event of this Tor process follows.
            if self.tor_controller is not None:
                self.tor_controller.close()
                self.tor_controller = None
            if self.tor_is_running is not False:
                self.tor_is_running = False
                self.torActiveChanged.emit(False)
            return

        if self.tor_is_running is not True:
            self.tor_is_running = True
            self.torActiveChanged.emit(True)

        ## Even if there is nothing to connect to yet, so that no event of the
        ## previous Tor process follows.
        if (
            self.tor_controller is not None
            and not self.tor_controller.is_alive()
        ):
            self.tor_controller.close()
            self.tor_controller = None

        if (
            self.tor_controller is None
            and tcp_path_check(tcpl_tor_control_path.is_socket)
            and tcp_path_check(tcpl_tor_auth_path.is_file)
        ):
            self.try_connect_to_tor()

    def try_connect_to_tor(self) -> None:
        """
        Attempts to set up a Tor controller connection. Retries a few times to
        work around the control socket not being immediately accessible.
        """

        tor_controller_connected: bool = False

        if self.tor_controller is not None:
            self.tor_controller.close()
            self.tor_controller = None

        for _ in range(3):
            try:
                self.tor_controller = Controller.from_socket_file(
                    str(tcpl_tor_control_path)
                )
                self.tor_controller.authenticate(str(tcpl_tor_auth_path))

                ## Must precede the query below, otherwise an event that arrives
                ## between the two is lost.
                ##
                ## stem somehow dynamically creates EventType.STATUS_CLIENT from a
                ## string.
                # pylint: disable=no-member
                self.tor_controller.add_event_listener(
                    functools.partial(
                        self.tor_bootstrap_event_handler, self.tor_controller
                    ),
                    EventType.STATUS_CLIENT,
                )

                self.query_bootstrap_status(self.tor_controller)
                if not self.tor_controller.is_alive():
                    raise ConnectionError("Tor closed the connection")

                tor_controller_connected = True
                break
            except Exception:
                if self.tor_controller is not None:
                    self.tor_controller.close()
                    self.tor_controller = None
                time.sleep(0.2)

        if not tor_controller_connected:
            self.torControllerConnectFailed.emit()

    def tor_bootstrap_event_handler(
        self, tor_controller: Controller, bootstrap_event: StatusEvent
    ) -> None:
        """
        Receives bootstrap events from Tor, on a thread of stem.
        """

        ## Only care about bootstrap events
        if bootstrap_event.action != "BOOTSTRAP":
            return

        bootstrap_args: dict[str, str] = bootstrap_event.arguments
        with self.bootstrap_lock:
            self.bootstrap_event_seen = True
        self.bootstrapEventReceived.emit(tor_controller, bootstrap_args)

    def handle_bootstrap_event(
        self, tor_controller: Controller, bootstrap_args: dict[str, str]
    ) -> None:
        """
        Reports a bootstrap event, unless its connection was closed since. It
        is about a stopped Tor process then, or nobody is watching any more.
        """

        if tor_controller is self.tor_controller:
            self.emit_bootstrap_event_maybe(bootstrap_args)

    def emit_bootstrap_event_maybe(
        self, bootstrap_args: dict[str, str]
    ) -> None:
        """
        Checks if bootstrap_args contains the data needed to emit a bootstrap
        event, and emits it if so.
        """

        ## Make sure the event has all the info we need
        if (
            not "PROGRESS" in bootstrap_args
            or not "TAG" in bootstrap_args
            or not "SUMMARY" in bootstrap_args
        ):
            return

        progress_str: str = bootstrap_args["PROGRESS"]
        tag_str: str = bootstrap_args["TAG"]
        summary_str: str = bootstrap_args["SUMMARY"]

        ## Make sure the strings aren't unreasonably long
        if (
            len(progress_str) > 3
            or len(tag_str) > 100
            or len(summary_str) > 2048
        ):
            return

        ## Make sure the progress is numeric
        try:
            progress_int = int(progress_str)
        except Exception:
            return

        ## Make sure the progress is within range
        if not 0 <= progress_int <= 100:
            return

        self.torBootstrapChanged.emit(progress_int, tag_str, summary_str)


class TcpTorRestarter(QObject):
    """
    Restarts Tor asynchronously and signals when it either starts or fails to
    start. Intended to run in a separate thread, but can be run synchronously
    also.
    """

    torStarted = pyqtSignal()
    torStartFailed = pyqtSignal(str)

    def run(self) -> None:
        """
        Restart Tor and emits a signal when the attempt finishes.
        """

        try:
            tor_restart_info: subprocess.CompletedProcess[str] = (
                tcpl_run_privileged_task_sync(
                    "tcp-tor-control-restart", timeout=15
                )
            )
        except subprocess.TimeoutExpired:
            self.torStartFailed.emit("Tor restart timed out!")
            return

        if tor_restart_info.returncode == 0:
            self.torStarted.emit()
        else:
            tor_restart_log: str = (
                tor_restart_info.stdout + tor_restart_info.stderr
            )
            self.torStartFailed.emit(tor_restart_log)
