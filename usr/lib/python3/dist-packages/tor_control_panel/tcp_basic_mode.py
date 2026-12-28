#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, global-statement, too-many-lines

"""
The basic mode of Tor Control Panel.
"""

import os
import re
import html
import functools
import subprocess
import select
import copy
import dataclasses
from pathlib import Path
from enum import Enum
from typing import IO, Any, Callable

from PyQt6.QtCore import (
    pyqtSignal,
    QObject,
    QThread,
    QTimer,
    Qt,
)
from PyQt6.QtGui import (
    QIcon,
    QTextCursor,
    QCloseEvent,
)
from PyQt6.QtWidgets import (
    QDialog,
    QLabel,
    QVBoxLayout,
    QFrame,
    QHBoxLayout,
    QWidget,
    QPushButton,
    QLayoutItem,
    QPlainTextEdit,
    QBoxLayout,
    QSizePolicy,
    QSpacerItem,
    QProgressBar,
    QComboBox,
    QMessageBox,
    QScrollArea,
    QLayout,
    QGridLayout,
)

from stem.control import Controller  # type: ignore
from sanitize_string.sanitize_string_lib import sanitize_string

from .tor_control_panel_lib import (
    TcplTorConfInfo,
    tcpl_tor_control_path,
    tcpl_get_tor_bootstrap_info,
    tcpl_tor_auth_path,
    tcpl_run_privileged_task_sync,
    tcpl_run_privileged_task_async,
    tcpl_write_all,
    tcpl_gen_torrc_contents,
    tcpl_write_torrc,
    tcpl_tor_log_path,
    tcpl_get_default_bridges_for_type,
    tcpl_bridge_lines_add_prefix,
    tcpl_bridge_lines_remove_prefix,
    tcpl_validate_bridge_lines,
    tcpl_clean_up_bridge_lines_str,
    tcpl_adjust_etc_resolv_conf,
    tcpl_bridge_name_dict,
    tcpl_proxy_type_http_str,
    tcpl_proxy_type_socks4_str,
    tcpl_proxy_type_socks5_str,
)
from .tor_control_panel_privlib import (
    TcpProxyConfigWidget,
    TcpProgressStepBar,
    TcpProgressStepState,
    TcpTorMonitor,
    TcpTorRestarter,
    tcp_window_title,
    tcp_get_tor_journal_logs,
    tcp_light_arrowhead_right_icon_path,
    tcp_dark_arrowhead_right_icon_path,
    tcp_light_arrowhead_down_icon_path,
    tcp_dark_arrowhead_down_icon_path,
    tcp_create_proxy_type_combo_box,
    tcp_parse_torrc,
    tcp_validate_and_extract_proxy_config,
    tcp_open_link_maybe,
    tcp_show_torrc_write_error,
    tcp_light_green,
    tcp_dark_green,
    tcp_using_light_theme,
    tcp_create_thread_for_object,
    tcp_show_tor_restart_error,
    tcp_load_default_bridges_or_die,
    tcp_show_bridge_validate_error,
    tcp_show_dns_adjust_error,
    tcp_monospace_font,
    tcp_show_message_box,
)


tor_conf_info: TcplTorConfInfo | None = None
backup_tor_conf_info: TcplTorConfInfo | None = None
bridges_default_dict: dict[Any, Any] | None = None


class InternetConnectionChecker(QObject):
    """
    Checks if an Internet connection is present. Intended to run in a secondary
    thread.
    """

    connectionPresent = pyqtSignal()
    connectionAbsent = pyqtSignal(str)

    # pylint: disable=too-many-branches, too-many-statements
    def run(self) -> None:
        """
        Core function, launched by thread.
        """

        resolv_conf_path: Path = Path("/etc/resolv.conf")
        clearnet_dns_already_enabled: bool = False
        internet_connection_found: bool = False
        network_check_error: str = ""

        try:
            if re.search(
                r"^nameserver[ \t]+[^\s#;]",
                resolv_conf_path.read_text(encoding="utf-8"),
                re.MULTILINE,
            ):
                clearnet_dns_already_enabled = True
        except Exception:
            ## Probably can't read resolv.conf, weird but not that big of a
            ## deal.
            pass

        if not clearnet_dns_already_enabled:
            try:
                dns_adjust_info: subprocess.CompletedProcess[str] = (
                    tcpl_run_privileged_task_sync("anon-dns-add", timeout=15)
                )
            except subprocess.TimeoutExpired:
                self.connectionAbsent.emit(
                    "Timed out trying to run anon-dns-add!"
                )
                return

            if dns_adjust_info.returncode != 0:
                self.connectionAbsent.emit(
                    dns_adjust_info.stdout + dns_adjust_info.stderr
                    or "anon-dns-add failed with no output"
                )
                return

        try:
            network_test_exec_obj: subprocess.Popen[str] = (
                tcpl_run_privileged_task_async("tcp-network-test")
            )
            proxy_config_write_failed: bool = False

            assert network_test_exec_obj.stdin is not None
            assert tor_conf_info is not None
            if tor_conf_info.proxy_type is not None:
                proxy_config_str: str = ""
                if tor_conf_info.proxy_type == tcpl_proxy_type_http_str:
                    proxy_config_str += "PROXY_TYPE=http\n"
                elif tor_conf_info.proxy_type == tcpl_proxy_type_socks4_str:
                    proxy_config_str += "PROXY_TYPE=socks4\n"
                elif tor_conf_info.proxy_type == tcpl_proxy_type_socks5_str:
                    proxy_config_str += "PROXY_TYPE=socks5\n"
                if tor_conf_info.proxy_host is not None:
                    proxy_config_str += (
                        f"PROXY_HOST={tor_conf_info.proxy_host}\n"
                    )
                if tor_conf_info.proxy_port is not None:
                    proxy_config_str += (
                        f"PROXY_PORT={tor_conf_info.proxy_port}\n"
                    )
                if tor_conf_info.proxy_username is not None:
                    proxy_config_str += (
                        f"PROXY_USER={tor_conf_info.proxy_username}\n"
                    )
                if tor_conf_info.proxy_password is not None:
                    proxy_config_str += (
                        f"PROXY_PASS={tor_conf_info.proxy_password}\n"
                    )
                proxy_config_write_failed = not tcpl_write_all(
                    network_test_exec_obj.stdin, proxy_config_str
                )

            network_test_stderr: str
            try:
                _, network_test_stderr = network_test_exec_obj.communicate()
            except Exception:
                network_test_stderr = "Could not get network test stderr!"
            if network_test_stderr != "":
                network_check_error = network_test_stderr

            if (
                network_test_exec_obj.returncode == 0
                and not proxy_config_write_failed
            ):
                internet_connection_found = True
        finally:
            if not clearnet_dns_already_enabled:
                try:
                    tcpl_run_privileged_task_sync(
                        "anon-dns-remove", timeout=15
                    )
                except subprocess.TimeoutExpired:
                    ## Best-effort, by design.
                    pass

        if internet_connection_found:
            self.connectionPresent.emit()
        else:
            self.connectionAbsent.emit(network_check_error)


class TorLogStream(QObject):
    """
    Streams Tor log lines in real time. Intended to run in a secondary thread.
    """

    logLineRead = pyqtSignal(str)

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)

        self.term_read_fd: int
        self.term_write_fd: int
        self.term_read_fd, self.term_write_fd = os.pipe()
        # pylint: disable=consider-using-with
        self.term_write_obj: IO[bytes] = os.fdopen(
            self.term_write_fd, "wb", buffering=0
        )
        self.epoll_obj: select.epoll = select.epoll()

        # pylint: disable=consider-using-with
        self.tor_log_process: subprocess.Popen[bytes] = subprocess.Popen(
            [
                "/usr/bin/tail",
                "--lines=+0",
                "--follow=name",
                "--retry",
                "--",
                tcpl_tor_log_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert self.tor_log_process.stdout is not None
        self.tor_log_fileno: int = self.tor_log_process.stdout.fileno()
        self.epoll_obj.register(self.tor_log_fileno, select.EPOLLIN)
        self.epoll_obj.register(self.term_read_fd, select.EPOLLIN)

    def run(self) -> None:
        """
        Core function, launched by thread.
        """

        pending: bytes = b""
        while True:
            ready_fds: list[int] = [x[0] for x in self.epoll_obj.poll()]

            if self.term_read_fd in ready_fds:
                self.tor_log_process.kill()
                self.tor_log_process.wait()
                return

            if self.tor_log_fileno in ready_fds:
                ## Not readline(): lines left in its buffer do not wake epoll.
                chunk: bytes = os.read(self.tor_log_fileno, 65536)
                if chunk == b"":
                    ## At end of file, epoll reports the pipe as ready forever.
                    self.tor_log_process.kill()
                    self.tor_log_process.wait()
                    if pending != b"":
                        self.logLineRead.emit(
                            pending.decode("utf-8", errors="replace").strip()
                        )
                    return
                *line_list, pending = (pending + chunk).split(b"\n")
                for line in line_list:
                    self.logLineRead.emit(
                        line.decode("utf-8", errors="replace").strip()
                    )

    def close(self) -> None:
        """
        Stops the log process and frees all resources. Must not be called
        while run() is running.
        """

        self.tor_log_process.kill()
        self.tor_log_process.wait()
        self.epoll_obj.close()
        assert self.tor_log_process.stdout is not None
        self.tor_log_process.stdout.close()
        self.term_write_obj.close()
        os.close(self.term_read_fd)


class ExpanderWidget(QWidget):
    """
    A flat button with a widget underneath it. When the button is clicked,
    the widget is either hidden or shown, and an arrow next to the button's
    text changes direction to indicate whether the widget is expanded or
    collapsed. The widget is collapsed by default.
    """

    expanderOpened = pyqtSignal()
    expanderClosed = pyqtSignal()

    def __init__(
        self,
        label_text: str,
        contained_widget: QWidget,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)

        self.contained_widget: QWidget = contained_widget

        self.core_layout: QVBoxLayout = QVBoxLayout()
        self.core_layout.setContentsMargins(0, 0, 0, 0)
        self.button_layout: QHBoxLayout = QHBoxLayout()
        self.button_layout.setContentsMargins(0, 0, 0, 0)
        self.collapsed_icon: QIcon = QIcon(
            str(tcp_light_arrowhead_right_icon_path)
            if tcp_using_light_theme()
            else str(tcp_dark_arrowhead_right_icon_path)
        )
        self.expanded_icon: QIcon = QIcon(
            str(tcp_light_arrowhead_down_icon_path)
            if tcp_using_light_theme()
            else str(tcp_dark_arrowhead_down_icon_path)
        )

        self.toggle_button: QPushButton = QPushButton(label_text)
        self.toggle_button.setFlat(True)
        self.toggle_button.setStyleSheet("text-align: left")
        self.toggle_button.clicked.connect(self.toggle_widget)
        self.button_layout.addWidget(self.toggle_button)
        self.button_layout.addStretch()

        self.core_layout.addLayout(self.button_layout)
        self.core_layout.addWidget(self.contained_widget)

        self.collapse_widget()
        self.setLayout(self.core_layout)

    def collapse_widget(self) -> None:
        """
        Collapses the widget.
        """

        self.contained_widget.setVisible(False)
        self.toggle_button.setIcon(self.collapsed_icon)
        self.expanderClosed.emit()

    def expand_widget(self) -> None:
        """
        Expands the widget.
        """

        self.contained_widget.setVisible(True)
        self.toggle_button.setIcon(self.expanded_icon)
        self.expanderOpened.emit()

    def toggle_widget(self) -> None:
        """
        Toggles whether the widget is expanded or collapsed.
        """

        if self.contained_widget.isVisible():
            self.collapse_widget()
        else:
            self.expand_widget()


class TorBlockedState(Enum):
    """
    Whether it appears Tor has been blocked with the current settings or not.
    """

    UNKNOWN = 0
    LIKELY = 1
    NO = 2


class TorConnectState(Enum):
    """
    The state of an in-progress Tor connection. This is then mapped to various
    strings and UI states by ConnectingToTorPage.
    """

    PREPARING = 0
    STUCK_PREPARING = 1
    DIED_PREPARING = 2
    CONNECTING = 3
    STUCK_CONNECTING = 4
    STUCK_CONNECTING_BRIDGEWARN = 5
    DIED_CONNECTING = 6
    SETTING_UP = 7
    STUCK_SETTING_UP = 8
    STUCK_SETTING_UP_BRIDGEWARN = 9
    DIED_SETTING_UP = 10
    CONNECTED = 11


# pylint: disable=too-many-instance-attributes
class BasicModePage(QWidget):
    """
    Template for all pages in the wizard. Note that we do not use a QWizard
    so we retain the most control over wizard flow, buttons, styling, etc. with
    the least effort.
    """

    backClicked = pyqtSignal()
    exitClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)

        self.core_layout: QVBoxLayout = QVBoxLayout()
        self.widget_layout: QVBoxLayout = QVBoxLayout()
        self.widget_layout.setContentsMargins(10, 10, 10, 10)
        self.core_layout.addLayout(self.widget_layout)
        self.setLayout(self.core_layout)

        ## This string serves to alert devs and users if a page title gets
        ## forgotten. Please don't report a bug because you see this string in
        ## the code :)
        self.page_title: str = "UNDEFINED, please report this bug!"
        self.header_label: QLabel = QLabel()
        self.header_label.setTextFormat(Qt.TextFormat.RichText)

        self.separator_line: QFrame = QFrame()
        self.separator_line.setFrameStyle(
            QFrame.Shape.HLine | QFrame.Shadow.Plain
        )
        self.button_bar_layout: QHBoxLayout = QHBoxLayout()
        self.back_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-previous-symbolic"), " Back"
        )
        self.back_button.setAutoDefault(False)
        self.back_button.clicked.connect(self.backClicked.emit)
        self.exit_button: QPushButton = QPushButton(
            QIcon.fromTheme("application-exit"), " Exit"
        )
        self.exit_button.setAutoDefault(False)
        self.exit_button.clicked.connect(self.exitClicked.emit)

    def set_page_title(self, title: str) -> None:
        """
        Sets the page title and sets the header label's text to it.
        """

        self.page_title = title
        self.header_label.setText(f"<h2>{self.page_title}</h2>")
        self.widget_layout.addWidget(self.header_label)

    @staticmethod
    def set_primary_button_color(button: QPushButton) -> None:
        """
        Sets the stylesheet of the provided button so it renders with a green
        tint, marking it as primary.
        """
        if tcp_using_light_theme():
            button.setStyleSheet(f"background-color: {tcp_light_green.name()}")
        else:
            button.setStyleSheet(f"background-color: {tcp_dark_green.name()}")

    def populate_button_bar(
        self,
        button_list: list[QPushButton],
        primary_button_idx: int,
        include_back: bool,
    ) -> None:
        """
        Adds buttons to the button bar and adds the button bar to the page
        layout. A common "Back" button is included if include_back is True. An
        "Exit" button is always included. One of the buttons is marked as
        primary.

        Note that it is the responsibility of individual subclasses to add
        stretch to self.widget_layout if needed before calling this. If this is
        not done, the button bar may become much taller than expected.
        """

        if include_back:
            self.button_bar_layout.addWidget(self.back_button)
            self.button_bar_layout.addStretch()

        for idx, button in enumerate(button_list):
            self.button_bar_layout.addWidget(button)
            button.setAutoDefault(False)
            ## Only the first button should appear on the far left if there is
            ## no back button. In the future we might change this to allow
            ## "None" items in the button list and treat those as spacers, but
            ## that isn't needed for now.
            if idx == 0 and not include_back:
                self.button_bar_layout.addStretch()

        self.button_bar_layout.addWidget(self.exit_button)

        self.core_layout.addWidget(self.separator_line)
        self.core_layout.addLayout(self.button_bar_layout)

        if include_back:
            if primary_button_idx == 0:
                ## Back button is primary.
                self.set_primary_button_color(self.back_button)
                self.back_button.setDefault(True)
            ## Account for the back button when checking if any other button is
            ## primary.
            primary_button_idx -= 1

        if 0 <= primary_button_idx < len(button_list):
            ## A user-provided button is primary.
            self.set_primary_button_color(button_list[primary_button_idx])
            button_list[primary_button_idx].setDefault(True)
        elif primary_button_idx == len(button_list):
            ## Exit button is primary.
            self.set_primary_button_color(self.exit_button)
            self.exit_button.setDefault(True)

    def cleanup(self) -> None:
        """
        Does nothing here, but can be overridden by pages that need a cleanup
        routine.
        """


class WelcomePage(BasicModePage):
    """
    Presents a welcome message and directs the user which mode of Tor Control
    Panel to use.
    """

    expertModeClicked = pyqtSignal()
    continueClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Welcome")

        self.welcome_text_label: QLabel = QLabel(
            """\
<p>Welcome to the Tor Control Panel! This application will help you connect to
Tor, an Internet service for staying anonymous and working around Internet
censorship.</p>

<p>If you are familiar with Tor configuration already, click the "Switch to
Expert Mode" button below. Otherwise, click "Continue".</p>"""
        )
        self.welcome_text_label.setWordWrap(True)
        self.welcome_text_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.welcome_text_label)

        ## These widgets are made unconditionally so there is no risk of them
        ## being used when they aren't defined.
        assert tor_conf_info is not None
        self.proxy_warning_label: QLabel = QLabel(
            """\
<p><b>WARNING:</b> Tor is configured to use a proxy. This is almost always
unnecessary to connect to Tor. Proxies are often configured by mistake in an
attempt to connect to Tor in an environment where Tor is blocked. This
usually makes it impossible to connect to Tor even when other censorship
bypass settings are set up properly.</p>

<p>If you configured a proxy by mistake and wish to undo this, click the
button below. This will make Tor Control Panel delete any existing proxy
settings when saving Tor configuration later.</p>"""
        )
        self.proxy_warning_label.setWordWrap(True)
        self.proxy_warning_label.setTextFormat(Qt.TextFormat.RichText)
        self.clear_proxy_settings_layout: QHBoxLayout = QHBoxLayout()
        self.clear_proxy_settings_button: QPushButton = QPushButton(
            QIcon.fromTheme("edit-clear"), " Forget Proxy Settings"
        )
        self.clear_proxy_settings_button.clicked.connect(
            self.forget_proxy_settings
        )
        self.clear_proxy_settings_layout.addWidget(
            self.clear_proxy_settings_button
        )
        self.clear_proxy_settings_layout.addStretch()
        if tor_conf_info.proxy_type is not None:
            self.widget_layout.addWidget(self.proxy_warning_label)
            self.widget_layout.addLayout(self.clear_proxy_settings_layout)

        self.widget_layout.addStretch()

        self.switch_button: QPushButton = QPushButton(
            QIcon.fromTheme("system-switch-user-symbolic"),
            " Switch to Expert Mode",
        )
        self.switch_button.clicked.connect(self.expertModeClicked.emit)
        self.continue_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-next-symbolic"), " Continue"
        )
        self.continue_button.clicked.connect(self.continueClicked.emit)
        self.populate_button_bar(
            [self.switch_button, self.continue_button], 1, False
        )

    def forget_proxy_settings(self) -> None:
        """
        Clears all proxy settings from tor_conf_info.
        """

        assert tor_conf_info is not None
        tor_conf_info.proxy_type = None
        tor_conf_info.proxy_host = None
        tor_conf_info.proxy_port = None
        tor_conf_info.proxy_username = None
        tor_conf_info.proxy_password = None
        self.proxy_warning_label.setVisible(False)
        self.clear_proxy_settings_button.setVisible(False)


class ConnectCheckTorConnectedPage(BasicModePage):
    """
    Informs the user that they are already connected to Tor while allowing them
    to configure Tor anyway if they choose to.
    """

    configureAnywayClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Internet Connection Check")

        self.already_connected_label: QLabel = QLabel(
            """\
<p><b>This system is already connected to Tor.</b> You likely do not need to do
anything else to configure Tor. Click "Exit" below to exit this wizard.</p>"""
        )
        self.already_connected_label.setWordWrap(True)
        self.already_connected_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.already_connected_label)

        self.tor_journal_log_str: str = tcp_get_tor_journal_logs(self)

        self.log_view_widget: QPlainTextEdit = QPlainTextEdit(
            self.tor_journal_log_str
        )
        self.log_view_widget.setFont(tcp_monospace_font)
        self.log_view_widget.setReadOnly(True)

        self.technical_details_expander: ExpanderWidget = ExpanderWidget(
            "Technical details", self.log_view_widget
        )
        self.widget_layout.addWidget(self.technical_details_expander)
        self.widget_layout.addStretch()
        self.widget_layout_stretch_spacer: QSpacerItem | None = (
            extract_spacer_item(self.widget_layout)
        )
        assert self.widget_layout_stretch_spacer is not None
        self.technical_details_expander.expanderOpened.connect(
            functools.partial(
                collapse_spacer_and_fix_view_scroll,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                self.log_view_widget,
            )
        )
        self.technical_details_expander.expanderClosed.connect(
            functools.partial(
                resize_spacer,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                True,
            )
        )

        self.configure_anyway_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Configure Tor Anyway"
        )
        self.configure_anyway_button.clicked.connect(
            self.configureAnywayClicked.emit
        )
        self.populate_button_bar([self.configure_anyway_button], 2, True)


class ConnectCheckPage(BasicModePage):
    """
    Offers to check if the user's Internet connection is working.
    """

    connectionPresent = pyqtSignal()
    connectionAbsent = pyqtSignal(str)
    skipClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Internet Connection Check")

        self.connection_needed_label: QLabel = QLabel(
            """\
<p>You need an active Internet connection to use Tor. If you aren't sure if
your system is connected to the Internet, you can check now. If you know the
system has a working Internet connection, you can skip this step.</p>"""
        )
        self.connection_needed_label.setWordWrap(True)
        self.connection_needed_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.connection_needed_label)

        self.technical_details_label: QLabel = QLabel(
            """\
<p><code>network-test.debian.org</code> will be pinged to ensure remote
servers can be reached. No sensitive data will be sent in the process."""
        )
        self.technical_details_label.setWordWrap(True)
        self.technical_details_label.setTextFormat(Qt.TextFormat.RichText)
        self.technical_details_expander: ExpanderWidget = ExpanderWidget(
            "Technical details", self.technical_details_label
        )
        self.widget_layout.addWidget(self.technical_details_expander)

        self.offer_check_label: QLabel = QLabel(
            "<p>Check for Internet connectivity?</p>"
        )
        self.offer_check_label.setWordWrap(True)
        self.offer_check_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.offer_check_label)

        self.check_progress_bar: QProgressBar = QProgressBar()
        self.check_progress_bar.setMinimum(0)
        self.check_progress_bar.setMaximum(0)
        self.widget_layout.addWidget(self.check_progress_bar)
        self.check_progress_bar.setVisible(False)
        self.widget_layout.addStretch()

        self.check_button: QPushButton = QPushButton(
            QIcon.fromTheme("internet-services"), " Check"
        )
        self.check_button.clicked.connect(self.check_internet_connection)
        self.skip_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-next-symbolic"), " Skip"
        )
        self.skip_button.clicked.connect(self.skipClicked.emit)
        self.populate_button_bar(
            [self.check_button, self.skip_button], 1, True
        )

        self.internet_check_thread: QThread | None = None
        self.internet_check_obj: InternetConnectionChecker = (
            InternetConnectionChecker()
        )
        self.cleaning_up: bool = False
        self.internet_check_obj.connectionPresent.connect(
            self.report_connection_present
        )
        self.internet_check_obj.connectionAbsent.connect(
            self.report_connection_absent
        )

    def report_connection_present(self) -> None:
        """
        Passes on that an Internet connection was found.
        """

        if not self.cleaning_up:
            self.connectionPresent.emit()

    def report_connection_absent(self, error_str: str) -> None:
        """
        Passes on that no Internet connection was found.
        """

        if not self.cleaning_up:
            self.connectionAbsent.emit(error_str)

    def check_internet_connection(self) -> None:
        """
        Starts asynchronously checking for an Internet connection.
        """

        self.internet_check_thread = tcp_create_thread_for_object(
            self.internet_check_obj
        )
        self.offer_check_label.setText(
            "<p>Checking for Internet connectivity, please wait...</p>"
        )
        self.check_progress_bar.setVisible(True)
        self.back_button.setEnabled(False)
        self.check_button.setEnabled(False)
        self.skip_button.setEnabled(False)

    def cleanup(self) -> None:
        """
        Quits the Internet checker thread during page removal.
        """

        ## The thread may still queue a signal while we wait for it.
        self.cleaning_up = True
        if self.internet_check_thread is not None:
            self.internet_check_thread.quit()
            self.internet_check_thread.wait()


class InternetConnectionFoundPage(BasicModePage):
    """
    Informs the user that an Internet connection has been detected.
    """

    continueClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Internet Connection Found")

        self.connection_found_label: QLabel = QLabel(
            """\
<p>Tor Control Panel has found a working Internet connection. Click "Continue"
to proceed.</p>"""
        )
        self.connection_found_label.setWordWrap(True)
        self.connection_found_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.connection_found_label)
        self.widget_layout.addStretch()

        self.continue_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-next-symbolic"), " Continue"
        )
        self.continue_button.clicked.connect(self.continueClicked.emit)
        self.populate_button_bar([self.continue_button], 1, True)


class NoInternetConnectionPage(BasicModePage):
    """
    Informs the user that no Internet connection could be detected and offers
    to re-check.
    """

    retryClicked = pyqtSignal()
    proxyClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("No Internet Connection")

        self.no_detect_label: QLabel = QLabel(
            """\
<p>Tor Control Panel could not detect an active Internet connection. Possible
causes:</p>

<ul>
<li>A network cable might be unplugged.</li>
<li>WiFi connectivity might be absent or the signal could be low.</li>
</ul>

<p>Please connect to the Internet, then click "Retry" to return to the
"Internet Connection Check" page.</p>"""
        )
        self.no_detect_label.setWordWrap(True)
        self.no_detect_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.no_detect_label)

        self.proxy_config_label: QLabel = QLabel(
            """\
<p>It is possible, though very unlikely, that your network requires a proxy to
access the Internet. If you know this to be the case, you can configure a proxy
by clicking <a href="proxyconfig">here</a>. <b>The vast majority of users do
not need to configure a proxy, and proxy configuration has nothing to do with
working around censorship in all but the most unusual situations.</b> Do not
configure a proxy unless you are absolutely sure you need to and know for
certain the details of your network's proxy."""
        )
        self.proxy_config_label.setWordWrap(True)
        self.proxy_config_label.setTextFormat(Qt.TextFormat.RichText)
        self.proxy_config_label.linkActivated.connect(self.proxy_config_click)
        self.advanced_options_expander: ExpanderWidget = ExpanderWidget(
            "Advanced Options (not recommended)", self.proxy_config_label
        )
        self.widget_layout.addWidget(self.advanced_options_expander)
        self.widget_layout.addStretch()

        self.retry_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-up-symbolic"), "Retry"
        )
        self.retry_button.clicked.connect(self.retryClicked.emit)
        self.populate_button_bar([self.retry_button], 1, True)

    def proxy_config_click(self, link_str: str) -> None:
        """
        Activated if someone clicks on a link in the proxy config label.
        """

        if link_str == "proxyconfig":
            self.proxyClicked.emit()


class ConfigureProxyPage(BasicModePage):
    """
    Allows the user to configure proxy settings.
    """

    continueClicked = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        assert tor_conf_info is not None

        super().__init__(parent)
        self.set_page_title("Configure Proxy")

        self.warning_label: QLabel = QLabel(
            """\
<p><b>Warning:</b> If you are here because you cannot get bridges to work,
<b>STOP.</b> Proxy configuration is only useful if you know your network
requires a proxy to connect to the Internet, or if you are using a third-party
anti-censorship tool. If neither is true, you <b>must not</b> configure a
proxy. <b>Click "Back" now unless you know what you are doing.</b></p>"""
        )
        self.warning_label.setWordWrap(True)
        self.warning_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.warning_label)

        self.proxy_type_layout: QHBoxLayout = QHBoxLayout()
        self.proxy_type_label: QLabel = QLabel("Select a proxy type:")
        self.proxy_type_layout.addWidget(self.proxy_type_label)
        self.proxy_type_combo_box: QComboBox = (
            tcp_create_proxy_type_combo_box()
        )
        if tor_conf_info.proxy_type is not None:
            self.proxy_type_combo_box.setCurrentText(tor_conf_info.proxy_type)
        self.proxy_type_combo_box.textActivated.connect(
            self.handle_proxy_type_change
        )
        self.proxy_type_layout.addWidget(self.proxy_type_combo_box)
        self.proxy_type_layout.addStretch()
        self.widget_layout.addLayout(self.proxy_type_layout)

        self.proxy_prompt_label: QLabel = QLabel(
            "Type proxy configuration details below:"
        )
        self.widget_layout.addWidget(self.proxy_prompt_label)

        self.proxy_config_frame: QFrame = QFrame()
        self.proxy_config_frame.setLineWidth(2)
        self.proxy_config_frame.setFrameStyle(
            QFrame.Shape.Panel | QFrame.Shadow.Sunken
        )
        self.proxy_config_layout: QVBoxLayout = QVBoxLayout()
        self.proxy_config_widget: TcpProxyConfigWidget = TcpProxyConfigWidget(
            tor_conf_info.proxy_type
        )
        self.proxy_config_widget.set_host(tor_conf_info.proxy_host)
        self.proxy_config_widget.set_port(str(tor_conf_info.proxy_port))
        self.proxy_config_widget.set_user(tor_conf_info.proxy_username)
        self.proxy_config_widget.set_pass(tor_conf_info.proxy_password)
        self.proxy_config_layout.addWidget(self.proxy_config_widget)
        self.proxy_config_frame.setLayout(self.proxy_config_layout)
        self.widget_layout.addWidget(self.proxy_config_frame)

        self.continue_label: QLabel = QLabel(
            """\
<p>Click "Continue" to accept these settings and return to the previous
step.</p>"""
        )
        self.continue_label.setWordWrap(True)
        self.continue_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.continue_label)
        self.widget_layout.addStretch()

        self.continue_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-next-symbolic"), " Continue"
        )
        self.continue_button.clicked.connect(self.continue_maybe)
        self.populate_button_bar([self.continue_button], 0, True)

    def handle_proxy_type_change(self, proxy_type: str) -> None:
        """
        Adjusts the proxy type of the proxy config widget.
        """

        self.proxy_config_widget.set_proxy_type(proxy_type)

    def continue_maybe(self) -> None:
        """
        Validates proxy config. If the config is valid, loads it into
        tor_conf_info, and continues to the next page.
        """

        assert tor_conf_info is not None

        # pylint: disable=duplicate-code
        extracted_proxy_config: (
            tuple[str | None, str | None, int | None, str | None, str | None]
            | None
        ) = tcp_validate_and_extract_proxy_config(
            self, self.proxy_type_combo_box, self.proxy_config_widget
        )
        if extracted_proxy_config is None:
            return

        (
            tor_conf_info.proxy_type,
            tor_conf_info.proxy_host,
            tor_conf_info.proxy_port,
            tor_conf_info.proxy_username,
            tor_conf_info.proxy_password,
        ) = extracted_proxy_config

        self.continueClicked.emit()


class SelectScenarioPage(BasicModePage):
    """
    Displays several scenarios to the user to help them choose how to
    configure Tor.
    """

    connectNowClicked = pyqtSignal()
    configureBridgesClicked = pyqtSignal()
    disableTorClicked = pyqtSignal()
    proxyClicked = pyqtSignal()

    # pylint: disable=too-many-statements
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Select Scenario")

        self.select_scenario_label: QLabel = QLabel(
            """\
<p>Find the scenario that best describes what you need below, and click the
corresponding button.</p>"""
        )
        self.select_scenario_label.setWordWrap(True)
        self.select_scenario_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.select_scenario_label)

        self.connect_now_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"), " Connect Now"
        )
        self.connect_now_button.clicked.connect(self.connectNowClicked.emit)
        self.connect_now_frame: QFrame = self.__create_option_frame(
            """\
<p>My Internet connection allows connecting to the Tor network. If in doubt,
try this first.</p>""",
            self.connect_now_button,
        )
        self.widget_layout.addWidget(self.connect_now_frame)

        self.configure_bridges_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Configure Bridges"
        )
        self.configure_bridges_button.clicked.connect(
            self.configureBridgesClicked.emit
        )
        self.configure_bridges_frame: QFrame = self.__create_option_frame(
            """\
<p>My Internet connection blocks access to the Tor network. Try this if
"Connect Now" above fails.</p>""",
            self.configure_bridges_button,
        )
        self.widget_layout.addWidget(self.configure_bridges_frame)

        self.disable_tor_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-unavailable-symbolic"),
            " Disable Tor",
        )
        self.disable_tor_button.clicked.connect(self.disableTorClicked.emit)
        self.disable_tor_frame: QFrame = self.__create_option_frame(
            """\
<p>I do not currently want to connect to the Tor network or access the
Internet within Whonix.</p>""",
            self.disable_tor_button,
        )
        self.widget_layout.addWidget(self.disable_tor_frame)

        self.proxy_config_label: QLabel = QLabel(
            """\
<p>If you are using a third-party censorship circumvention tool, you may need
to use a proxy provided by the tool. You can do this by clicking
<a href="proxyconfig">here</a>. This is <b>strongly discouraged</b> unless you
know you are using such a tool and that the tool requires this. Do not
configure a proxy just because you cannot get bridges to work.</p>
"""
        )
        self.proxy_config_label.setWordWrap(True)
        self.proxy_config_label.setTextFormat(Qt.TextFormat.RichText)
        self.proxy_config_label.linkActivated.connect(self.proxy_config_click)
        self.advanced_options_expander: ExpanderWidget = ExpanderWidget(
            "Advanced Options (not recommended)", self.proxy_config_label
        )
        self.widget_layout.addWidget(self.advanced_options_expander)
        self.widget_layout.addStretch()

        self.populate_button_bar([], -1, True)

    @staticmethod
    def __create_option_frame(
        label_text: str, opt_button: QPushButton
    ) -> QFrame:
        """
        Generates a QFrame containing a label and a button for selecting a
        tool use scenario.
        """

        out_frame: QFrame = QFrame()
        out_frame.setLineWidth(2)
        out_frame.setFrameStyle(QFrame.Shape.Panel | QFrame.Shadow.Sunken)
        frame_layout: QVBoxLayout = QVBoxLayout()
        frame_label: QLabel = QLabel(label_text)
        frame_label.setWordWrap(True)
        frame_label.setTextFormat(Qt.TextFormat.RichText)
        frame_layout.addWidget(frame_label)
        frame_button_layout: QHBoxLayout = QHBoxLayout()
        frame_button_layout.addStretch()
        frame_button_layout.addWidget(opt_button)
        frame_layout.addLayout(frame_button_layout)
        out_frame.setLayout(frame_layout)
        return out_frame

    def proxy_config_click(self, link_str: str) -> None:
        """
        Activated if someone clicks on a link in the proxy config label.
        """

        if link_str == "proxyconfig":
            self.proxyClicked.emit()


class ReadyToConnectPage(BasicModePage):
    """
    Presents the user a summary of their chosen Tor configuration settings,
    and allows them to connect to Tor with those settings.
    """

    ## The string in this signal will be the torrc contents. We could handle
    ## writing the torrc file here, but it makes more sense to do it in the
    ## same routine that (re)starts Tor.
    connectClicked = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Ready to Connect")

        assert tor_conf_info is not None

        self.torrc_contents: str = tcpl_gen_torrc_contents(tor_conf_info)
        bridge_info_str: str = "No bridges will be used."
        if len(tor_conf_info.bridge_type_set) == 1:
            bridge_info_str = f"""<b>{
html.escape(tcpl_bridge_name_dict[
    list(tor_conf_info.bridge_type_set)[0]
])}</b> bridges will be used."""
        elif len(tor_conf_info.bridge_type_set) > 1:
            bridge_info_str = "<b>Multiple bridge types</b> will be used."
        proxy_info_str: str = "No proxy will be used."
        if tor_conf_info.proxy_type is not None:
            if tor_conf_info.proxy_type == tcpl_proxy_type_http_str:
                proxy_info_str = (
                    f"An <b>{html.escape(tor_conf_info.proxy_type)}</b> "
                    + "proxy will be used."
                )
            else:
                proxy_info_str = (
                    f"A <b>{html.escape(tor_conf_info.proxy_type)}</b> "
                    + "proxy will be used."
                )

        ## Qt mangles spacing between some of the list items for unknown
        ## reasons. Setting top and bottom margins to 0px seems to fix the
        ## issue.
        self.connect_info_label: QLabel = QLabel(
            f"""\
<ul style="margin-top: 0px; margin-bottom: 0px;">
  <li>
    <p style="margin-top: 0px; margin-bottom: 0px;">Bridge status:</p>
    <ul>
      <li>
        <p style="margin-top: 0px; margin-bottom: 0px;">{bridge_info_str}</p>
      </li>
    </ul>
  </li>
  <li>
    <p style="margin-top: 0px; margin-bottom: 0px;">Proxy status:</p>
    <ul>
      <li>
        <p style="margin-top: 0px; margin-bottom: 0px;">{proxy_info_str}</p>
      </li>
    </ul>
  </li>
</ul>"""
        )
        self.connect_info_label.setWordWrap(True)
        self.connect_info_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.connect_info_label)

        self.torrc_view_widget: QPlainTextEdit = QPlainTextEdit(
            self.torrc_contents
        )
        self.torrc_view_widget.setFont(tcp_monospace_font)
        self.torrc_view_widget.setReadOnly(True)
        self.torrc_contents_expander: ExpanderWidget = ExpanderWidget(
            "Torrc contents", self.torrc_view_widget
        )
        self.widget_layout.addWidget(self.torrc_contents_expander)
        self.widget_layout.addStretch()
        self.widget_layout_stretch_spacer: QSpacerItem | None = (
            extract_spacer_item(self.widget_layout)
        )
        assert self.widget_layout_stretch_spacer is not None
        self.torrc_contents_expander.expanderOpened.connect(
            functools.partial(
                collapse_spacer_and_fix_view_scroll,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                self.torrc_view_widget,
            )
        )
        self.torrc_contents_expander.expanderClosed.connect(
            functools.partial(
                resize_spacer,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                True,
            )
        )

        self.connect_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"), " Connect"
        )
        self.connect_button.clicked.connect(
            functools.partial(self.connectClicked.emit, self.torrc_contents)
        )
        self.populate_button_bar([self.connect_button], 1, True)


class ConfigureBridgesPage(BasicModePage):
    """
    Allows the user to choose what kind of bridges to use, and lets them
    configure custom bridges if they so choose.
    """

    ## This signal's string contains which bridge type was clicked.
    builtinBridgeClicked = pyqtSignal(str)
    privateBridgesClicked = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Configure Bridges")

        self.contents_scroll_area: QScrollArea
        self.contents_layout: QVBoxLayout
        self.contents_scroll_area, self.contents_layout = (
            create_scroll_container()
        )

        self.configure_bridges_label: QLabel = QLabel(
            """\
<p>Tor bridges are non-public, less-public, or difficult-to-block servers
that let you connect to Tor even if normal Tor servers are blocked. Bridges
can also disguise Tor traffic to make it harder to block.</p>

<p>Note that Tor bridges are only good for bypassing censorship. They are not
an effective way to hide that you are using Tor. For more information, click
<a
href="https://www.whonix.org/wiki/Hide_Tor_from_your_Internet_Service_Provider"
>here</a>.</p>

<p>Select the type of Tor bridges to use.</p>"""
        )
        self.configure_bridges_label.setWordWrap(True)
        self.configure_bridges_label.setTextFormat(Qt.TextFormat.RichText)
        self.configure_bridges_label.linkActivated.connect(
            functools.partial(tcp_open_link_maybe, parent=self)
        )
        self.contents_layout.addWidget(self.configure_bridges_label)

        self.obfs4_builtin_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"),
            " Use built-in obfs4 bridges",
        )
        self.obfs4_builtin_button.clicked.connect(
            functools.partial(self.builtinBridgeClicked.emit, "obfs4")
        )
        self.obfs4_private_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"),
            " Configure private bridges",
        )
        self.obfs4_private_button.clicked.connect(
            functools.partial(self.privateBridgesClicked.emit, "obfs4")
        )
        self.obfs4_frame: QFrame = self.__create_bridge_frame(
            "obfs4",
            """\
<p>Commonly used, relatively fast, and reliable. Tor network traffic is made
to look like nothing in particular.</p>

<p>Try using built-in bridges first. If these do not work, try to configure
private bridges.</p>""",
            [self.obfs4_builtin_button, self.obfs4_private_button],
        )
        self.contents_layout.addWidget(self.obfs4_frame)

        self.webtunnel_builtin_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"),
            " Use built-in Webtunnel bridges",
        )
        self.webtunnel_builtin_button.clicked.connect(
            functools.partial(self.builtinBridgeClicked.emit, "webtunnel")
        )
        self.webtunnel_private_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Configure private bridges"
        )
        self.webtunnel_private_button.clicked.connect(
            functools.partial(self.privateBridgesClicked.emit, "webtunnel")
        )
        self.webtunnel_frame: QFrame = self.__create_bridge_frame(
            "Webtunnel",
            """\
<p>Commonly used, relatively fast, and reliable. Tor network traffic is made
to look like normal web browser use. Try this if obfs4 fails.</p>

<p>Try using built-in bridges first. If these do not work, try to configure
private bridges.</p>""",
            [self.webtunnel_builtin_button, self.webtunnel_private_button],
        )
        self.contents_layout.addWidget(self.webtunnel_frame)

        self.use_meek_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"), " Use Meek"
        )
        self.use_meek_button.clicked.connect(
            functools.partial(self.builtinBridgeClicked.emit, "meek_lite")
        )
        self.meek_frame: QFrame = self.__create_bridge_frame(
            "Meek",
            """\
<p>Very slow but reasonably reliable. Tor network traffic is hidden inside
connections to major websites, making it nearly impossible to block. Use this
if obfs4 and Webtunnel are blocked and you cannot get private bridges to
work.</p>""",
            [self.use_meek_button],
        )
        self.contents_layout.addWidget(self.meek_frame)

        self.use_snowflake_button: QPushButton = QPushButton(
            QIcon.fromTheme("network-wired-symbolic"), " Use Snowflake"
        )
        self.use_snowflake_button.clicked.connect(
            functools.partial(self.builtinBridgeClicked.emit, "snowflake")
        )
        self.snowflake_frame: QFrame = self.__create_bridge_frame(
            "Snowflake",
            """\
<p>Faster than meek but more commonly blocked and less reliable. Use if obfs4
and Webtunnel are completely unusable and Meek is too slow.</p>""",
            [self.use_snowflake_button],
        )
        self.contents_layout.addWidget(self.snowflake_frame)
        self.contents_layout.addStretch()
        self.widget_layout.addWidget(self.contents_scroll_area)

        self.populate_button_bar([], -1, True)

    @staticmethod
    def __create_bridge_frame(
        title_text: str, label_text: str, button_list: list[QPushButton]
    ) -> QFrame:
        """
        Generates a QFrame containing a collapsed ExpanderWidget, which in
        turn contains a description of a bridge type and some buttons for
        working with that bridge type.
        """

        out_frame: QFrame = QFrame()
        out_frame.setLineWidth(2)
        out_frame.setFrameStyle(QFrame.Shape.Panel | QFrame.Shadow.Sunken)
        contain_layout: QVBoxLayout = QVBoxLayout()
        contain_widget: QWidget = QWidget()
        bridge_layout: QVBoxLayout = QVBoxLayout()
        bridge_label: QLabel = QLabel(label_text)
        bridge_label.setWordWrap(True)
        bridge_label.setTextFormat(Qt.TextFormat.RichText)
        bridge_layout.addWidget(bridge_label)
        button_layout: QHBoxLayout = QHBoxLayout()
        button_layout.addStretch()
        for button in button_list:
            button_layout.addWidget(button)
        bridge_layout.addLayout(button_layout)
        contain_widget.setLayout(bridge_layout)
        bridge_expander: ExpanderWidget = ExpanderWidget(
            title_text, contain_widget
        )
        contain_layout.addWidget(bridge_expander)
        out_frame.setLayout(contain_layout)
        return out_frame


class ConfigurePrivateBridgesPage(BasicModePage):
    """
    Allows the user to configure bridges from BridgesDB or similar.
    """

    continueClicked = pyqtSignal(str, str)

    def __init__(self, bridge_type: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Configure Private Bridges")

        ## This is stored and passed around so this page can be restored
        ## properly if a user configures private bridges, then clicks "Back"
        ## on the "Ready to Connect" page.
        self.orig_bridge_type: str = bridge_type

        self.contents_scroll_area: QScrollArea
        self.contents_layout: QVBoxLayout
        self.contents_scroll_area, self.contents_layout = (
            create_scroll_container()
        )

        self.top_label: QLabel = QLabel(
            """\
<p>Use one of the following methods to obtain private bridge configuration
info from the Tor Project:</p>
"""
        )
        self.top_label.setWordWrap(True)
        self.top_label.setTextFormat(Qt.TextFormat.RichText)
        self.contents_layout.addWidget(self.top_label)

        self.bridgesdb_label: QLabel = QLabel(
            f"""\
<ol>
<li>Open a web browser, and visit <a href="https://bridges.torproject.org"
  >https://bridges.torproject.org</a>.</li>
<li>Click the "Get Bridges" button underneath "Step 2".</li>
<li>Under "Do you need a pluggable transport?", select
  "{html.escape(bridge_type)}".</li>
<li>Click "Get Bridges".</li>
<li>Copy the bridge configuration info you are given, and paste it into the
  text box below.</li>
</ol>"""
        )
        self.bridgesdb_label.setWordWrap(True)
        self.bridgesdb_label.setTextFormat(Qt.TextFormat.RichText)
        self.bridgesdb_label.linkActivated.connect(tcp_open_link_maybe)
        self.bridgesdb_expander: ExpanderWidget = ExpanderWidget(
            "Get bridge info from a web page (easiest)",
            self.bridgesdb_label,
        )
        self.contents_layout.addWidget(self.bridgesdb_expander)

        ## TODO: Is there any way to request Webtunnel bridges over email?
        self.bridges_email_label: QLabel = QLabel(
            """\
<ol>
<li>Obtain or log into a GMail or Riseup email account. Other email providers
  are rejected by the Tor Project.</li>
<li>Compose a new email.</li>
<li>In the "To:" field, type <b>bridges@torproject.org</b></li>
<li>In the "Subject:" field, type <b>get bridges</b></li>
<li>In the body of the email, type <b>get bridges</b></li>
<li>Click "Send".</li>
<li>Copy the lines beginning with "obfs4", and paste them into the text box
  below. Take care to not copy any of the surrounding text.</li>
</ol>"""
        )
        self.bridges_email_label.setWordWrap(True)
        self.bridges_email_label.setTextFormat(Qt.TextFormat.RichText)
        self.bridges_email_expander: ExpanderWidget = ExpanderWidget(
            "Get bridge info via email", self.bridges_email_label
        )
        self.contents_layout.addWidget(self.bridges_email_expander)

        self.bottom_label: QLabel = QLabel(
            """\
<p>Paste bridge configuration info into the text box below, then click
"Continue".</p>"""
        )
        self.bottom_label.setWordWrap(True)
        self.bottom_label.setTextFormat(Qt.TextFormat.RichText)
        self.contents_layout.addWidget(self.bottom_label)

        self.bridge_lines_edit: QPlainTextEdit = QPlainTextEdit()
        self.bridge_lines_edit.setFont(tcp_monospace_font)
        self.contents_layout.addWidget(self.bridge_lines_edit)
        self.widget_layout.addWidget(self.contents_scroll_area)

        self.continue_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-next-symbolic"), " Continue"
        )
        self.continue_button.clicked.connect(self.validate_bridge_lines)
        self.populate_button_bar([self.continue_button], 1, True)

    def validate_bridge_lines(self) -> None:
        """
        Validates the user-provided bridge lines. Pops up a warning if they
        are invalid, continues to the next page otherwise.
        """

        bridge_lines_str: str = tcpl_clean_up_bridge_lines_str(
            self.bridge_lines_edit.toPlainText()
        )
        bridge_line_list: list[str] = bridge_lines_str.split("\n")
        error_message_maybe: str | None = tcpl_validate_bridge_lines(
            bridge_line_list
        )
        if isinstance(error_message_maybe, str):
            tcp_show_bridge_validate_error(self, error_message_maybe)
            return
        ## Ideally we would emit the string list, but PyQt might not handle
        ## Python lists in signal emissions very well.
        self.continueClicked.emit(self.orig_bridge_type, bridge_lines_str)

    def populate_bridge_lines(self, bridge_lines_str: str) -> None:
        """
        Places the provided bridge lines string into the line editor.
        """

        self.bridge_lines_edit.setPlainText(bridge_lines_str)


class TorDisabledPage(BasicModePage):
    """
    Informs the user that Tor has been disabled.
    """

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Tor Disabled")

        self.tor_disabled_label: QLabel = QLabel(
            """\
<p>Tor has been disabled. You will not be able to use the Internet in
Whonix-Gateway or Whonix-Workstation.</p>

<p>If you wish to enable Tor, click "Back" to return to the "Select Scenario"
page. Otherwise, click "Exit" to exit the wizard.</p>"""
        )
        self.tor_disabled_label.setWordWrap(True)
        self.tor_disabled_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.tor_disabled_label)
        self.widget_layout.addStretch()

        self.populate_button_bar([], 1, True)


class ConnectingToTorPage(BasicModePage):
    """
    Shows the user info about the Tor connection process and guides them on
    what they should do if a connection isn't being established in a
    reasonable amount of time.
    """

    configureBridgesClicked = pyqtSignal()
    selectScenarioClicked = pyqtSignal()

    step_timeout_sec: int = 20

    # pylint: disable=too-many-statements
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.set_page_title("Connecting to Tor")

        self.elapsed_time: int = 0
        self.cur_step_timeout_sec: int = self.step_timeout_sec
        self.saw_bridge_error: bool = False
        self.connect_state: TorConnectState = TorConnectState.PREPARING

        self.status_layout: QHBoxLayout = QHBoxLayout()
        self.status_widget: QWidget = QWidget()
        self.status_widget.setMinimumWidth(500)
        self.status_widget_layout: QVBoxLayout = QVBoxLayout()
        self.status_label_layout: QHBoxLayout = QHBoxLayout()

        self.preparing_label: QLabel = QLabel("Preparing")
        self.preparing_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.preparing_label.setAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.status_label_layout.addWidget(self.preparing_label)
        self.status_label_layout.setStretch(0, 1)

        self.connecting_label: QLabel = QLabel("Connecting")
        self.connecting_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.connecting_label.setAlignment(
            Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter
        )
        self.status_label_layout.addWidget(self.connecting_label)
        self.status_label_layout.setStretch(1, 2)

        self.setting_up_label: QLabel = QLabel("Setting up")
        self.setting_up_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.setting_up_label.setAlignment(
            Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter
        )
        self.status_label_layout.addWidget(self.setting_up_label)
        self.status_label_layout.setStretch(2, 2)

        self.connected_label: QLabel = QLabel("Connected")
        self.connected_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.connected_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.status_label_layout.addWidget(self.connected_label)
        self.status_widget_layout.addLayout(self.status_label_layout)
        self.status_label_layout.setStretch(3, 1)

        self.progress_step_bar: TcpProgressStepBar = TcpProgressStepBar(
            [
                TcpProgressStepState.IN_PROGRESS,
                TcpProgressStepState.DORMANT,
                TcpProgressStepState.DORMANT,
                TcpProgressStepState.DORMANT,
            ],
            1,
        )
        self.status_widget_layout.addWidget(self.progress_step_bar)

        self.timer_info_layout: QGridLayout = QGridLayout()

        self.elapsed_time_label: QLabel = QLabel()
        self.elapsed_time_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.timer_info_layout.addWidget(self.elapsed_time_label, 0, 0, 1, 1)

        self.step_timeout_label: QLabel = QLabel()
        self.step_timeout_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.timer_info_layout.addWidget(self.step_timeout_label, 1, 0, 1, 1)

        self.timer_info_separator: QFrame = QFrame()
        self.timer_info_separator.setFrameStyle(
            QFrame.Shape.VLine | QFrame.Shadow.Plain
        )
        self.timer_info_layout.addWidget(self.timer_info_separator, 0, 1, 2, 1)

        self.tor_blocked_label: QLabel = QLabel()
        self.tor_blocked_label.setTextFormat(Qt.TextFormat.RichText)
        self.timer_info_layout.addWidget(self.tor_blocked_label, 0, 2, 1, 1)
        self.status_widget_layout.addLayout(self.timer_info_layout)
        self.status_widget.setLayout(self.status_widget_layout)

        self.status_layout.addStretch()
        self.status_layout.addWidget(self.status_widget)
        self.status_layout.addStretch()
        self.widget_layout.addLayout(self.status_layout)

        self.guidance_label: QLabel = QLabel()
        self.guidance_label.setWordWrap(True)
        self.guidance_label.setTextFormat(Qt.TextFormat.RichText)
        self.widget_layout.addWidget(self.guidance_label)

        self.fixup_button_layout: QHBoxLayout = QHBoxLayout()
        self.configure_bridges_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Open Configure Bridges Page"
        )
        self.configure_bridges_button.clicked.connect(
            self.configureBridgesClicked.emit
        )
        self.configure_bridges_button.setVisible(False)
        self.fixup_button_layout.addWidget(self.configure_bridges_button)

        self.select_scenario_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Open Select Scenario Page"
        )
        self.select_scenario_button.clicked.connect(
            self.selectScenarioClicked.emit
        )
        self.select_scenario_button.setVisible(False)
        self.fixup_button_layout.addWidget(self.select_scenario_button)
        self.fixup_button_layout.addStretch()
        self.widget_layout.addLayout(self.fixup_button_layout)

        self.technical_details_widget: QWidget = QWidget()
        self.technical_details_layout: QVBoxLayout = QVBoxLayout()

        self.bootstrap_label: QLabel = QLabel("Bootstrapping...")
        self.bootstrap_label.setWordWrap(True)
        self.bootstrap_label.setTextFormat(Qt.TextFormat.PlainText)
        self.technical_details_layout.addWidget(self.bootstrap_label)

        self.bootstrap_progress: QProgressBar = QProgressBar()
        self.bootstrap_progress.setMinimum(0)
        self.bootstrap_progress.setMaximum(100)
        self.bootstrap_progress.setValue(0)
        self.technical_details_layout.addWidget(self.bootstrap_progress)

        self.log_view_widget: QPlainTextEdit = QPlainTextEdit()
        self.log_view_widget.setFont(tcp_monospace_font)
        self.log_view_widget.setReadOnly(True)
        self.technical_details_layout.addWidget(self.log_view_widget)
        self.technical_details_widget.setLayout(self.technical_details_layout)

        self.technical_details_expander: ExpanderWidget = ExpanderWidget(
            "Technical details", self.technical_details_widget
        )
        self.widget_layout.addWidget(self.technical_details_expander)
        self.widget_layout.addStretch()
        self.widget_layout_stretch_spacer: QSpacerItem | None = (
            extract_spacer_item(self.widget_layout)
        )
        assert self.widget_layout_stretch_spacer is not None
        self.technical_details_expander.expanderOpened.connect(
            functools.partial(
                collapse_spacer_and_fix_view_scroll,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                self.log_view_widget,
            )
        )
        self.technical_details_expander.expanderClosed.connect(
            functools.partial(
                resize_spacer,
                self.widget_layout,
                self.widget_layout_stretch_spacer,
                True,
            )
        )

        self.populate_button_bar([], -1, True)

        self.sync_ui_state()

        self.cleaning_up: bool = False

        self.track_timer: QTimer = QTimer()
        self.track_timer.setInterval(1000)
        self.track_timer.timeout.connect(self.timer_tick)
        self.track_timer.start()

        # pylint: disable=duplicate-code
        self.tor_monitor: TcpTorMonitor = TcpTorMonitor()
        self.tor_monitor.torActiveChanged.connect(self.tor_active_changed)
        self.tor_monitor.torBootstrapChanged.connect(
            self.tor_bootstrap_changed
        )
        self.tor_monitor.torControllerConnectFailed.connect(
            self.tor_controller_connect_failed
        )

        self.tor_log_stream: TorLogStream | None = None
        self.tor_log_thread: QThread | None = None

        self.tor_restarter: TcpTorRestarter = TcpTorRestarter()
        self.tor_restarter.torStarted.connect(self.tor_restart_success)
        self.tor_restarter.torStartFailed.connect(self.tor_restart_failed)
        self.tor_restarter_thread: QThread = tcp_create_thread_for_object(
            self.tor_restarter
        )

    def cleanup(self) -> None:
        """
        Stops watching Tor and its log during page removal.
        """

        self.cleaning_up = True

        self.track_timer.stop()
        self.tor_monitor.stop_watch()
        if self.tor_log_stream is not None:
            assert self.tor_log_thread is not None
            ## Any byte can be used here, TorLogStream doesn't care what.
            self.tor_log_stream.term_write_obj.write(b".")
            self.tor_log_thread.quit()
            self.tor_log_thread.wait()
            self.tor_log_stream.close()
        self.tor_restarter_thread.quit()
        self.tor_restarter_thread.wait()

    def tor_restart_success(self) -> None:
        """
        Starts watching Tor status once Tor finishes restarting.
        """

        if not self.cleaning_up:
            self.tor_monitor.start_watch()
            ## Not earlier: the restart replaces the log file, so this would
            ## show the log of the previous Tor process.
            self.tor_log_stream = TorLogStream()
            self.tor_log_stream.logLineRead.connect(self.append_log_line)
            self.tor_log_thread = tcp_create_thread_for_object(
                self.tor_log_stream
            )

    # pylint: disable=unused-argument
    def tor_restart_failed(self, error_str: str) -> None:
        """
        Handles a failure to restart Tor.
        """

        if self.cleaning_up:
            return
        self.connect_state = TorConnectState.DIED_PREPARING
        self.append_log_line(tcp_get_tor_journal_logs(self))
        self.sync_ui_state()

    def append_log_line(self, log_line: str) -> None:
        """
        Appends a Tor log line to the log view widget.
        """

        self.log_view_widget.appendPlainText(log_line)

    def tor_active_changed(self, is_running: bool) -> None:
        """
        Updates Tor status when Tor stops running.
        """

        if not is_running:
            ## Tor died!
            if self.connect_state in (
                TorConnectState.PREPARING,
                TorConnectState.STUCK_PREPARING,
            ):
                self.connect_state = TorConnectState.DIED_PREPARING
            elif self.connect_state in (
                TorConnectState.CONNECTING,
                TorConnectState.STUCK_CONNECTING,
                TorConnectState.STUCK_CONNECTING_BRIDGEWARN,
            ):
                self.connect_state = TorConnectState.DIED_CONNECTING
            elif self.connect_state in (
                TorConnectState.SETTING_UP,
                TorConnectState.STUCK_SETTING_UP,
                TorConnectState.STUCK_SETTING_UP_BRIDGEWARN,
            ):
                self.connect_state = TorConnectState.DIED_SETTING_UP
            ## TorConnectState.CONNECTED is intentionally ignored here.

            self.sync_ui_state()

    def tor_bootstrap_changed(
        self, progress_int: int, tag_str: str, summary_str: str
    ) -> None:
        """
        Updates the Tor status when Tor's bootstrap state is detected or
        changes.
        """

        self.bootstrap_progress.setValue(progress_int)
        self.bootstrap_label.setText(summary_str)

        if tag_str in (
            "conn_pt",
            "conn_done_pt",
            "conn_proxy",
            "conn_done_proxy",
            "conn",
        ):
            if self.connect_state in (
                TorConnectState.PREPARING,
                TorConnectState.STUCK_PREPARING,
            ):
                self.cur_step_timeout_sec = self.step_timeout_sec
                self.connect_state = TorConnectState.CONNECTING
        elif tag_str in (
            "conn_done",
            "handshake",
            "handshake_done",
            "onehop_create",
            "requesting_status",
            "loading_status",
            "loading_keys",
            "requesting_descriptors",
            "loading_descriptors",
            "enough_dirinfo",
            "ap_conn_pt",
            "ap_conn_done_pt",
            "ap_conn_proxy",
            "ap_conn_done_proxy",
            "ap_conn",
            "ap_conn_done",
            "ap_handshake",
            "ap_handshake_done",
            "circuit_create",
        ):
            if self.connect_state in (
                TorConnectState.PREPARING,
                TorConnectState.STUCK_PREPARING,
                TorConnectState.CONNECTING,
                TorConnectState.STUCK_CONNECTING,
                TorConnectState.STUCK_CONNECTING_BRIDGEWARN,
            ):
                self.cur_step_timeout_sec = self.step_timeout_sec
                self.connect_state = TorConnectState.SETTING_UP
        elif tag_str == "done":
            self.connect_state = TorConnectState.CONNECTED

        self.sync_ui_state()

    def tor_controller_connect_failed(self) -> None:
        """
        Updates the Tor status when the Tor monitor is unable to connect to
        Tor's control port.
        """

        self.connect_state = TorConnectState.DIED_PREPARING
        self.sync_ui_state()

    def timer_tick(self) -> None:
        """
        Updates timeout-related state every second.
        """

        assert tor_conf_info is not None

        self.elapsed_time += 1
        if self.cur_step_timeout_sec > 0:
            self.cur_step_timeout_sec -= 1

        if self.cur_step_timeout_sec == 0:
            if self.connect_state == TorConnectState.PREPARING:
                self.connect_state = TorConnectState.STUCK_PREPARING
            elif self.connect_state == TorConnectState.CONNECTING:
                if tor_conf_info.bridges_enabled:
                    self.connect_state = (
                        TorConnectState.STUCK_CONNECTING_BRIDGEWARN
                    )
                else:
                    self.connect_state = TorConnectState.STUCK_CONNECTING
            elif self.connect_state == TorConnectState.SETTING_UP:
                if tor_conf_info.bridges_enabled:
                    self.connect_state = (
                        TorConnectState.STUCK_SETTING_UP_BRIDGEWARN
                    )
                else:
                    self.connect_state = TorConnectState.STUCK_SETTING_UP

        self.sync_ui_state()

    @staticmethod
    def get_blocked_text(blocked_state: TorBlockedState) -> str:
        """
        Returns a text string indicating whether Tor is likely blocked or not.
        """

        if blocked_state == TorBlockedState.UNKNOWN:
            return "Blocked: Unknown"
        if blocked_state == TorBlockedState.LIKELY:
            return "Blocked: <b>Likely</b>"
        if blocked_state == TorBlockedState.NO:
            return "Blocked: <b>No</b>"
        assert False

    # pylint: disable=too-many-statements, too-many-branches
    def sync_ui_state(self) -> None:
        """
        Synchronizes the UI to match the connection state variables.
        """

        self.elapsed_time_label.setText(f"Elapsed time: {self.elapsed_time}s")
        self.step_timeout_label.setText(
            f"Step should finish in: {self.cur_step_timeout_sec}s"
        )
        if self.cur_step_timeout_sec > 0:
            self.step_timeout_label.setVisible(True)
        else:
            self.step_timeout_label.setVisible(False)
        self.configure_bridges_button.setVisible(False)
        self.select_scenario_button.setVisible(False)

        if self.connect_state == TorConnectState.PREPARING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.IN_PROGRESS
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(0)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.UNKNOWN)
            )
            self.guidance_label.setText(
                """\
<p>Tor is getting ready to connect. Please wait...</p>"""
            )
        elif self.connect_state == TorConnectState.STUCK_PREPARING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.WARNING
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(0)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.UNKNOWN)
            )
            self.guidance_label.setText(
                """\
<p>Tor has been stuck preparing to connect for a while. Most likely Tor is
misconfigured. Click "Back" and pick different settings, or continue waiting
to see what happens.</p>"""
            )
        elif self.connect_state == TorConnectState.DIED_PREPARING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.ERROR
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(65535)
            self.step_timeout_label.setVisible(False)
            self.track_timer.stop()
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.UNKNOWN)
            )
            self.guidance_label.setText(
                """\
<p>Tor crashed while preparing. Tor is almost certainly misconfigured. Click
"Back" and pick different settings.</p>"""
            )
        elif self.connect_state == TorConnectState.CONNECTING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.IN_PROGRESS
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(1)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.UNKNOWN)
            )
            self.guidance_label.setText(
                "<p>Tor is connecting. Please wait...</p>"
            )
        elif self.connect_state == TorConnectState.STUCK_CONNECTING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.WARNING
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(1)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.LIKELY)
            )
            self.configure_bridges_button.setVisible(True)
            self.guidance_label.setText(
                """\
<p>Tor has been stuck connecting for a while. You are likely blocked from
accessing Tor. Go to the "Configure Bridges" page to work around this, or
continue waiting to see what happens.</p>"""
            )
        elif self.connect_state == TorConnectState.STUCK_CONNECTING_BRIDGEWARN:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.WARNING
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(1)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.LIKELY)
            )
            self.configure_bridges_button.setVisible(True)
            self.guidance_label.setText(
                """\
<p>Tor has been stuck connecting for a while. The configured bridges might be
blocked or non-functional. Go to the "Configure Bridges" page to try different
bridges, or continue waiting to see what happens.</p>"""
            )
        elif self.connect_state == TorConnectState.DIED_CONNECTING:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.ERROR
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(65535)
            self.step_timeout_label.setVisible(False)
            self.track_timer.stop()
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.LIKELY)
            )
            self.select_scenario_button.setVisible(True)
            self.guidance_label.setText(
                """\
<p>Tor crashed while connecting. It is possible a censor is attempting to
attack your system. Go to the "Select Scenario" page to configure bridges or
disable Tor.</p>"""
            )
        elif self.connect_state == TorConnectState.SETTING_UP:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.IN_PROGRESS
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(2)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.NO)
            )
            self.guidance_label.setText(
                """\
<p>Tor has connected and is finishing setup. Please wait...</p>"""
            )
        elif self.connect_state == TorConnectState.STUCK_SETTING_UP:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.WARNING
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(2)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.NO)
            )
            self.guidance_label.setText(
                """\
<p>Tor has been stuck finishing setup for a while. Your Internet connection
may be slow, or the Tor network could be under unusually high load. Please
wait...</p>"""
            )
        elif self.connect_state == TorConnectState.STUCK_SETTING_UP_BRIDGEWARN:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.WARNING
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(2)
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.NO)
            )
            self.configure_bridges_button.setVisible(True)
            self.guidance_label.setText(
                """\
<p>Tor has been stuck finishing setup for a while. Most likely one of the
configured bridges no longer works. Go to the "Configure Bridges" page to try
different bridges, or continue waiting to see what happens.</p>"""
            )
        elif self.connect_state == TorConnectState.DIED_SETTING_UP:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.ERROR
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.DORMANT
            )
            self.progress_step_bar.set_active_step(65535)
            self.step_timeout_label.setVisible(False)
            self.track_timer.stop()
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.NO)
            )
            self.configure_bridges_button.setVisible(True)
            ## FIXME: We really should have a button somewhere in here for
            ## resetting Tor state so that it uses a different relay. One
            ## should not need to use a bridge to work around this.
            self.guidance_label.setText(
                """\
<p>Tor crashed while finishing setup. The relay Tor connected to may be
malicious. Go to the "Configure Bridges" page to work around this.</p>"""
            )
        elif self.connect_state == TorConnectState.CONNECTED:
            self.progress_step_bar.set_step_state(
                0, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                1, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                2, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_step_state(
                3, TcpProgressStepState.COMPLETED
            )
            self.progress_step_bar.set_active_step(65535)
            self.step_timeout_label.setVisible(False)
            self.track_timer.stop()
            self.tor_blocked_label.setText(
                self.get_blocked_text(TorBlockedState.NO)
            )
            self.guidance_label.setText(
                """\
<p>Tor has successfully connected. Click "Exit" to close the wizard.</p>"""
            )


class BasicModeDialog(QDialog):
    """
    Window for basic mode.
    """

    switchMode = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        global tor_conf_info
        global backup_tor_conf_info
        global bridges_default_dict

        # pylint: disable=duplicate-code
        super().__init__(parent)

        self.setWindowTitle(tcp_window_title)
        self.setMinimumSize(750, 565)
        self.resize(700, 565)

        tor_conf_info = tcp_parse_torrc(self)
        backup_tor_conf_info = copy.deepcopy(tor_conf_info)
        bridges_default_dict = tcp_load_default_bridges_or_die(self)

        ## This is used by the disable_tor() method.
        self.disable_tor_restarter: TcpTorRestarter = TcpTorRestarter()
        self.disable_tor_restarter.torStarted.connect(
            self.tor_disable_succeeded
        )
        self.disable_tor_restarter.torStartFailed.connect(
            functools.partial(tcp_show_tor_restart_error, self)
        )

        self.core_layout: QVBoxLayout = QVBoxLayout()
        self.core_layout.setContentsMargins(0, 0, 0, 0)

        self.show_welcome_page()

        self.setLayout(self.core_layout)

    def cleanup_app(self) -> None:
        """
        Removes the old page and instructs it to clean itself up. Also called
        when switching between basic and expert modes.
        """

        if self.core_layout.count() > 0:
            layout_item: QLayoutItem | None = self.core_layout.takeAt(0)
            assert layout_item is not None
            layout_widget: QWidget | None = layout_item.widget()
            if layout_widget is not None:
                assert isinstance(layout_widget, BasicModePage)
                layout_widget.cleanup()
                layout_widget.deleteLater()

    def cleanup_and_close(self) -> None:
        """
        Cleans up the existing page and exits.
        """

        self.cleanup_app()
        self.accept()

    def reject(self) -> None:
        """
        Overrides QDialog.reject()
        """

        self.cleanup_app()
        super().reject()

    # pylint: disable=invalid-name
    def closeEvent(self, event: QCloseEvent | None) -> None:
        """
        Overrides QWidget.closeEvent()
        """

        if event is not None:
            self.cleanup_app()
            self.finished.emit(0)
            event.accept()

    def switch_page(self, page: BasicModePage) -> None:
        """
        Removes any existing page from the window and adds the specified one.
        """

        page.exitClicked.connect(self.cleanup_and_close)
        self.cleanup_app()
        self.core_layout.addWidget(page)
        self.setWindowTitle(f"{page.page_title} - {tcp_window_title}")

    def show_welcome_page(self) -> None:
        """
        Creates and displays the welcome page.
        """

        welcome_page: WelcomePage = WelcomePage()
        welcome_page.expertModeClicked.connect(self.switchMode.emit)
        welcome_page.continueClicked.connect(self.show_connect_check_page)
        self.switch_page(welcome_page)

    def show_connect_check_page(self) -> None:
        """
        Creates and displays the connection check page. Must check if the
        system is connected to Tor to determine which page to show.
        """

        is_connected_to_tor: bool = False

        try:
            with Controller.from_socket_file(
                str(tcpl_tor_control_path)
            ) as tor_controller:
                tor_controller.authenticate(str(tcpl_tor_auth_path))
                current_bootstrap_dict = tcpl_get_tor_bootstrap_info(
                    tor_controller
                )
            connect_check_page: ConnectCheckTorConnectedPage | ConnectCheckPage
            if (
                "PROGRESS" in current_bootstrap_dict
                and current_bootstrap_dict["PROGRESS"] == "100"
            ):
                is_connected_to_tor = True
        except Exception:
            ## Failed to get Tor bootstrap info, continue anyway.
            pass

        if is_connected_to_tor:
            connect_check_page = ConnectCheckTorConnectedPage()
            connect_check_page.configureAnywayClicked.connect(
                functools.partial(self.show_select_scenario_page, False)
            )
        else:
            connect_check_page = ConnectCheckPage()
            connect_check_page.connectionPresent.connect(
                self.show_internet_found_page
            )
            connect_check_page.connectionAbsent.connect(
                self.show_no_internet_page
            )
            connect_check_page.skipClicked.connect(
                functools.partial(self.show_select_scenario_page, False)
            )
        connect_check_page.backClicked.connect(self.show_welcome_page)
        self.switch_page(connect_check_page)

    def show_internet_found_page(self) -> None:
        """
        Informs the user that an Internet connection was found.
        """

        connection_found_page: InternetConnectionFoundPage = (
            InternetConnectionFoundPage()
        )
        connection_found_page.continueClicked.connect(
            functools.partial(self.show_select_scenario_page, False)
        )
        connection_found_page.backClicked.connect(self.show_welcome_page)
        self.switch_page(connection_found_page)

    def show_no_internet_page(self, network_check_error: str) -> None:
        """
        Informs the user that no Internet connection was found.
        """

        ## TODO: Maybe just integrate this into the connection absence UI?
        if network_check_error != "":
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                f"""\
<p>WARNING: Internet connection check failed. Details:</p>
<blockquote><pre>{sanitize_string(network_check_error)}</pre></blockquote>""",
                self,
            )

        no_connection_page: NoInternetConnectionPage = (
            NoInternetConnectionPage()
        )
        no_connection_page.retryClicked.connect(self.show_connect_check_page)
        no_connection_page.proxyClicked.connect(
            self.show_no_internet_configure_proxy_page
        )
        no_connection_page.backClicked.connect(self.show_welcome_page)
        self.switch_page(no_connection_page)

    def show_no_internet_configure_proxy_page(self) -> None:
        """
        Creates and displays the proxy config page after the user was on the
        "No Internet Connection" page.
        """

        configure_proxy_page: ConfigureProxyPage = ConfigureProxyPage()
        configure_proxy_page.backClicked.connect(
            functools.partial(
                self.show_no_internet_page,
                "",
            )
        )
        configure_proxy_page.continueClicked.connect(
            self.show_connect_check_page
        )
        self.switch_page(configure_proxy_page)

    def show_select_scenario_page(self, restore_tor_conf_info: bool) -> None:
        """
        Creates and displays the scenario selection page. Copies
        backup_tor_conf_info to tor_conf_info if the restore argument is True,
        except for the proxy settings, which the user edits on their own page.
        """

        global tor_conf_info

        if restore_tor_conf_info:
            assert tor_conf_info is not None
            assert backup_tor_conf_info is not None
            tor_conf_info = dataclasses.replace(
                copy.deepcopy(backup_tor_conf_info),
                proxy_type=tor_conf_info.proxy_type,
                proxy_host=tor_conf_info.proxy_host,
                proxy_port=tor_conf_info.proxy_port,
                proxy_username=tor_conf_info.proxy_username,
                proxy_password=tor_conf_info.proxy_password,
            )

        select_scenario_page: SelectScenarioPage = SelectScenarioPage()
        select_scenario_page.backClicked.connect(self.show_connect_check_page)
        select_scenario_page.connectNowClicked.connect(
            self.show_connect_now_ready_to_connect_page
        )
        select_scenario_page.configureBridgesClicked.connect(
            self.show_configure_bridges_page
        )
        select_scenario_page.disableTorClicked.connect(self.disable_tor)
        select_scenario_page.proxyClicked.connect(
            self.show_select_scenario_configure_proxy_page
        )
        self.switch_page(select_scenario_page)

    def show_connect_now_ready_to_connect_page(self) -> None:
        """
        Creates and displays the "Ready to Connect" page after the "Connect
        Now" button on the "Select Scenario" page is clicked.
        """

        assert tor_conf_info is not None
        tor_conf_info.network_enabled = True
        tor_conf_info.bridges_enabled = False
        tor_conf_info.bridge_type_set = set()
        tor_conf_info.bridge_line_list = []

        ready_to_connect_page: ReadyToConnectPage = ReadyToConnectPage()
        ready_to_connect_page.backClicked.connect(
            functools.partial(self.show_select_scenario_page, True)
        )
        ready_to_connect_page.connectClicked.connect(
            functools.partial(
                self.connect_to_tor,
                return_page=self.show_connect_now_ready_to_connect_page,
            )
        )
        self.switch_page(ready_to_connect_page)

    def show_configure_bridges_page(self) -> None:
        """
        Creates and displays the "Configure Bridges" page.
        """

        configure_bridges_page: ConfigureBridgesPage = ConfigureBridgesPage()
        configure_bridges_page.backClicked.connect(
            functools.partial(self.show_select_scenario_page, True)
        )
        configure_bridges_page.builtinBridgeClicked.connect(
            self.show_builtin_bridge_ready_to_connect_page
        )
        configure_bridges_page.privateBridgesClicked.connect(
            self.show_configure_private_bridges_page
        )
        self.switch_page(configure_bridges_page)

    def disable_tor(self) -> None:
        """
        Disables Tor and restarts it.
        """

        global tor_conf_info
        global backup_tor_conf_info

        assert tor_conf_info is not None
        new_tor_conf_info: TcplTorConfInfo = dataclasses.replace(
            tor_conf_info, network_enabled=False
        )
        try:
            torrc_contents: str = tcpl_gen_torrc_contents(new_tor_conf_info)
            tcpl_write_torrc(torrc_contents)
        except Exception as e:
            tcp_show_torrc_write_error(self, e)
            return

        tor_conf_info = new_tor_conf_info
        backup_tor_conf_info = copy.deepcopy(tor_conf_info)

        ## Without network, no bridge needs clearnet DNS.
        dns_adjust_result: str | None = tcpl_adjust_etc_resolv_conf([])
        if isinstance(dns_adjust_result, str):
            tcp_show_dns_adjust_error(self, dns_adjust_result)

        self.disable_tor_restarter.run()

    def tor_disable_succeeded(self) -> None:
        """
        Shows the "Tor Disabled" page if Tor restarts successfully after being
        disabled.
        """

        tor_disabled_page: TorDisabledPage = TorDisabledPage()
        tor_disabled_page.backClicked.connect(
            functools.partial(self.show_select_scenario_page, False)
        )
        self.switch_page(tor_disabled_page)

    def show_select_scenario_configure_proxy_page(self) -> None:
        """
        Creates and displays the proxy config page after the user was on the
        "Select Scenario" page.
        """

        configure_proxy_page: ConfigureProxyPage = ConfigureProxyPage()
        configure_proxy_page.backClicked.connect(
            functools.partial(self.show_select_scenario_page, False)
        )
        configure_proxy_page.continueClicked.connect(
            functools.partial(self.show_select_scenario_page, False)
        )
        self.switch_page(configure_proxy_page)

    def connect_to_tor(
        self, torrc_contents: str, return_page: Callable[[], None]
    ) -> None:
        """
        Begins connecting to Tor, and displays the "Connecting to Tor" page.
        """

        global backup_tor_conf_info

        assert tor_conf_info is not None
        assert tor_conf_info.bridge_line_list is not None

        try:
            tcpl_write_torrc(torrc_contents)
        except Exception as e:
            tcp_show_torrc_write_error(self, e)
            return

        backup_tor_conf_info = copy.deepcopy(tor_conf_info)

        ## TODO: This is best-effort both in all places this is done in basic
        ## mode, and in expert mode. Maybe this should be blocking instead
        ## (and maybe also move above the torrc write step)?
        dns_adjust_result: str | None = tcpl_adjust_etc_resolv_conf(
            tcpl_bridge_lines_remove_prefix(tor_conf_info.bridge_line_list)
        )
        if isinstance(dns_adjust_result, str):
            tcp_show_dns_adjust_error(self, dns_adjust_result)

        connecting_to_tor_page: ConnectingToTorPage = ConnectingToTorPage()
        connecting_to_tor_page.backClicked.connect(return_page)
        connecting_to_tor_page.configureBridgesClicked.connect(
            self.show_configure_bridges_page
        )
        connecting_to_tor_page.selectScenarioClicked.connect(
            functools.partial(self.show_select_scenario_page, False)
        )
        self.switch_page(connecting_to_tor_page)

    def show_builtin_bridge_ready_to_connect_page(
        self, bridge_type: str
    ) -> None:
        """
        Creates and displays the "Ready to Connect" page after a button on the
        "Configure Bridges" page was clicked to use builtin bridge
        configuration.
        """

        assert tor_conf_info is not None
        assert bridges_default_dict is not None
        bridge_line_list: list[str] = tcpl_get_default_bridges_for_type(
            bridges_default_dict, bridge_type
        )

        tor_conf_info.network_enabled = True
        tor_conf_info.bridges_enabled = True
        tor_conf_info.bridge_type_set = set([bridge_type])
        tor_conf_info.bridge_line_list = tcpl_bridge_lines_add_prefix(
            bridge_line_list
        )

        ready_to_connect_page: ReadyToConnectPage = ReadyToConnectPage()
        ready_to_connect_page.backClicked.connect(
            self.show_configure_bridges_page
        )
        ready_to_connect_page.connectClicked.connect(
            functools.partial(
                self.connect_to_tor,
                return_page=functools.partial(
                    self.show_builtin_bridge_ready_to_connect_page,
                    bridge_type,
                ),
            )
        )
        self.switch_page(ready_to_connect_page)

    def show_configure_private_bridges_page(
        self,
        bridge_type: str,
        bridge_lines_maybe: str | None = None,
    ) -> None:
        """
        Creates and displays the "Configure Private Bridges" page.
        """

        configure_private_bridges_page: ConfigurePrivateBridgesPage = (
            ConfigurePrivateBridgesPage(bridge_type)
        )
        if bridge_lines_maybe is not None:
            configure_private_bridges_page.populate_bridge_lines(
                bridge_lines_maybe
            )
        configure_private_bridges_page.backClicked.connect(
            self.show_configure_bridges_page
        )
        configure_private_bridges_page.continueClicked.connect(
            self.show_private_bridges_ready_to_connect_page
        )
        self.switch_page(configure_private_bridges_page)

    def show_private_bridges_ready_to_connect_page(
        self, orig_bridge_type: str, bridge_lines_str: str
    ) -> None:
        """
        Creates and displays the "Ready to Connect" page after the user has
        configured private bridges. The provided bridge lines MUST be already
        cleaned up by tcpl_clean_up_bridge_lines_str().
        """

        assert tor_conf_info is not None
        bridge_line_list: list[str] = bridge_lines_str.split("\n")

        tor_conf_info.network_enabled = True
        tor_conf_info.bridges_enabled = True
        tor_conf_info.bridge_type_set = {
            x.split(" ")[0] for x in bridge_line_list
        }
        tor_conf_info.bridge_line_list = tcpl_bridge_lines_add_prefix(
            bridge_line_list
        )

        ready_to_connect_page: ReadyToConnectPage = ReadyToConnectPage()
        ready_to_connect_page.backClicked.connect(
            functools.partial(
                self.show_configure_private_bridges_page,
                orig_bridge_type,
                bridge_lines_maybe=bridge_lines_str,
            )
        )
        ready_to_connect_page.connectClicked.connect(
            functools.partial(
                self.connect_to_tor,
                return_page=functools.partial(
                    self.show_private_bridges_ready_to_connect_page,
                    orig_bridge_type,
                    bridge_lines_str,
                ),
            )
        )
        self.switch_page(ready_to_connect_page)


def extract_spacer_item(layout: QBoxLayout) -> QSpacerItem | None:
    """
    Tries to extract the last item from the layout, ensure it is a QSpacerItem,
    and return it. Returns None if this fails.
    """

    layout_count: int = layout.count()
    if layout_count == 0:
        return None
    layout_item: QLayoutItem | None = layout.itemAt(layout_count - 1)
    if layout_item is None:
        return None
    spacer_item: QSpacerItem | None = layout_item.spacerItem()
    return spacer_item


def resize_spacer(
    layout: QBoxLayout, spacer: QSpacerItem, expand: bool
) -> None:
    """
    Expands or collapses the specified spacer.
    """

    if expand:
        spacer.changeSize(
            0,
            0,
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
    else:
        spacer.changeSize(
            0, 0, QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed
        )
    layout.invalidate()


def collapse_spacer_and_fix_view_scroll(
    layout: QBoxLayout,
    spacer: QSpacerItem,
    view: QPlainTextEdit,
) -> None:
    """
    Collapses the provided spacer and scrolls the provided viewer all the way
    down after it has been made able to take up extra room.
    """

    resize_spacer(layout, spacer, False)
    view.moveCursor(QTextCursor.MoveOperation.End)


def create_scroll_container() -> tuple[QScrollArea, QVBoxLayout]:
    """
    Returns a scroll area widget set up for vertical scrolling, and a layout
    items can be added to in order to place them in the scroll area.
    """

    contents_scroll_area: QScrollArea = QScrollArea()
    contents_scroll_area.setWidgetResizable(True)
    contents_scroll_area.setFrameStyle(QFrame.Shape.NoFrame)
    contents_scroll_area.setHorizontalScrollBarPolicy(
        Qt.ScrollBarPolicy.ScrollBarAlwaysOff
    )
    contents_scroll_area.setVerticalScrollBarPolicy(
        Qt.ScrollBarPolicy.ScrollBarAlwaysOn
    )
    contents_widget: QWidget = QWidget()
    contents_widget.setSizePolicy(
        QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
    )
    contents_widget.setContentsMargins(0, 0, 0, 0)
    contents_layout: QVBoxLayout = QVBoxLayout()
    contents_layout.setSizeConstraint(QLayout.SizeConstraint.SetMinAndMaxSize)
    contents_layout.setContentsMargins(0, 0, 4, 0)
    contents_widget.setLayout(contents_layout)
    contents_scroll_area.setWidget(contents_widget)
    return contents_scroll_area, contents_layout
