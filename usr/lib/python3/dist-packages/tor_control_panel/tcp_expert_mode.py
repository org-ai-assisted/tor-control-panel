#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught, global-statement, too-many-lines

"""
The expert mode of Tor Control Panel.
"""

import copy
import functools
import subprocess
from typing import Any

from stem import Signal  # type: ignore
from stem.control import Controller  # type: ignore

from PyQt6.QtCore import (
    pyqtSignal,
    QSize,
    Qt,
    QThread,
)
from PyQt6.QtGui import (
    QIcon,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QSizePolicy,
    QSpacerItem,
    QStackedWidget,
    QTabWidget,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from sanitize_string.sanitize_string_lib import sanitize_string

from .tor_control_panel_lib import (
    TcplTorConfInfo,
    TcplTorStatus,
    TcplTorStatusField,
    tcpl_adjust_etc_resolv_conf,
    tcpl_blank_tor_conf_info,
    tcpl_bridge_lines_add_prefix,
    tcpl_bridge_lines_remove_prefix,
    tcpl_bridge_type_custom_str,
    tcpl_bridge_type_none_str,
    tcpl_proxy_type_none_str,
    tcpl_tor_auth_path,
    tcpl_tor_control_path,
    tcpl_tor_log_path,
    tcpl_torrc_file,
    tcpl_tor_status_map,
    tcpl_gen_torrc_contents,
    tcpl_write_torrc,
    tcpl_validate_bridge_lines,
    tcpl_get_default_bridges_for_type,
    tcpl_clean_up_bridge_lines_str,
    tcpl_bridge_name_dict,
)
from .tor_control_panel_privlib import (
    TcpProxyConfigWidget,
    TcpTorMonitor,
    TcpTorRestarter,
    tcp_window_title,
    tcp_parse_torrc,
    tcp_stop_tor,
    tcp_get_tor_journal_logs,
    tcp_create_proxy_type_combo_box,
    tcp_validate_and_extract_proxy_config,
    tcp_show_bridge_validate_error,
    tcp_open_link_maybe,
    tcp_show_torrc_write_error,
    tcp_show_tor_restart_error,
    tcp_create_thread_for_object,
    tcp_load_default_bridges_or_die,
    tcp_show_dns_adjust_error,
    tcp_monospace_font,
    tcp_show_message_box,
)

tcp_tor_censorship_help_text: str = """\
<p><b>Censorship Circumvention Help</b></p>

<p>If you are unable to connect to the Tor network, your Internet provider or
another agency could be blocking Tor. Tor bridges can usually be used to work
around this, and are the recommended way to circumvent Tor censorship. Tor
Control Panel includes built-in bridges.</p>

<p>If the built-in Tor bridges do not work, and you cannot obtain others or
others also do not work, you can try using a third-party circumvention tool.
Set "Bridges type" to "None", then follow the below instructions for your
circumvention tool:</p>

<blockquote><b>VPN:</b><br>
1. Connect to the VPN server.<br>
2. In Tor Control Panel, click "Accept".</blockquote>

<blockquote><b>HTTP/Socks Proxy:</b><br>
1. Set "Proxy type" as appropriate.<br>
2. Input the desired proxy's details.<br>
3. Click "Accept".</blockquote>

<blockquote><b>Specialized Tool:</b><br>
1. Set up the tool to provide a proxy.<br>
2. Set "Proxy type" as appropriate.<br>
3. Input the tool's proxy details.<br>
4. Click "Accept".</blockquote>
"""
tcp_proxy_help_text: str = """\
<p><b>Proxy Help</b></p>

<p>In some situations, you may want to route your traffic through a proxy
server before connecting to the Tor network. This is frequently useful when
using third-party circumvention tools.</p>

<p>Here is a brief explanation of proxy configuration options:</p>

<blockquote><b>Proxy Type:</b><br>
The protocol used by the proxy server. If you don't know the protocol, try each
one until one works.</blockquote>

<blockquote><b>Host:</b><br>
The domain name or IP address of the proxy server machine. If connecting to a
local proxy, use 127.0.0.1.</blockquote>

<blockquote><b>Port:</b><br>
The port the proxy software listens on. This will usually be advertised by the
proxy service or circumvention tool. It can be left blank to use a standard
port.</blockquote>

<blockquote><b>User, Pass:</b><br>
The username and password to authenticate to the proxy server. These are
usually not required.</blockquote>
"""
tcp_custom_bridges_help_text: str = """\
<p>As an alternative to using the provided bridges, you can obtain a set of
custom bridges using one of the following methods:</p>

<p><b>1.</b> Use a web browser to visit
<a href="https://bridges.torproject.org/options"
>https://bridges.torproject.org/options</a>.</p>

<p><b>2.</b> Send an email to <b>bridges@torproject.org</b> with the line 'get
bridges' in the body of the message. You must send this request from one of
the following email providers (listed in order of preference):<br>
<a href="https://www.riseup.net">https://www.riseup.net</a>,
<a href="https://mail.google.com">https://mail.google.com</a></p>

<p>For assistance, visit
<a href="https://torproject.org/about/contact.html#support"
>https://torproject.org/about/contact.html#support</a>.</p>

<p>Paste the bridge list received from the Tor Project below:</p>"""


# pylint: disable=too-many-instance-attributes, too-many-public-methods
class ExpertModeDialog(QDialog):
    """
    Window for expert mode.
    """

    switchMode = pyqtSignal()

    # pylint: disable=too-many-statements
    def __init__(self, parent: QWidget | None = None) -> None:
        # pylint: disable=duplicate-code
        super().__init__(parent)

        ## BEGIN Window configuration {
        self.setWindowTitle(tcp_window_title)
        self.setMinimumSize(750, 565)
        self.resize(700, 565)
        ## END Window configuration }

        ## BEGIN App UI {
        self.core_layout: QVBoxLayout = QVBoxLayout()

        self.tab_widget: QTabWidget = QTabWidget()
        self.core_layout.addWidget(self.tab_widget)

        ## BEGIN Control tab {
        self.control_tab: QStackedWidget = QStackedWidget()

        ## BEGIN Control main page {
        self.control_tab_main_page: QWidget = QWidget()
        self.control_tab_main_layout: QVBoxLayout = QVBoxLayout()

        ## BEGIN Status section {
        self.status_widget: QWidget = QWidget()
        self.status_layout: QHBoxLayout = QHBoxLayout()
        self.status_layout.setContentsMargins(10, 10, 10, 10)

        ## This is a bit of a hack; we want a small colored rectangle with some
        ## words on it. A disabled QPushButton with a stylesheet does that.
        self.status_indicator: QPushButton = QPushButton("Tor status")
        self.status_indicator.setEnabled(False)
        self.status_layout.addWidget(
            self.status_indicator, 0, Qt.AlignmentFlag.AlignTop
        )

        self.status_stack_layout: QVBoxLayout = QVBoxLayout()
        ## We can't add right padding to the status indicator directly, so
        ## instead we add left padding to the layout that holds everything to
        ## the right of the indicator.
        self.status_stack_layout.setContentsMargins(10, 0, 0, 0)

        self.status_label: QLabel = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.RichText)
        self.status_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.status_stack_layout.addWidget(self.status_label)

        self.status_stack_spacer: QSpacerItem = QSpacerItem(0, 20)
        self.status_stack_layout.addItem(self.status_stack_spacer)

        self.bootstrap_label: QLabel = QLabel()
        self.bootstrap_label.setWordWrap(True)
        self.bootstrap_label.setTextFormat(Qt.TextFormat.PlainText)
        self.bootstrap_label.setVisible(False)
        self.status_stack_layout.addWidget(self.bootstrap_label)

        self.bootstrap_progress: QProgressBar = QProgressBar()
        self.bootstrap_progress.setMinimum(0)
        self.bootstrap_progress.setMaximum(100)
        self.bootstrap_progress.setVisible(False)
        self.status_stack_layout.addWidget(self.bootstrap_progress)

        self.status_stack_layout.addStretch()
        self.status_layout.addLayout(self.status_stack_layout)
        self.status_widget.setLayout(self.status_layout)
        self.status_widget.setSizePolicy(
            QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding
        )
        self.control_tab_main_layout.addWidget(self.status_widget)
        ## END Status section }

        self.control_tab_main_layout.addStretch()

        self.config_control_frame: QFrame = QFrame()
        self.config_control_frame.setLineWidth(2)
        self.config_control_frame.setFrameStyle(
            QFrame.Shape.Panel | QFrame.Shadow.Sunken
        )

        self.config_control_layout: QHBoxLayout = QHBoxLayout()

        ## BEGIN User configuration group {
        self.user_config_group: QGroupBox = QGroupBox("User configuration")
        self.user_config_layout: QGridLayout = QGridLayout()

        self.bridges_type_static_label: QLabel = QLabel("Bridges type:")
        self.user_config_layout.addWidget(self.bridges_type_static_label, 0, 0)

        self.bridges_type_label: QLabel = QLabel("Unknown")
        self.bridges_type_label.setStyleSheet("font: bold;")
        self.bridges_type_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.user_config_layout.addWidget(self.bridges_type_label, 0, 1)

        self.bridges_type_combo_box: QComboBox = QComboBox()
        self.bridges_type_combo_box.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.bridges_type_combo_box.addItem(
            tcpl_bridge_type_none_str,
            tcpl_bridge_type_none_str,
        )
        self.bridges_type_combo_box.insertSeparator(1)
        for (
            bridge_type_machine_str,
            bridge_type_human_str,
        ) in tcpl_bridge_name_dict.items():
            ## These are "backwards" on purpose.
            self.bridges_type_combo_box.addItem(
                bridge_type_human_str,
                bridge_type_machine_str,
            )
        self.bridges_type_combo_box.insertSeparator(
            self.bridges_type_combo_box.count()
        )
        self.bridges_type_combo_box.addItem(
            tcpl_bridge_type_custom_str,
            tcpl_bridge_type_custom_str,
        )
        self.bridges_type_combo_box.setVisible(False)
        self.user_config_layout.addWidget(self.bridges_type_combo_box, 0, 2)

        self.bridges_help_button: QPushButton = QPushButton(
            QIcon.fromTheme("help"), ""
        )
        self.bridges_help_button.setMaximumWidth(20)
        self.bridges_help_button.clicked.connect(self.show_censorship_help)
        self.bridges_help_button.setFlat(True)
        self.bridges_help_button.setVisible(False)
        self.user_config_layout.addWidget(self.bridges_help_button, 0, 3)

        self.proxy_type_static_label: QLabel = QLabel("Proxy type:")
        self.user_config_layout.addWidget(self.proxy_type_static_label, 1, 0)

        self.proxy_type_label: QLabel = QLabel("Unknown")
        self.proxy_type_label.setStyleSheet("font: bold;")
        self.proxy_type_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.user_config_layout.addWidget(self.proxy_type_label, 1, 1)

        self.proxy_type_combo_box: QComboBox = (
            tcp_create_proxy_type_combo_box()
        )
        self.proxy_type_combo_box.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.proxy_type_combo_box.textActivated.connect(
            self.show_proxy_config_maybe
        )
        self.proxy_type_combo_box.setVisible(False)
        self.user_config_layout.addWidget(self.proxy_type_combo_box, 1, 2)

        self.proxy_help_button: QPushButton = QPushButton(
            QIcon.fromTheme("help"), ""
        )
        self.proxy_help_button.setMaximumWidth(20)
        self.proxy_help_button.clicked.connect(self.show_proxy_help)
        self.proxy_help_button.setFlat(True)
        self.proxy_help_button.setVisible(False)
        self.user_config_layout.addWidget(self.proxy_help_button, 1, 3)

        self.proxy_config_widget: TcpProxyConfigWidget = TcpProxyConfigWidget(
            tcpl_proxy_type_none_str
        )
        self.user_config_layout.addWidget(self.proxy_config_widget, 2, 0, 1, 3)
        self.proxy_config_widget.setVisible(False)

        self.user_config_layout.setRowStretch(3, 1)

        self.enable_network_checkbox: QCheckBox = QCheckBox("Enable network?")
        self.enable_network_checkbox.setEnabled(False)
        self.user_config_layout.addWidget(self.enable_network_checkbox, 4, 0)

        self.cancel_config_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-previous-symbolic"), ""
        )
        self.cancel_config_button.setMaximumWidth(20)
        self.cancel_config_button.clicked.connect(self.cancel_configure_tor)
        self.cancel_config_button.setFlat(True)
        self.cancel_config_button.setVisible(False)
        self.user_config_layout.addWidget(self.cancel_config_button, 4, 3)

        self.user_config_group.setLayout(self.user_config_layout)
        self.user_config_group.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred
        )
        self.config_control_layout.addWidget(self.user_config_group)
        ## END User configuration group }

        ## BEGIN Control group {
        self.control_group: QGroupBox = QGroupBox("Control")
        self.control_group_layout: QVBoxLayout = QVBoxLayout()

        self.restart_tor_button: QPushButton = QPushButton(
            QIcon.fromTheme("system-restart-symbolic"), " Restart Tor"
        )
        self.restart_tor_button.clicked.connect(self.restart_tor)
        self.restart_tor_button.setIconSize(QSize(28, 28))
        self.restart_tor_button.setFlat(True)
        self.restart_tor_button.setStyleSheet("text-align: left;")
        self.control_group_layout.addWidget(self.restart_tor_button)

        self.stop_tor_button: QPushButton = QPushButton(
            QIcon.fromTheme("process-stop-symbolic"), " Stop Tor"
        )
        self.stop_tor_button.clicked.connect(
            functools.partial(tcp_stop_tor, self)
        )
        self.stop_tor_button.setIconSize(QSize(28, 28))
        self.stop_tor_button.setFlat(True)
        self.stop_tor_button.setStyleSheet("text-align: left;")
        self.control_group_layout.addWidget(self.stop_tor_button)

        self.configure_button: QPushButton = QPushButton(
            QIcon.fromTheme("configure"), " Configure"
        )
        self.configure_button.clicked.connect(self.configure_tor)
        self.configure_button.setIconSize(QSize(28, 28))
        self.configure_button.setFlat(True)
        self.configure_button.setStyleSheet("text-align: left;")
        self.control_group_layout.addWidget(self.configure_button)

        self.accept_button: QPushButton = QPushButton(
            QIcon.fromTheme("dialog-ok"), " Accept"
        )
        self.accept_button.clicked.connect(
            functools.partial(self.accept_tor_config, False)
        )
        self.accept_button.setIconSize(QSize(28, 28))
        self.accept_button.setFlat(True)
        self.accept_button.setStyleSheet("text-align: left;")
        self.accept_button.setVisible(False)
        self.control_group_layout.addWidget(self.accept_button)

        self.control_group_layout.addStretch()

        self.control_group.setLayout(self.control_group_layout)
        self.config_control_layout.addWidget(self.control_group)
        ## END Control group }

        self.config_control_frame.setLayout(self.config_control_layout)
        self.config_control_frame.setSizePolicy(
            QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum
        )
        self.control_tab_main_layout.addWidget(self.config_control_frame)
        self.control_tab_main_page.setLayout(self.control_tab_main_layout)
        self.control_tab.addWidget(self.control_tab_main_page)
        ## END Control main page }

        ## BEGIN Control custom bridges page {
        self.control_tab_custom_bridges_page: QWidget = QWidget()
        self.control_tab_custom_bridges_layout: QVBoxLayout = QVBoxLayout()

        self.custom_bridges_help_label: QLabel = QLabel(
            tcp_custom_bridges_help_text
        )
        self.custom_bridges_help_label.setTextFormat(Qt.TextFormat.RichText)
        self.custom_bridges_help_label.linkActivated.connect(
            functools.partial(tcp_open_link_maybe, parent=self)
        )
        self.custom_bridges_help_label.setWordWrap(True)
        self.control_tab_custom_bridges_layout.addWidget(
            self.custom_bridges_help_label
        )

        self.custom_bridges_text_edit: QPlainTextEdit = QPlainTextEdit()
        self.custom_bridges_text_edit.setFont(tcp_monospace_font)
        self.control_tab_custom_bridges_layout.addWidget(
            self.custom_bridges_text_edit
        )

        self.custom_bridges_button_layout: QHBoxLayout = QHBoxLayout()
        self.custom_bridges_button_layout.addStretch()

        self.custom_bridges_cancel_button: QPushButton = QPushButton(
            QIcon.fromTheme("go-previous-symbolic"), " Cancel"
        )
        self.custom_bridges_cancel_button.clicked.connect(
            self.custom_bridges_cancel
        )
        self.custom_bridges_button_layout.addWidget(
            self.custom_bridges_cancel_button
        )

        self.custom_bridges_accept_button: QPushButton = QPushButton(
            QIcon.fromTheme("dialog-ok"), " Accept"
        )
        self.custom_bridges_accept_button.clicked.connect(
            functools.partial(self.accept_tor_config, True)
        )
        self.custom_bridges_button_layout.addWidget(
            self.custom_bridges_accept_button
        )
        self.control_tab_custom_bridges_layout.addLayout(
            self.custom_bridges_button_layout
        )

        self.control_tab_custom_bridges_page.setLayout(
            self.control_tab_custom_bridges_layout
        )
        self.control_tab.addWidget(self.control_tab_custom_bridges_page)
        ## END Control custom bridges page }

        self.tab_widget.addTab(self.control_tab, "Control")
        ## END Control tab }

        ## BEGIN Utilities tab {
        self.utilities_tab: QWidget = QWidget()
        self.utilities_tab_layout: QVBoxLayout = QVBoxLayout()

        self.onion_circuits_frame: QFrame = QFrame()
        self.onion_circuits_frame.setLineWidth(2)
        self.onion_circuits_frame.setFrameStyle(
            QFrame.Shape.Panel | QFrame.Shadow.Sunken
        )

        self.onion_circuits_frame_layout: QVBoxLayout = QVBoxLayout()
        self.onion_circuits_button_layout: QHBoxLayout = QHBoxLayout()
        self.onion_circuits_button: QPushButton = QPushButton(
            QIcon.fromTheme("tor-control-panel"), " Onion Circuits"
        )
        self.onion_circuits_button.clicked.connect(self.show_onion_circuits)
        self.onion_circuits_button_layout.addWidget(self.onion_circuits_button)
        self.onion_circuits_button_layout.addStretch()
        self.onion_circuits_frame_layout.addLayout(
            self.onion_circuits_button_layout
        )

        self.onion_circuits_label: QLabel = QLabel(
            """Displays Tor circuits and streams. It allows inspection of the \
circuits built by the locally running Tor daemon."""
        )
        self.onion_circuits_label.setWordWrap(True)
        self.onion_circuits_frame_layout.addWidget(self.onion_circuits_label)
        self.onion_circuits_frame.setLayout(self.onion_circuits_frame_layout)
        self.utilities_tab_layout.addWidget(self.onion_circuits_frame)

        self.newnym_frame: QFrame = QFrame()
        self.newnym_frame.setLineWidth(2)
        self.newnym_frame.setFrameStyle(
            QFrame.Shape.Panel | QFrame.Shadow.Sunken
        )

        self.newnym_frame_layout: QVBoxLayout = QVBoxLayout()
        self.newnym_button_layout: QHBoxLayout = QHBoxLayout()
        self.newnym_button: QPushButton = QPushButton(
            QIcon.fromTheme("internet-services"), " Request new Tor circuit"
        )
        self.newnym_button.clicked.connect(self.send_newnym)
        self.newnym_button_layout.addWidget(self.newnym_button)
        self.newnym_button_layout.addStretch()
        self.newnym_frame_layout.addLayout(self.newnym_button_layout)

        self.newnym_label: QLabel = QLabel(
            """<p>Use a fresh Tor route for <b>new</b> connections. This asks \
Tor to build new circuits, so future connections might take a different path \
(and might use a different Tor exit relay).</p>

<p>Technically, this sends signal NEWNYM to Tor. For more information, see \
<a href="https://www.whonix.org/wiki/Stream_Isolation">Stream \
Isolation</a>.</p>"""
        )
        self.newnym_label.setWordWrap(True)
        self.newnym_label.setTextFormat(Qt.TextFormat.RichText)
        self.newnym_label.linkActivated.connect(
            functools.partial(tcp_open_link_maybe, parent=self)
        )
        self.newnym_frame_layout.addWidget(self.newnym_label)
        self.newnym_frame.setLayout(self.newnym_frame_layout)
        self.utilities_tab_layout.addWidget(self.newnym_frame)
        self.utilities_tab_layout.addStretch()

        self.utilities_tab.setLayout(self.utilities_tab_layout)
        self.tab_widget.addTab(self.utilities_tab, "Utilities")
        ## END Utilities tab }

        ## BEGIN Logs tab {
        self.logs_tab: QWidget = QWidget()
        self.logs_tab_layout: QVBoxLayout = QVBoxLayout()

        self.logs_control_layout: QHBoxLayout = QHBoxLayout()
        self.logs_radiobutton_frame: QFrame = QFrame()
        self.logs_radiobutton_frame.setFrameStyle(QFrame.Shape.StyledPanel)
        self.logs_radiobutton_layout: QGridLayout = QGridLayout()
        self.logs_files_label: QLabel = QLabel("Files")
        self.logs_logs_label: QLabel = QLabel("Logs")
        self.logs_radiobutton_layout.addWidget(
            self.logs_files_label, 0, 0, 1, 1
        )
        self.logs_radiobutton_layout.addWidget(
            self.logs_logs_label, 0, 1, 1, 1
        )

        self.logs_torrc_radio_button: QRadioButton = QRadioButton("torrc")
        self.logs_torrc_radio_button.clicked.connect(self.load_logs)
        self.logs_tor_log_radio_button: QRadioButton = QRadioButton("Tor log")
        self.logs_tor_log_radio_button.clicked.connect(self.load_logs)
        self.logs_systemd_journal_radio_button: QRadioButton = QRadioButton(
            "systemd journal"
        )
        self.logs_systemd_journal_radio_button.clicked.connect(self.load_logs)
        self.logs_radiobutton_layout.addWidget(
            self.logs_torrc_radio_button, 1, 0, 1, 1
        )
        self.logs_radiobutton_layout.addWidget(
            self.logs_tor_log_radio_button, 1, 1, 1, 1
        )
        self.logs_radiobutton_layout.addWidget(
            self.logs_systemd_journal_radio_button, 2, 1, 1, 1
        )
        self.logs_tor_log_radio_button.setChecked(True)
        self.logs_radiobutton_frame.setLayout(self.logs_radiobutton_layout)

        self.logs_control_layout.addWidget(self.logs_radiobutton_frame)

        self.logs_refresh_widget: QWidget = QWidget()
        self.logs_refresh_widget.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum
        )
        self.logs_refresh_layout: QVBoxLayout = QVBoxLayout()
        self.logs_refresh_layout.addStretch()

        self.logs_refresh_info_label: QLabel = QLabel(
            """<i>Note: Logs are automatically refreshed when the \"Logs\" tab
is clicked or when a new log or file is selected.</i>"""
        )
        self.logs_refresh_info_label.setWordWrap(True)
        self.logs_refresh_info_label.setTextFormat(Qt.TextFormat.RichText)
        self.logs_refresh_layout.addWidget(self.logs_refresh_info_label)

        self.logs_refresh_button_layout: QHBoxLayout = QHBoxLayout()
        self.logs_refresh_button_layout.addStretch()
        self.logs_refresh_button: QPushButton = QPushButton(
            QIcon.fromTheme("view-refresh"), " Refresh"
        )
        self.logs_refresh_button.clicked.connect(self.load_logs)
        self.logs_refresh_button_layout.addWidget(self.logs_refresh_button)
        self.logs_refresh_layout.addLayout(self.logs_refresh_button_layout)
        self.logs_refresh_widget.setLayout(self.logs_refresh_layout)
        self.logs_control_layout.addWidget(self.logs_refresh_widget)
        self.logs_tab_layout.addLayout(self.logs_control_layout)

        self.logs_text_edit: QPlainTextEdit = QPlainTextEdit()
        self.logs_text_edit.setFont(tcp_monospace_font)
        self.logs_text_edit.setReadOnly(True)
        self.logs_text_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.logs_text_edit.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.logs_tab_layout.addWidget(self.logs_text_edit)

        self.logs_tab.setLayout(self.logs_tab_layout)
        self.tab_widget.addTab(self.logs_tab, "Logs")
        ## END Logs tab }

        self.tab_widget.currentChanged.connect(self.handle_tab_switch)

        self.button_bar_layout: QHBoxLayout = QHBoxLayout()
        self.help_button: QPushButton = QPushButton(
            QIcon.fromTheme("help"), " Help"
        )
        ## FIXME: Use a better link here
        self.help_button.clicked.connect(
            functools.partial(
                tcp_open_link_maybe,
                "https://whonix.org/wiki/Bridges",
                parent=self,
            )
        )
        self.button_bar_layout.addWidget(self.help_button)

        self.switch_button: QPushButton = QPushButton(
            QIcon.fromTheme("system-switch-user-symbolic"),
            "Switch to Basic Mode",
        )
        self.switch_button.clicked.connect(self.switchMode.emit)
        self.button_bar_layout.addWidget(self.switch_button)
        self.button_bar_layout.addStretch()

        self.exit_button: QPushButton = QPushButton(
            QIcon.fromTheme("application-exit"),
            " Exit",
        )
        self.exit_button.clicked.connect(self.accept)
        self.button_bar_layout.addWidget(self.exit_button)
        self.core_layout.addLayout(self.button_bar_layout)

        self.setLayout(self.core_layout)
        ## END App UI }

        ## BEGIN Business logic setup {
        self.bridges_type_combo_box_last_idx: int = 0

        self.tor_restarter: TcpTorRestarter | None = None
        self.tor_restarter_thread: QThread | None = None

        self.tor_conf_info: TcplTorConfInfo = tcp_parse_torrc(self)

        ## Debugging.
        # print(self.tor_conf_info)

        self.bridges_default_dict: dict[Any, Any] = (
            tcp_load_default_bridges_or_die(self)
        )

        self.sync_config_info()

        self.button_lock_dict: dict[QPushButton, set[str]] = {
            self.restart_tor_button: set(),
            self.stop_tor_button: set(),
            self.configure_button: set(),
        }
        self.tor_status: TcplTorStatus = TcplTorStatus.UNKNOWN
        self.sync_status_info()

        self.cleaning_up: bool = False
        self.tor_monitor: TcpTorMonitor = TcpTorMonitor()
        self.tor_monitor.torActiveChanged.connect(self.tor_active_changed)
        self.tor_monitor.torBootstrapChanged.connect(
            self.tor_bootstrap_changed
        )
        self.tor_monitor.torControllerConnectFailed.connect(
            self.tor_controller_connect_failed
        )
        self.tor_monitor.start_watch()
        ## END Business logic setup }

    def cleanup_app(self) -> None:
        """
        Stops watching Tor and terminates the Tor restart management thread.
        Called when switching between basic and expert modes, and when the
        dialog is closed.
        """

        ## The restart thread may still queue a signal while we wait for it.
        self.cleaning_up = True
        self.tor_monitor.stop_watch()
        if isinstance(self.tor_restarter_thread, QThread):
            self.tor_restarter_thread.quit()
            self.tor_restarter_thread.wait()

    def done(self, a0: int) -> None:
        """
        Overrides QDialog.done(). Qt calls this for the Exit button, Escape
        and closing the window.
        """

        self.cleanup_app()
        super().done(a0)

    def handle_tab_switch(self, index: int) -> None:
        """
        Performs any actions that need to be done when the user switches tabs.
        """

        if index == self.tab_widget.indexOf(self.logs_tab):
            ## Automatically (re)load logs any time the user switches to the
            ## 'Logs' tab.
            self.load_logs()

    def sync_config_info(self) -> None:
        """
        Updates Tor config widgets to match self.tor_conf_info.
        """

        self.enable_network_checkbox.setCheckState(
            Qt.CheckState.Checked
            if self.tor_conf_info.network_enabled
            or self.tor_conf_info.network_enabled is None
            else Qt.CheckState.Unchecked
        )

        if not self.tor_conf_info.bridges_enabled:
            self.bridges_type_label.setText(tcpl_bridge_type_none_str)
            self.bridges_type_combo_box.setCurrentText(
                tcpl_bridge_type_none_str
            )
            self.custom_bridges_text_edit.clear()
        else:
            if len(self.tor_conf_info.bridge_type_set) == 1:
                bridge_type: str = list(self.tor_conf_info.bridge_type_set)[0]
                self.bridges_type_label.setText(
                    tcpl_bridge_name_dict[bridge_type]
                )
                self.bridges_type_combo_box.setCurrentText(
                    tcpl_bridge_name_dict[bridge_type]
                )
            else:
                self.bridges_type_label.setText(tcpl_bridge_type_custom_str)
                self.bridges_type_combo_box.setCurrentText(
                    tcpl_bridge_type_custom_str
                )
            self.custom_bridges_text_edit.setPlainText(
                "\n".join(
                    tcpl_bridge_lines_remove_prefix(
                        self.tor_conf_info.bridge_line_list
                    )
                )
            )

        if self.tor_conf_info.proxy_type is None:
            self.proxy_type_label.setText(tcpl_proxy_type_none_str)
            self.proxy_type_combo_box.setCurrentText(tcpl_proxy_type_none_str)
            self.proxy_config_widget.set_proxy_type(tcpl_proxy_type_none_str)
        else:
            assert self.tor_conf_info.proxy_host is not None
            assert self.tor_conf_info.proxy_port is not None
            self.proxy_type_label.setText(self.tor_conf_info.proxy_type)
            self.proxy_type_combo_box.setCurrentText(
                self.tor_conf_info.proxy_type
            )
            self.proxy_config_widget.set_proxy_type(
                self.tor_conf_info.proxy_type
            )
            self.proxy_config_widget.set_host(self.tor_conf_info.proxy_host)
            self.proxy_config_widget.set_port(
                str(self.tor_conf_info.proxy_port)
            )
            self.proxy_config_widget.set_user(
                self.tor_conf_info.proxy_username
            )
            self.proxy_config_widget.set_pass(
                self.tor_conf_info.proxy_password
            )

    def sync_button_lock(self) -> None:
        """
        Enables or disables buttons in the control button stack according to
        the button lock dict.
        """

        for button, lock_set in self.button_lock_dict.items():
            button.setEnabled(len(lock_set) == 0)

    def sync_status_info(self) -> None:
        """
        Updates Tor status widgets to match self.tor_status.
        """

        assert self.tor_status in tcpl_tor_status_map
        tor_status_map: dict[TcplTorStatusField, str] = tcpl_tor_status_map[
            self.tor_status
        ]
        assert TcplTorStatusField.COLOR in tor_status_map
        assert TcplTorStatusField.STATUS_TEXT in tor_status_map
        self.status_indicator.setStyleSheet(
            "background-color: "
            + f'"{tor_status_map[TcplTorStatusField.COLOR]}"; '
            + "color: white; "
            + "font: bold;"
        )
        self.status_label.setText(
            tor_status_map[TcplTorStatusField.STATUS_TEXT]
        )

        ## Note that self.accept_button is NEVER disabled. This way if the user
        ## is editing Tor configuration when Tor changes state, they can get
        ## out of the configuration UI no matter what.
        ##
        ## REMINDER: If we ever add a feature other than configure mode that
        ## also locks the control buttons, we will probably want to use a
        ## single shared variable to lock the control buttons.
        if self.tor_status == TcplTorStatus.UNKNOWN:
            self.button_lock_dict[self.restart_tor_button].add(
                "sync_status_info"
            )
            self.button_lock_dict[self.stop_tor_button].add("sync_status_info")
            self.button_lock_dict[self.configure_button].add(
                "sync_status_info"
            )
            self.bootstrap_label.setVisible(False)
            self.bootstrap_progress.setVisible(False)
        elif self.tor_status in (
            TcplTorStatus.RUNNING,
            TcplTorStatus.DISABLED_RUNNING,
            TcplTorStatus.NO_CONTROLLER,
        ):
            self.button_lock_dict[self.restart_tor_button].discard(
                "sync_status_info"
            )
            self.button_lock_dict[self.stop_tor_button].discard(
                "sync_status_info"
            )
            self.button_lock_dict[self.configure_button].discard(
                "sync_status_info"
            )
            self.bootstrap_label.setVisible(False)
            self.bootstrap_progress.setVisible(False)
        elif self.tor_status in (
            TcplTorStatus.STOPPED,
            TcplTorStatus.DISABLED,
        ):
            self.button_lock_dict[self.restart_tor_button].discard(
                "sync_status_info"
            )
            self.button_lock_dict[self.stop_tor_button].add("sync_status_info")
            self.button_lock_dict[self.configure_button].discard(
                "sync_status_info"
            )
            self.bootstrap_label.setVisible(False)
            self.bootstrap_progress.setVisible(False)
        elif self.tor_status == TcplTorStatus.ACQUIRING:
            self.button_lock_dict[self.restart_tor_button].add(
                "sync_status_info"
            )
            ## Allows the user to abort a stuck bootstrap
            self.button_lock_dict[self.stop_tor_button].discard(
                "sync_status_info"
            )
            self.button_lock_dict[self.configure_button].discard(
                "sync_status_info"
            )
            self.bootstrap_label.setVisible(True)
            self.bootstrap_progress.setVisible(True)

        self.sync_button_lock()

    def tor_active_changed(self, is_running: bool) -> None:
        """
        Updates the Tor status when Tor's running-or-stopped state is detected
        or changes.
        """

        ## Debugging.
        print(f"tor_active_changed: is_running: {is_running}")

        ## Reset the bootstrap progress indicators.
        self.bootstrap_progress.setValue(0)
        self.bootstrap_label.setText("Bootstrapping...")

        ## TcpTorMonitor will always send a torActiveChanged signal before
        ## sending any torBootstrapChanged signals. It is therefore safe to
        ## assume that Tor is in an "acquiring" or "disabled-running" state if
        ## torActiveChanged(true) is received.

        if not is_running:
            self.tor_status = (
                TcplTorStatus.STOPPED
                if self.tor_conf_info.network_enabled
                or self.tor_conf_info.network_enabled is None
                else TcplTorStatus.DISABLED
            )
        else:
            self.tor_status = (
                TcplTorStatus.ACQUIRING
                if self.tor_conf_info.network_enabled
                or self.tor_conf_info.network_enabled is None
                else TcplTorStatus.DISABLED_RUNNING
            )
        self.sync_status_info()

    def tor_bootstrap_changed(
        self, progress_int: int, tag_str: str, summary_str: str
    ) -> None:
        """
        Updates the Tor status when Tor's bootstrap state is detected or
        changes.
        """

        ## Debugging.
        # print(
        #    f"tor_bootstrap_changed: Progress: {progress_int}; "
        #    + f"Tag: '{tag_str}'; Summary: '{summary_str}'"
        # )

        ## An event from the previous Tor process may arrive late.
        if self.tor_status in (TcplTorStatus.STOPPED, TcplTorStatus.DISABLED):
            return

        self.bootstrap_progress.setValue(progress_int)
        self.bootstrap_label.setText(summary_str)
        if self.tor_status != TcplTorStatus.DISABLED_RUNNING:
            if tag_str == "done":
                self.tor_status = TcplTorStatus.RUNNING
            elif self.tor_status != TcplTorStatus.ACQUIRING:
                self.tor_status = TcplTorStatus.ACQUIRING
        self.sync_status_info()

    def tor_controller_connect_failed(self) -> None:
        """
        Updates the Tor status when the Tor monitor is unable to connect to
        Tor's control port.
        """

        self.tor_status = TcplTorStatus.NO_CONTROLLER
        self.sync_status_info()

    def show_censorship_help(self) -> None:
        """
        Pops up a modal dialog with information about Tor bridges.
        """

        tcp_show_message_box(
            QMessageBox.Icon.Information,
            tcp_window_title,
            tcp_tor_censorship_help_text,
            self,
        )

    def show_proxy_help(self) -> None:
        """
        Pops up a modal dialog with information about using proxies with Tor.
        """

        tcp_show_message_box(
            QMessageBox.Icon.Information,
            tcp_window_title,
            tcp_proxy_help_text,
            self,
        )

    def restart_tor(self) -> None:
        """
        Restarts the Tor process.
        """

        if isinstance(self.tor_restarter_thread, QThread):
            self.tor_restarter_thread.quit()
            self.tor_restarter_thread.wait()

        self.tor_restarter = TcpTorRestarter()
        self.tor_restarter.torStarted.connect(self.tor_restarted)
        self.tor_restarter.torStartFailed.connect(self.tor_restart_failed)
        self.tor_restarter_thread = tcp_create_thread_for_object(
            self.tor_restarter
        )

    def tor_restarted(self) -> None:
        """
        Updates the Tor status when the restart command has finished.
        """

        if self.cleaning_up:
            return
        self.tor_active_changed(True)
        ## Tor may have finished connecting already, in which case no further
        ## bootstrap event follows.
        self.tor_monitor.refresh()

    def tor_restart_failed(self, error_str: str) -> None:
        """
        Warns the user that Tor could not be restarted.
        """

        if not self.cleaning_up:
            tcp_show_tor_restart_error(self, error_str)

    def configure_tor(self) -> None:
        """
        Enables the user configuration UI.
        """

        self.bridges_type_combo_box_last_idx = (
            self.bridges_type_combo_box.currentIndex()
        )
        self.config_ui_toggle(enable_ui=True)

    # pylint: disable=unused-argument
    def show_proxy_config_maybe(self, proxy_type: str) -> None:
        """
        Runs show_or_hide_proxy_config when the user changes the proxy setting.
        """

        self.show_or_hide_proxy_config(allow_show=True)
        self.proxy_config_widget.set_proxy_type(proxy_type)

    def show_or_hide_proxy_config(self, allow_show: bool) -> None:
        """
        Shows the proxy configuration widgets if applicable, hide otherwise.
        """

        self.proxy_config_widget.setVisible(
            allow_show
            and self.proxy_type_combo_box.currentText()
            != tcpl_proxy_type_none_str
        )

    def accept_tor_config(
        self, from_custom_bridges_page: bool = False
    ) -> None:
        """
        Accepts the user's changes to Tor configuration.
        """

        should_restart_tor: bool = False

        if (
            self.bridges_type_combo_box.currentData()
            == tcpl_bridge_type_custom_str
            and not from_custom_bridges_page
        ):
            self.control_tab.setCurrentWidget(
                self.control_tab_custom_bridges_page
            )
            return

        if from_custom_bridges_page:
            bridge_line_list: list[str] = tcpl_clean_up_bridge_lines_str(
                self.custom_bridges_text_edit.toPlainText()
            ).split("\n")
            if not self.sync_config_ui_to_tor_conf_info(bridge_line_list):
                return
        else:
            if not self.sync_config_ui_to_tor_conf_info():
                return

        self.control_tab.setCurrentWidget(self.control_tab_main_page)

        try:
            torrc_contents: str = tcpl_gen_torrc_contents(self.tor_conf_info)
            tcpl_write_torrc(torrc_contents)
            should_restart_tor = True
        except Exception as e:
            tcp_show_torrc_write_error(self, e)
            self.tor_conf_info = tcp_parse_torrc(self)

        ## TODO: This is best-effort both here and in basic mode. Maybe this
        ## should be blocking instead?
        dns_adjust_result: str | None = tcpl_adjust_etc_resolv_conf(
            tcpl_bridge_lines_remove_prefix(
                self.tor_conf_info.bridge_line_list
            )
            ## Without network, no bridge needs clearnet DNS.
            if self.tor_conf_info.network_enabled is not False
            else []
        )
        if isinstance(dns_adjust_result, str):
            tcp_show_dns_adjust_error(self, dns_adjust_result)

        self.sync_config_info()
        self.config_ui_toggle(enable_ui=False)
        if should_restart_tor:
            self.restart_tor()

    def cancel_configure_tor(self) -> None:
        """
        Exits out of the user configuration UI without saving changes.
        """

        self.sync_config_info()
        self.config_ui_toggle(enable_ui=False)

    def config_ui_toggle(self, enable_ui: bool) -> None:
        """
        Enables or disables the user configuration UI.
        """

        self.bridges_type_label.setVisible(not enable_ui)
        self.bridges_type_combo_box.setVisible(enable_ui)
        self.bridges_help_button.setVisible(enable_ui)
        self.proxy_type_label.setVisible(not enable_ui)
        self.proxy_type_combo_box.setVisible(enable_ui)
        self.proxy_help_button.setVisible(enable_ui)
        self.cancel_config_button.setVisible(enable_ui)
        self.enable_network_checkbox.setEnabled(enable_ui)
        if enable_ui:
            self.button_lock_dict[self.restart_tor_button].add(
                "config_ui_toggle"
            )
            self.button_lock_dict[self.stop_tor_button].add("config_ui_toggle")
        else:
            self.button_lock_dict[self.restart_tor_button].discard(
                "config_ui_toggle"
            )
            self.button_lock_dict[self.stop_tor_button].discard(
                "config_ui_toggle"
            )
        ## To avoid the button stack momentarily growing when swapping out the
        ## "Configure" and "Accept" buttons, we must always hide one first,
        ## then show the other.
        if enable_ui:
            self.configure_button.setVisible(False)
            self.accept_button.setVisible(True)
        else:
            self.accept_button.setVisible(False)
            self.configure_button.setVisible(True)
        self.show_or_hide_proxy_config(allow_show=enable_ui)
        self.sync_button_lock()

    def custom_bridges_cancel(self) -> None:
        """
        Cancel configuring custom bridges.
        """

        self.control_tab.setCurrentWidget(self.control_tab_main_page)

    # pylint: disable=too-many-locals, too-many-return-statements, too-many-branches
    def sync_config_ui_to_tor_conf_info(
        self, bridge_lines_maybe: list[str] | None = None
    ) -> bool:
        """
        Takes the settings in the configuration UI and places them into the
        tor_conf_info variable. Returns True on success, False on failure.
        self.tor_conf_info will not be modified if failure occurs.
        """

        tmp_tor_conf_info: TcplTorConfInfo = copy.deepcopy(
            tcpl_blank_tor_conf_info
        )

        tmp_tor_conf_info.network_enabled = (
            self.enable_network_checkbox.isChecked()
        )

        if bridge_lines_maybe is not None and len(bridge_lines_maybe) > 0:
            tmp_tor_conf_info.bridges_enabled = True
        elif (
            self.bridges_type_combo_box.currentData()
            ## We have to check for tcpl_bridge_type_custom_str too because the
            ## user might have "configured" custom bridges but left the bridge
            ## lines text area empty.
            in (tcpl_bridge_type_none_str, tcpl_bridge_type_custom_str)
        ):
            tmp_tor_conf_info.bridges_enabled = False
        elif (
            self.bridges_type_combo_box.currentIndex()
            == self.bridges_type_combo_box_last_idx
        ):
            ## Preserve the existing bridge lines rather than clobbering them
            ## with defaults, so that if the user (for instance) has custom
            ## bridges enabled, and changes proxy settings but didn't intend to
            ## change bridge settings, their bridge settings remain intact.
            ##
            ## Bypassing validation by assigning directly to
            ## tmp_tor_conf_info's bridge_line_list and bridge_type_set, and
            ## leaving bridge_lines_maybe empty.
            tmp_tor_conf_info.bridges_enabled = True
            tmp_tor_conf_info.bridge_line_list = (
                self.tor_conf_info.bridge_line_list
            )
            tmp_tor_conf_info.bridge_type_set = (
                self.tor_conf_info.bridge_type_set
            )
        else:
            tmp_tor_conf_info.bridges_enabled = True
            bridge_type: str = self.bridges_type_combo_box.currentData()
            bridge_lines_maybe = tcpl_get_default_bridges_for_type(
                self.bridges_default_dict, bridge_type
            )

        if bridge_lines_maybe is not None:
            error_message_maybe: str | None = tcpl_validate_bridge_lines(
                bridge_lines_maybe
            )
            if isinstance(error_message_maybe, str):
                tcp_show_bridge_validate_error(self, error_message_maybe)
                return False
            tmp_tor_conf_info.bridge_type_set.update(
                [x.split(" ")[0] for x in bridge_lines_maybe]
            )
            ## We can pass bridge_lines_maybe "blindly" here, as we've already
            ## indirectly verified that none of the first fields are the string
            ## "Bridge".
            tmp_tor_conf_info.bridge_line_list = tcpl_bridge_lines_add_prefix(
                bridge_lines_maybe
            )

        # pylint: disable=duplicate-code
        extracted_proxy_config: (
            tuple[str | None, str | None, int | None, str | None, str | None]
            | None
        ) = tcp_validate_and_extract_proxy_config(
            self, self.proxy_type_combo_box, self.proxy_config_widget
        )
        if extracted_proxy_config is None:
            return False

        (
            tmp_tor_conf_info.proxy_type,
            tmp_tor_conf_info.proxy_host,
            tmp_tor_conf_info.proxy_port,
            tmp_tor_conf_info.proxy_username,
            tmp_tor_conf_info.proxy_password,
        ) = extracted_proxy_config

        self.tor_conf_info = tmp_tor_conf_info
        return True

    def show_onion_circuits(self) -> None:
        """
        Opens the Onion Circuits app.
        """

        try:
            # pylint: disable=consider-using-with
            subprocess.Popen(["onioncircuits"])
        except OSError as e:
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                f"""\
<p>ERROR: Could not start Onion Circuits! Details:</p>
<blockquote><pre>{sanitize_string(str(e))}</pre></blockquote>""",
                self,
            )

    def send_newnym(self) -> None:
        """
        Sends a NEWNYM message to Tor.
        """

        try:
            with Controller.from_socket_file(
                str(tcpl_tor_control_path)
            ) as tor_controller:
                tor_controller.authenticate(str(tcpl_tor_auth_path))
                ## Signal.NEWNYM exists but pylint can't see it.
                # pylint: disable=no-member
                tor_controller.signal(Signal.NEWNYM)
                tcp_show_message_box(
                    QMessageBox.Icon.Information,
                    tcp_window_title,
                    """<p>INFO: NEWNYM message sent to Tor.</p>""",
                    self,
                )
        except Exception as e:
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                f"""\
<p>ERROR: Could not send NEWNYM message to Tor! Details:</p>
<blockquote><pre>{sanitize_string(str(e))}</pre></blockquote>""",
                self,
            )

    def load_logs(self) -> None:
        """
        Displays the appropriate log data depending on which one of the log
        radio buttons is checked.
        """

        self.logs_text_edit.clear()
        display_text: str | None = None
        if self.logs_torrc_radio_button.isChecked():
            try:
                display_text = tcpl_torrc_file.read_text(encoding="utf-8")
            except Exception as e:
                tcp_show_message_box(
                    QMessageBox.Icon.Warning,
                    tcp_window_title,
                    f"""\
<p>ERROR: Could not read '{str(tcpl_torrc_file)}'! Details:</p>
<blockquote><pre>{sanitize_string(str(e))}</pre></blockquote>""",
                    self,
                )
        elif self.logs_tor_log_radio_button.isChecked():
            ## We could implement the equivalent of `tail` in Python here, but
            ## just using `tail` is easier and probably faster.
            tor_log_info: subprocess.CompletedProcess[str] = subprocess.run(
                ["/usr/bin/tail", "--lines=3000", "--", tcpl_tor_log_path],
                check=False,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
            )
            if tor_log_info.returncode != 0:
                tcp_show_message_box(
                    QMessageBox.Icon.Warning,
                    tcp_window_title,
                    f"""\
<p>ERROR: Could not read Tor log! Details:</p>
<blockquote><pre>{sanitize_string(
    tor_log_info.stdout + tor_log_info.stderr
)}</pre></blockquote>""",
                    self,
                )
                return
            display_text = tor_log_info.stdout
        elif self.logs_systemd_journal_radio_button.isChecked():
            display_text = tcp_get_tor_journal_logs(self)
        else:
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                """\
<p>ERROR: No Tor log radio button is checked! Please report this bug!</p>""",
                self,
            )

        if display_text is not None:
            self.logs_text_edit.setPlainText(display_text)
            self.logs_text_edit.moveCursor(QTextCursor.MoveOperation.End)
