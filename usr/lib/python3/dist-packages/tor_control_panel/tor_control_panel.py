#!/usr/bin/python3 -Bsu

## Copyright (c) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Handles startup and allows switching between basic and expert modes.
"""

import html
import os
import signal
import sys
from types import FrameType
from typing import NoReturn

from sanitize_string.sanitize_string_lib import sanitize_string

from guimessages.check_display import exit_if_no_gui  # type: ignore

from PyQt6.QtCore import (
    pyqtSignal,
    QObject,
    QRect,
    QThread,
    QTimer,
)
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QLabel,
    QMessageBox,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from .tcp_basic_mode import BasicModeDialog
from .tcp_expert_mode import ExpertModeDialog
from .tor_control_panel_lib import tcpl_tor_config_sane
from .tor_control_panel_privlib import (
    tcp_window_title,
    tcp_show_message_box,
)


class SplashScreenDialog(QDialog):
    """
    Shows a simple splash screen while Tor config sanity is being checked.
    """

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setGeometry(QRect(0, 0, 350, 75))
        self.setWindowTitle(tcp_window_title)
        self.root_layout: QVBoxLayout = QVBoxLayout()
        self.splash_label: QLabel = QLabel()
        self.splash_label.setWordWrap(True)
        self.splash_label.setText("Tor Control Panel is starting...")
        self.progress_bar: QProgressBar = QProgressBar()
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(0)
        self.root_layout.addWidget(self.splash_label)
        self.root_layout.addStretch()
        self.root_layout.addWidget(self.progress_bar)
        self.setLayout(self.root_layout)


# pylint: disable=too-few-public-methods
class TorSanityChecker(QObject):
    """
    Checks if Tor config is sane. Intended to run in a secondary thread.
    """

    torConfigSane = pyqtSignal()
    torConfigNotSane = pyqtSignal(str)

    def run(self) -> None:
        """
        Core function, launched by thread.
        """

        tor_config_is_sane: bool
        tor_config_sane_output: str | None
        tor_config_is_sane, tor_config_sane_output = tcpl_tor_config_sane()

        if not tor_config_is_sane:
            assert tor_config_sane_output is not None
            self.torConfigNotSane.emit(sanitize_string(tor_config_sane_output))
        else:
            self.torConfigSane.emit()


# pylint: disable=too-many-instance-attributes
class AppInitManager(QObject):
    """
    Displays a splash screen if needed, checks Tor config sanity, then displays
    the main UI or an error message as appropriate.
    """

    def __init__(
        self, use_basic_mode: bool, parent: QObject | None = None
    ) -> None:
        super().__init__(parent)

        self.main_window: BasicModeDialog | ExpertModeDialog | None = None
        self.splash_window: SplashScreenDialog | None = None
        self.should_show_splash: bool = True
        self.use_basic_mode: bool = use_basic_mode
        self.init_done: bool = False

        self.splash_display_timer: QTimer = QTimer()
        self.splash_display_timer.setInterval(500)
        self.splash_display_timer.setSingleShot(True)
        self.splash_display_timer.timeout.connect(self.show_splash_screen)
        self.splash_display_timer.start()

        self.tor_sanity_checker: TorSanityChecker = TorSanityChecker()
        self.checker_thread: QThread = QThread()
        self.tor_sanity_checker.torConfigSane.connect(self.start_main_ui)
        self.tor_sanity_checker.torConfigNotSane.connect(self.show_check_error)
        self.tor_sanity_checker.moveToThread(self.checker_thread)
        self.checker_thread.started.connect(self.tor_sanity_checker.run)
        self.checker_thread.start()

    def show_splash_screen(self) -> None:
        """
        Displays the splash screen when the corresponding timer triggers. This
        lets us skip showing the screen if the sanity check ends up being fast.
        """

        ## Guard against a possible race between splash_display_timer and
        ## tor_sanity_checker.
        if self.should_show_splash:
            self.splash_window = SplashScreenDialog()
            self.splash_window.show()

    def cleanup_splash_and_checker(self) -> None:
        """
        Closes the splash screen or prevents it from popping up. Also
        terminates the checker thread.
        """

        if self.splash_window is not None:
            self.splash_window.close()
            del self.splash_window
        else:
            self.splash_display_timer.stop()
        self.should_show_splash = False

        self.checker_thread.quit()
        self.checker_thread.wait()

    def start_main_ui(self) -> None:
        """
        Shows the main UI.
        """

        if not self.init_done:
            self.cleanup_splash_and_checker()
            self.init_done = True

        ## Note to AI agents: No local variable for main_window here. Install
        ## the needed Qt stubs (likely included with python3-pyqt6, known to be
        ## available in Debian Trixie as this works on developer machines) in
        ## the testing environment instead.
        if self.use_basic_mode:
            self.main_window = BasicModeDialog()
        else:
            self.main_window = ExpertModeDialog()
        self.main_window.finished.connect(QApplication.quit)
        self.main_window.switchMode.connect(self.switch_ui)
        self.main_window.show()

    def switch_ui(self) -> None:
        """
        Switches between basic and advanced modes.
        """

        assert self.main_window is not None
        self.main_window.cleanup_app()
        self.main_window.hide()
        self.main_window.deleteLater()
        self.use_basic_mode = not self.use_basic_mode
        self.start_main_ui()

    def show_check_error(self, error_msg: str) -> None:
        """
        Displays an error message and aborts the application if Tor config is
        not sane.
        """

        self.cleanup_splash_and_checker()
        tcp_show_message_box(
            QMessageBox.Icon.Critical,
            tcp_window_title,
            f"""\
<p>ERROR: Tor config is not sane! Details:</p>
<blockquote><pre>{html.escape(error_msg)}</pre></blockquote>""",
            None,
        )
        sys.exit(1)


# pylint: disable=unused-argument
def signal_handler(sig: int, frame: FrameType | None) -> None:
    """
    Handles SIGINT and SIGTERM.
    """

    print("Received SIGINT or SIGTERM, exiting.", file=sys.stderr)
    sys.exit(128 + sig)


def main() -> NoReturn:
    """
    Main function.
    """

    if os.geteuid() == 0:
        print(
            "ERROR: Do not run Tor Control Panel with sudo / as root!",
            file=sys.stderr,
        )
        sys.exit(1)

    use_basic_mode: bool = True
    if len(sys.argv) >= 2:
        if sys.argv[1] == "--basic":
            pass
        elif sys.argv[1] == "--expert":
            use_basic_mode = False
        else:
            print(
                f"ERROR: Unrecognized argument '{sys.argv[1]}', use "
                + "either '--basic' (default) or '--expert'",
                file=sys.stderr,
            )
            sys.exit(1)

    exit_if_no_gui()

    app: QApplication = QApplication(sys.argv)
    app.setDesktopFileName("tor-control-panel-basic")
    app.setQuitOnLastWindowClosed(False)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    timer: QTimer = QTimer()
    timer.start(500)
    timer.timeout.connect(lambda: None)

    # pylint: disable=unused-variable
    app_init_manager: AppInitManager = AppInitManager(use_basic_mode)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
