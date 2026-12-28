#!/usr/bin/python3 -Bsu

## Copyright (C) 2018 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Restarts Tor and shows connection progress.
"""

import os
import sys
import signal
from typing import NoReturn
from types import FrameType

from guimessages.check_display import exit_if_no_gui  # type: ignore

from PyQt6.QtCore import (
    Qt,
    QTimer,
    QThread,
)

from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
    QMessageBox,
)

from .tor_control_panel_privlib import (
    TcpTorMonitor,
    TcpTorRestarter,
    tcp_create_thread_for_object,
    tcp_show_tor_restart_error,
    tcp_window_title,
    tcp_show_message_box,
)


# pylint: disable=unused-argument
def signal_handler(sig: int, frame: FrameType | None) -> None:
    """
    Handles SIGINT and SIGTERM.
    """

    print("Received SIGINT or SIGTERM, exiting.", file=sys.stderr)
    sys.exit(128 + sig)


class RestartTorDialog(QDialog):
    """
    Restarts Tor and shows its progress as it connects.
    """

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Restart Tor GUI")

        self.setMinimumWidth(480)

        self.core_layout: QVBoxLayout = QVBoxLayout()

        self.bootstrap_label: QLabel = QLabel("Preparing, please wait...")
        self.bootstrap_label.setTextFormat(Qt.TextFormat.PlainText)
        self.core_layout.addWidget(self.bootstrap_label)
        self.core_layout.addStretch()

        self.bootstrap_progress: QProgressBar = QProgressBar()
        self.bootstrap_progress.setMinimum(0)
        self.bootstrap_progress.setMaximum(100)
        self.bootstrap_progress.setValue(0)
        self.core_layout.addWidget(self.bootstrap_progress)
        self.setLayout(self.core_layout)
        self.resize(self.minimumWidth(), self.minimumHeight())

        # pylint: disable=duplicate-code
        self.tor_monitor: TcpTorMonitor = TcpTorMonitor()
        self.tor_monitor.torActiveChanged.connect(self.tor_active_changed)
        self.tor_monitor.torBootstrapChanged.connect(
            self.tor_bootstrap_changed
        )
        self.tor_monitor.torControllerConnectFailed.connect(
            self.tor_controller_connect_failed
        )

        self.cleaning_up: bool = False

        self.tor_restarter: TcpTorRestarter = TcpTorRestarter()
        self.tor_restarter.torStarted.connect(self.tor_started)
        self.tor_restarter.torStartFailed.connect(self.tor_start_failed)
        self.tor_restarter_thread: QThread = tcp_create_thread_for_object(
            self.tor_restarter
        )

        self.terminate_timer: QTimer = QTimer()
        self.terminate_timer.setInterval(2000)
        self.terminate_timer.timeout.connect(self.safe_terminate)
        self.terminate_timer.setSingleShot(True)

    def safe_terminate(self) -> None:
        """
        Closes the app without crashing.
        """

        self.tor_monitor.stop_watch()
        self.tor_restarter_thread.quit()
        self.tor_restarter_thread.wait()
        self.accept()

    def reject(self) -> None:
        """
        Overrides QDialog.reject(), which Escape and closing the window call.
        """

        ## The restart thread may still queue a signal while we wait for it.
        self.cleaning_up = True
        self.terminate_timer.stop()
        self.tor_monitor.stop_watch()
        self.tor_restarter_thread.quit()
        self.tor_restarter_thread.wait()
        super().reject()

    def tor_started(self) -> None:
        """
        Begins monitoring Tor once it finishes startup.
        """

        if not self.cleaning_up:
            self.tor_monitor.start_watch()

    def tor_start_failed(self, error_str: str) -> None:
        """
        Warns the user that Tor failed to start and exits the app.
        """

        if self.cleaning_up:
            return
        tcp_show_tor_restart_error(self, error_str)
        self.safe_terminate()

    def tor_active_changed(self, is_running: bool) -> None:
        """
        Warns the user and exits the app if Tor stops.
        """

        if not is_running:
            self.terminate_timer.stop()
            ## The message box below still delivers signals.
            self.tor_monitor.stop_watch()
            tcp_show_message_box(
                QMessageBox.Icon.Warning,
                tcp_window_title,
                "ERROR: Tor crashed during restart!",
                self,
            )
            self.safe_terminate()

    def tor_bootstrap_changed(
        self, progress_int: int, tag_str: str, summary_str: str
    ) -> None:
        """
        Updates the Tor status when Tor's bootstrap state is detected or
        changes.
        """

        self.bootstrap_progress.setValue(progress_int)
        self.bootstrap_label.setText(summary_str)

        if progress_int == 100:
            self.terminate_timer.start()
        else:
            ## A failed connection may have started it.
            self.terminate_timer.stop()

    def tor_controller_connect_failed(self) -> None:
        """
        Presents a warning if a connection to the Tor controller cannot be
        established.
        """

        self.bootstrap_label.setText(
            "ERROR: Could not connect to Tor controller!"
        )
        self.terminate_timer.start()


def main() -> NoReturn:
    """
    Main function.
    """

    if os.geteuid() == 0:
        print(
            "ERROR: Do not run Restart Tor GUI with sudo / as root!",
            file=sys.stderr,
        )
        sys.exit(1)

    exit_if_no_gui()

    app: QApplication = QApplication(sys.argv)
    app.setDesktopFileName("restart-tor-gui")

    # pylint: disable=duplicate-code
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    timer: QTimer = QTimer()
    timer.start(500)
    timer.timeout.connect(lambda: None)

    restart_tor_dialog: RestartTorDialog = RestartTorDialog()
    restart_tor_dialog.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
