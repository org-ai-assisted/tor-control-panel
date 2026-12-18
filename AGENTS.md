Comprehensive tests for tor-control-panel live in the AI-maintained dist-ai repo,
not here:

  https://github.com/org-ai-assisted/dist-ai -> usr/share/tor-control-panel-tests/

Run them against this checkout (sanitize_string from helper-scripts, stem from
python3-stem, PyQt6 for the offscreen GUI):

    TCP_REPO="$PWD" QT_QPA_PLATFORM=offscreen tor-control-panel-tests

## Settled design decisions (do not re-report)

- The debug `print(self.tor_conf_info)` in tcp_expert_mode.py is intentional
  while the project is in active development; it is commented out, not removed,
  once no longer needed. It is NOT a credential leak because
  `TcplTorConfInfo.__repr__` redacts `proxy_password` (a .desktop-launched GUI's
  stdout IS captured by the systemd user journal, so the object must stay safe
  to print). Guarded by test_redact_credentials in the dist-ai suite.
- tcp-write-torrc does not re-check the comm FIFO in-script. The mitigation is the
  root-owned 0755 /run/tor-control-panel directory (usr/lib/tmpfiles.d/); an
  in-script re-check does not prevent a TOCTOU and adds little value.
- usr/bin/restart-tor-gui launches the restart_tor_gui module. anon-connection-wizard
  is not part of this package: the Qt6 panel covers the connection-wizard flow via its
  basic/expert modes.
