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
- usr/bin/restart-tor-gui launches the restart_tor_gui module.
  anon-connection-wizard no longer exists; the Qt6 panel covers the
  connection-wizard flow via its basic/expert modes.
- HTTP and SOCKS5 proxy credentials reach the proxy in the clear. This is
  inherent to these protocols: WONTFIX, no code comment, UI warning or
  documentation.
  https://github.com/Kicksecure/tor-control-panel/issues/17
- A failed `anon-dns-remove` after the connection check does not change the
  result of the check: `anon-dns-add` has to succeed, the removal is
  best-effort. Reporting it as "no connection" was rejected.
  https://github.com/Kicksecure/tor-control-panel/issues/8#issuecomment-8125446935
- `quit()` plus an unbounded `wait()` on a `QThread` in the GUI thread stays.
  Qt aborts the program if a `QThread` is destroyed while its event loop runs.
  Removing the `wait()` was rejected. Limit the runtime of the work instead:
  `tcpl_run_privileged_task_sync` has a timeout.
  https://github.com/Kicksecure/tor-control-panel/issues/9#issuecomment-8125541207
- Do not kill the privileged torrc helper when it times out: unnecessary and
  potentially dangerous. The lock file in `tcp-write-torrc` already prevents
  two concurrent runs from conflicting.
  https://github.com/Kicksecure/tor-control-panel/issues/16#issuecomment-8126124546
- Audits of the code before the Qt6 rewrite are obsolete.
  https://github.com/Kicksecure/tor-control-panel/issues/2#issuecomment-8126206327
- While bridges are enabled, a `Bridge` line without a transport is rejected.
  With `UseBridges 0` it is accepted. No ticket.

## Chosen designs (keep when changing this code)

- `/etc/resolv.conf` is adjusted when the user connects, not when the preview
  page is shown.
  https://github.com/Kicksecure/tor-control-panel/issues/12
- Basic mode keeps an unmodified copy of the loaded configuration. Going back
  restores it, committing updates it.
  https://github.com/Kicksecure/tor-control-panel/issues/13#issuecomment-8125723937
- Expert mode has one cleanup method, called when the mode is switched and when
  the window is closed.
  https://github.com/Kicksecure/tor-control-panel/issues/15#issuecomment-8125918677
