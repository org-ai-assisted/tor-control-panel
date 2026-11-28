#!/usr/bin/python3 -Bsu

## Copyright (c) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

# pylint: disable=broad-exception-caught

"""
Generates the tor-control-panel torrc from a structured JSON payload.

Reads an UNTRUSTED client JSON payload on stdin, strictly validates it, and
writes the generated torrc to stdout. Runs privileged (invoked by the
tcp-write-torrc helper): the client sends only structured, typed fields, never
torrc text, so no client-chosen directive -- above all no ClientTransportPlugin
exec path -- can reach the written file.
"""

import sys
from typing import NoReturn

from .tor_control_panel_lib import (
    TcplTorConfInfo,
    tcpl_make_tor_conf_info_sane,
    tcpl_serialize_torrc,
    tcpl_unmarshal_tor_conf_info,
)


def main() -> NoReturn:
    """
    Main function.
    """

    payload: str = sys.stdin.read()

    conf_info: TcplTorConfInfo | str = tcpl_unmarshal_tor_conf_info(payload)
    if isinstance(conf_info, str):
        print(
            f"Invalid configuration payload: {conf_info}",
            file=sys.stderr,
        )
        sys.exit(1)

    ## tcpl_make_tor_conf_info_sane and tcpl_serialize_torrc operate on
    ## already-type-checked data, but fail CLOSED on any residual
    ## inconsistency (e.g. a malformed bridge line) rather than install an
    ## unvalidated torrc.
    try:
        sane_info: TcplTorConfInfo | str = tcpl_make_tor_conf_info_sane(
            conf_info
        )
        if isinstance(sane_info, str):
            print(
                f"Configuration rejected: {sane_info}",
                file=sys.stderr,
            )
            sys.exit(1)
        torrc_text: str = tcpl_serialize_torrc(sane_info)
    except Exception as generate_exc:
        ## Log only the exception TYPE: an exception value here could embed a
        ## field value (e.g. the proxy password). The descriptive, value-free
        ## reasons come from the string-return branches above.
        print(
            f"Could not generate torrc: {type(generate_exc).__name__}",
            file=sys.stderr,
        )
        sys.exit(1)

    sys.stdout.write(torrc_text)
    sys.exit(0)


if __name__ == "__main__":
    main()
