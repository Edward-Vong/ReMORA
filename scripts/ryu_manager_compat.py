#!/usr/bin/env python3
"""Optional Ryu/Eventlet compatibility launcher for newer Python environments.

Ryu 4.34 imports ``eventlet.wsgi.ALREADY_HANDLED``, which was removed from
modern Eventlet releases. Restoring the legacy sentinel before importing Ryu
keeps the upstream manager usable without modifying installed packages. Normal
VM installations should continue to use their native ``ryu-manager`` command.
"""

from __future__ import annotations

import eventlet


# Ryu normally performs this patch while importing its hub.  The compatibility
# shim must import Eventlet's WSGI module first, so patch before that import to
# avoid leaving standard-library locks outside Eventlet's cooperative runtime.
eventlet.monkey_patch()

import eventlet.wsgi


if not hasattr(eventlet.wsgi, "ALREADY_HANDLED"):
    eventlet.wsgi.ALREADY_HANDLED = []

from ryu.cmd.manager import main


if __name__ == "__main__":
    main()
