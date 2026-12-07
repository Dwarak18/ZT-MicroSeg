"""Run the lab controller and plain Ryu REST API."""

import os

os.environ.setdefault("EVENTLET_NO_GREENDNS", "yes")

import eventlet.wsgi

# Ryu 4.34 imports this former Eventlet streaming sentinel on startup.
# The controller and ofctl_rest use ordinary HTTP responses.
if not hasattr(eventlet.wsgi, "ALREADY_HANDLED"):
    eventlet.wsgi.ALREADY_HANDLED = object()

from ryu.cmd.manager import main

if __name__ == "__main__":
    main()
