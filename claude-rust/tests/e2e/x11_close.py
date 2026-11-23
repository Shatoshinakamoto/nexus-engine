#!/usr/bin/env python3
"""
File: claude-rust/tests/e2e/x11_close.py

Purpose: asks one X11 window to close the way a window manager's close button does, by sending it the
WM_DELETE_WINDOW client message (ICCCM section 4.1.2.7). The Tauri end-to-end test (tauri-smoke.mjs) uses it to
quit NEXUS Desktop through its normal window-close path under Xvfb, where no window manager runs.

Inputs: argv[1], the window id in decimal or 0x hex, as `xdotool search` prints it; DISPLAY from the environment.
Outputs: exit code 0 when the message was sent, 1 for bad input or a refused send, 2 when no display opens.

Security: test-only code; it is never built into the app.
 - Only libX11 is loaded, by its fixed soname, through ctypes; nothing is downloaded or compiled.
 - The window id is parsed as an integer and checked against the 29-bit X resource id range before it reaches
   Xlib (CWE-20), so no other input crosses into C code.

Dependencies: Python 3 standard library (ctypes) and libX11.so.6, both present wherever Xvfb runs. Run it with
`python3 -I` so nothing from the current folder or the environment is imported.
"""

import ctypes
import sys

CLIENT_MESSAGE = 33  # X.h: ClientMessage
NO_EVENT_MASK = 0  # X.h: NoEventMask, so the event goes to the window's owner only
CURRENT_TIME = 0  # X.h: CurrentTime
MAX_XID = (1 << 29) - 1  # X resource ids are 29 bits wide


class XClientMessageEvent(ctypes.Structure):
    """Xlib's XClientMessageEvent (Xlib.h), with the 32-bit data form."""

    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("message_type", ctypes.c_ulong),
        ("format", ctypes.c_int),
        ("data", ctypes.c_long * 5),
    ]


class XEvent(ctypes.Union):
    """Xlib's XEvent union: 24 longs, of which only the client-message member is used."""

    _fields_ = [("xclient", XClientMessageEvent), ("pad", ctypes.c_long * 24)]


def parse_window_id(text):
    """Returns the window id in `text`, or None when it is not a plausible X resource id.

    @param text: decimal ("41943041") or hex ("0x2800001") digits only.
    """
    try:
        value = int(text, 0)
    except ValueError:
        return None
    # SECURITY: only a positive id inside the X resource id range reaches Xlib (CWE-20).
    return value if 0 < value <= MAX_XID else None


def main(argv):
    """Sends WM_DELETE_WINDOW to the window named on the command line. @returns the exit code."""
    if len(argv) != 2:
        print("usage: python3 -I x11_close.py <window id>", file=sys.stderr)
        return 1
    window = parse_window_id(argv[1])
    if window is None:
        print("x11_close: not an X window id", file=sys.stderr)
        return 1

    x11 = ctypes.CDLL("libX11.so.6")
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XInternAtom.restype = ctypes.c_ulong
    x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x11.XSendEvent.restype = ctypes.c_int
    x11.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.POINTER(XEvent)]
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

    display = x11.XOpenDisplay(None)
    if not display:
        print("x11_close: cannot open the X display", file=sys.stderr)
        return 2
    try:
        event = XEvent()
        event.xclient.type = CLIENT_MESSAGE
        event.xclient.window = window
        event.xclient.message_type = x11.XInternAtom(display, b"WM_PROTOCOLS", 0)
        event.xclient.format = 32
        event.xclient.data[0] = x11.XInternAtom(display, b"WM_DELETE_WINDOW", 0)
        event.xclient.data[1] = CURRENT_TIME
        sent = x11.XSendEvent(display, window, 0, NO_EVENT_MASK, ctypes.byref(event))
        x11.XFlush(display)
        return 0 if sent else 1
    finally:
        x11.XCloseDisplay(display)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
