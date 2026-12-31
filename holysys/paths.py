"""Shared locations and settings."""
import os, sys

NOWIN = 0x08000000  # start helper programs without a console window


def base(*parts):
    """Bundled files, also inside the finished EXE."""
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), *parts)


def data(*parts):
    """Own folder in the user profile."""
    return os.path.join(os.environ.get("LOCALAPPDATA", "."), "Holy.sys", *parts)
