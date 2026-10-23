"""UI package for Argus containing terminal interface and web dashboard."""

from ui.terminal import TerminalUI
from ui.web import create_app

__all__ = ["TerminalUI", "create_app"]
