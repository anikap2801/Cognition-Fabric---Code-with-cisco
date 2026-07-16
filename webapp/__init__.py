"""Cognition Fabric live web frontend (presentation layer only).

A dependency-free, offline-capable web UI over the existing engine. Run with::

    python -m webapp            # serves on http://127.0.0.1:8000 and opens a browser

The package never modifies the engine; it only consumes the public APIs of
``fabric`` and ``csp`` via :class:`webapp.session.DemoSession`.
"""

from .session import DemoSession

__all__ = ["DemoSession"]
