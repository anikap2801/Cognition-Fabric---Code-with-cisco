"""pytest configuration: ensure the repo root is on sys.path so that
both ``csp.*`` and ``fabric.*`` can be imported as top-level packages,
and that the internal ``csp_pb2`` fallback import in protocol.py works.

This file is auto-loaded by pytest before any test collection.
"""
import os
import sys

# The repo root (parent of this conftest.py's directory) must be the FIRST
# entry on sys.path so that ``import csp.protocol`` resolves correctly.
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
