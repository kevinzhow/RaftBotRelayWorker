"""Make the forwarder modules importable as top-level modules (they run as plain scripts)."""

import sys
from pathlib import Path

FORWARDER_DIR = Path(__file__).resolve().parent.parent
if str(FORWARDER_DIR) not in sys.path:
    sys.path.insert(0, str(FORWARDER_DIR))
