#!/usr/bin/env python3
"""Zero-install launcher for Network Traffic Reader.

Run directly without installing:
    python netreader.py read samples/demo_traffic.pcap --summary
    python netreader.py monitor
    python netreader.py web
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from netreader.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
