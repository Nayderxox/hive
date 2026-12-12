#!/usr/bin/env python3
"""Thin CLI launcher shim for OnePC (equivalent to `python3 -m onepc`)."""

from __future__ import annotations

import sys

from onepc.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
