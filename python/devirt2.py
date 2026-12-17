#!/usr/bin/env python3
"""Deprecated alias of devirt.py, kept so old command lines still work."""
import os
import runpy
import sys

runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "devirt.py"), run_name="__main__")
