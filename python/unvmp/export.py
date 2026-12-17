"""Ghidra and IDA annotation scripts. Values are embedded with json.dumps, so
expressions can never break out of the generated script's string literals."""
from __future__ import annotations

import json


def _comment(start: int, verdict: str, exprs: dict) -> str:
    lines = [f"DEVIRT ({verdict}) vm-enter {start:#x}"]
    lines += [f"{k} = {v}" for k, v in exprs.items()]
    return "\n".join(lines)


def ghidra_script(start: int, verdict: str, exprs: dict) -> str:
    text = _comment(start, verdict, {k: str(v)[:400] for k, v in exprs.items()})
    return (
        "# Ghidra (Python): annotate a devirtualized vm-enter. Run from the Script Manager.\n"
        f"start = toAddr({start:#x})\n"
        f"setPreComment(start, {json.dumps(text)})\n"
        "print('annotated vm-enter at %s' % start)\n"
    )


def ida_script(start: int, verdict: str, exprs: dict) -> str:
    text = _comment(start, verdict, {k: str(v)[:400] for k, v in exprs.items()})
    return (
        "# IDAPython: annotate a devirtualized vm-enter (File > Script file).\n"
        "import idc\n"
        f"start = {start:#x}\n"
        f"idc.set_cmt(start, {json.dumps(text)}, 1)\n"
        "print('annotated vm-enter at %#x' % start)\n"
        "# To read the lifted code in place, assemble the emitted .s and patch it\n"
        "# over the stub with ida_bytes.patch_bytes(start, <bytes>).\n"
    )
