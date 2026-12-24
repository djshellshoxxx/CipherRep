"""Candidate framings of a context label and a payload, for the dCBOR experiment.

Experimental and unqualified. None of these is chosen: domain separation and the
wire bytes are open (D3, D4). The mode is always a caller argument.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import dcbor  # noqa: E402

SEPARATED_MODES = ("exp-len-u16be", "exp-nul", "exp-cbor-seq")
MODES = (*SEPARATED_MODES, "exp-raw-concat")


def frame(mode, context, payload):
    """Return the preimage bytes. Raises ValueError for a context the mode cannot carry."""
    if mode == "exp-len-u16be":
        if len(context) > 0xFFFF:
            raise ValueError("context is longer than 65535 bytes")
        return len(context).to_bytes(2, "big") + context + payload
    if mode == "exp-nul":
        if b"\x00" in context:
            raise ValueError("context contains a zero byte")
        return context + b"\x00" + payload
    if mode == "exp-cbor-seq":
        # A CBOR sequence (RFC 8742): the context as a text item, then the payload item.
        limits = dcbor.Limits(max_input_len=dcbor.LIMIT_CEILING, max_depth=0, max_items=0,
                              max_string_len=dcbor.LIMIT_CEILING)
        return dcbor.encode(context.decode("utf-8"), limits) + payload
    if mode == "exp-raw-concat":  # control: has collisions, kept to show them
        return context + payload
    raise ValueError(f"unknown framing mode {mode!r}")
