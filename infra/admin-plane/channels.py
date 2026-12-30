"""Reads the table of the ports in docs/channels.md: what the checks expect is what the guide says."""

import pathlib
import re

GUIDE = pathlib.Path(__file__).resolve().parents[2] / "docs/channels.md"


def ports():
    """By port: who listens, who connects, the address and the protection."""
    found = {}
    for line in GUIDE.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if line.startswith("|") and re.fullmatch(r"\d+", cells[0]):
            if int(cells[0]) in found:
                raise ValueError(f"{GUIDE.name}: port {cells[0]} is there twice")
            found[int(cells[0])] = {"who": cells[1], "from": cells[2], "address": cells[3], "protection": cells[4]}
    if not found:
        raise ValueError(f"{GUIDE.name}: no table of the ports")
    return found
