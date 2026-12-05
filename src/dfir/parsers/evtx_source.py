"""``evtx_source`` step: tell Hayabusa where a loose-EVTX log source lives.

Loose EVTX are already on disk, so nothing is copied: Hayabusa scans the source's own group
folder (``evtx_dir``), or the file itself for a single-file source (``evtx_file``). The folder
covers every member (if a member lies outside the group folder, the members' common folder is
scanned). Hayabusa scans folders recursively, so ``include`` lists the members (duplicates left
out): Hayabusa keeps only detections whose EVTX file is one of them.
"""
from __future__ import annotations

import os
from pathlib import Path

from dfir.intake.manifest import EvidenceItem
from dfir.pathsafe import fs_key
from dfir.pipeline.base import StepContext, StepOutput, register


def _under(p: str, root: str) -> bool:
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


@register
class EvtxSource:
    name = "evtx_source"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        target = Path(item.path)
        cmd = ["dfir-evtx-source", str(target)]
        dups = {fs_key(p) for a in ctx.dep_artifacts.values() if isinstance(a, dict)
                for p in (a.get("duplicates") or {})}
        members = [m for m in item.members or [target] if fs_key(m) not in dups]
        include = sorted({fs_key(m) for m in members})
        if len(members) == 1 and target.is_file() and fs_key(target) == fs_key(members[0]):
            return StepOutput("done", None, {"evtx_file": str(target), "include": include},
                              tool="dfir", tool_version="1", command=cmd)
        notes: list[str] = []
        folder = str(target)
        if not target.is_dir() or not all(_under(k, fs_key(target)) for k in include):
            try:  # members outside the group folder: scan the folder that holds them all
                folder = os.path.commonpath([os.path.dirname(str(m)) for m in members])
            except ValueError:  # different drives: one Hayabusa run cannot cover them
                notes.append("members are on different drives: only the group folder is scanned")
            else:
                notes.append(f"members lie outside {target}: scanning {folder}")
        if not Path(folder).is_dir():
            return StepOutput("failed", notes=[f"log source folder not found: {folder}"],
                              tool="dfir", tool_version="1", command=cmd)
        return StepOutput("done", None, {"evtx_dir": folder, "include": include}, notes,
                          tool="dfir", tool_version="1", command=cmd)
