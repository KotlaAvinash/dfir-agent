from __future__ import annotations

from dfir.intake.hashing import hash_files
from dfir.intake.manifest import EvidenceItem
from dfir.pipeline.base import StepContext, StepOutput, register


@register
class HashStep:
    name = "hash"

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        sha256, md5 = hash_files([item.path, *item.segments])
        return StepOutput(
            status="done",
            rows_file=None,
            artifacts={"sha256": sha256, "md5": md5},
            tool="dfir-hash",
            tool_version="1",
            command=["dfir-hash", "sha256+md5", str(item.path), *(str(s) for s in item.segments)],
        )
