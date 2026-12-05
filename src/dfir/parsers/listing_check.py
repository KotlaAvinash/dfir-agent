"""Compare the files extracted from an image with the image's FTK file listing.

Runs after the extraction steps (any status) whenever the image has an attached listing; the runner
redoes it when the listing or the extraction index changes. A mismatch makes the step ``partial``
(a limitation of the report)."""
from __future__ import annotations

from dfir.case import Case
from dfir.intake.acquisition import compare_listing
from dfir.intake.manifest import EvidenceItem
from dfir.pipeline.base import StepContext, StepOutput, register


@register
class ListingCheck:
    name = "listing_check"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        res = compare_listing(Case(ctx.case_dir), item)
        return StepOutput(
            "partial" if res.mismatches else "done",
            artifacts={"compared": res.compared, "mismatches": res.mismatches,
                       "not_extracted": res.not_extracted, "details": res.details[:20]},
            notes=list(res.notes), tool="dfir-listing-check", tool_version="1",
            command=["dfir-listing-check", str(item.acquisition_listing)])
