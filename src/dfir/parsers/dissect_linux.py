"""Linux/unix evidence via dissect.target: the same record-plugin step as dissect_windows, with
the plugin groups of ``linux_plugin_groups`` and the unix OS flavours Dissect reports."""
from __future__ import annotations

from dfir.intake.manifest import LINUX_OSES
from dfir.parsers.dissect_windows import DissectWindows
from dfir.pipeline.base import register


@register
class DissectLinux(DissectWindows):
    """Record plugins of one group (``ctx.params["plugins"]``) of a Linux/unix image -> event rows."""

    name = "dissect_linux"
    groups_setting = "linux_plugin_groups"
    os_accept = LINUX_OSES
    os_what = "linux/unix"
    ez_handover = False  # the EZ tools parse Windows artifacts only (e.g. Linux `services` stays here)
