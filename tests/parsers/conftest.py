import pytest


@pytest.fixture
def known_dissect_names():
    """Function returning every plugin function name the installed dissect.target knows
    (namespace.export), plus the exports of the given OS plugin classes (e.g. ``users``)."""
    def resolve(*os_plugin_classes) -> set[str]:
        from dissect.target import plugin
        known = set()
        for d in plugin.plugins():
            for e in d.exports:
                known.add(f"{d.namespace}.{e}" if d.namespace else e)
        for cls in os_plugin_classes:
            known.update(cls.__exports__)
        return known
    return resolve
