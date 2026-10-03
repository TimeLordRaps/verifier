"""Shared pytest fixtures for the Verifier test suite."""

from __future__ import annotations

from collections.abc import Iterator
import sys

import pytest

# Registries that tests change through ``monkeypatch.delitem``. pytest undoes a
# deletion by assigning the key back, which restores the entry but appends it,
# so every later test, and any comparison with a freshly imported interpreter
# such as an installed wheel, would see a different iteration order.
_ORDERED_REGISTRIES = (
    ("verifier.domains.contracts.current_object_routes", "_ROUTES"),
    ("verifier.domains.inventory", "MECHANIZED_12_POINT_BINDINGS"),
)


@pytest.fixture(autouse=True)
def _restore_registry_iteration_order() -> Iterator[None]:
    """Put a registry back in its original order when only the order changed."""
    snapshots = []
    for module_name, attribute in _ORDERED_REGISTRIES:
        registry = getattr(sys.modules.get(module_name), attribute, None)
        if isinstance(registry, dict):
            snapshots.append((registry, list(registry.items())))
    yield
    for registry, items in snapshots:
        # Contents that differ are a leaked mutation, not an ordering artifact:
        # leave those visible instead of repairing them here.
        if list(registry.items()) != items and dict(registry) == dict(items):
            registry.clear()
            registry.update(items)
