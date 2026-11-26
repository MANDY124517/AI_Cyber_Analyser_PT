"""Basic CI smoke tests verifying package imports and core invariants."""

import importlib

import ai_advisory
import models
from ai_advisory.models import Priority
from ai_advisory.next_check import suggest_next_checks


def test_package_imports_and_smoke_assertion() -> None:
    """Verify primary packages import cleanly and basic enum/suggester invariants hold."""
    for module_name in (
        "ai_advisory",
        "models",
        "pipeline.runner",
        "pipeline.ai_engine",
        "schema.normalizer",
        "grounding.evaluator",
        "api.server",
    ):
        mod = importlib.import_module(module_name)
        assert mod is not None

    assert models.Priority is Priority
    assert Priority.P0 < Priority.P1 < Priority.P2 < Priority.P3
    assert callable(suggest_next_checks)
    assert ai_advisory.__name__ == "ai_advisory"
