# Project 3: Compliance gate

A deployment gate that applies risk tiers by data classification,
honors only valid, unexpired exception records, refuses exceptions for
categories that can never be waived, and writes a decision record with
hashes of every input. Ships as a reusable workflow.

Walkthrough: Chapter 28.

    pip install PyYAML jsonschema pytest
    python -m pytest -q tests
    python -m gatekit.decide --policy tiers.yaml \
        --system examples/.grc/system.yaml --results fixtures/dirty \
        --exceptions exceptions --out decision.json --as-of 2026-11-25
