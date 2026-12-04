# Project 4: POA&M manager

Builds a plan of action and milestones from Chapter 20 remediation
items and Project 2 assessment findings. Assigns permanent POA&M IDs,
keeps closed items, records every change to a scheduled completion
date, merges people-maintained fields from `state.yaml`, and writes a
CSV modeled on the FedRAMP POA&M template plus an OSCAL 1.2.3 POA&M
validated against NIST's schema.

Walkthrough: Chapter 29.

    pip install PyYAML jsonschema regex pytest
    python -m pytest -q tests
    python -m poam.cli --items fixtures/items.json \
        --assessment fixtures/assessment-results.json \
        --rules rules.yaml --state state.yaml --out out \
        --system-id northgate-claims --as-of 2026-12-10
