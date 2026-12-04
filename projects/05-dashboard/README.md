# Project 5: GRC dashboard

A Streamlit dashboard over the outputs of Projects 1 to 4 and
Chapters 20 and 21: control check results by family, overdue and aging
remediation items, POA&M ownership, collector health, the latest gate
decision, and when each input was produced.

Walkthrough: Chapter 30.

    pip install -r requirements.txt
    python -m pytest -q tests
    streamlit run dashboard/app.py -- --data data --as-of 2026-12-10

`data/` holds sample outputs from the other projects. All computation
is in `dashboard/data.py` and is tested without Streamlit.

Do not publish this dashboard on a public host. It shows weaknesses.
