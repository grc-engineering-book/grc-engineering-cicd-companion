# Project 6: End-to-end GRC pipeline

`run_demo.py` runs Projects 1 to 5 and Chapters 20 and 21 together,
offline, against a moto AWS account and the book's fixtures, and writes
every output to one folder. `.github/workflows/README.md` gives the
production schedule.

Walkthrough: Chapter 31.

    pip install -r ../../requirements.txt
    python run_demo.py out
    python -m pytest -q tests
