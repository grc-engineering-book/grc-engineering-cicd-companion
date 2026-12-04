"""Validate OSCAL JSON against NIST's published JSON schema.

NIST's OSCAL schemas use Unicode property escapes such as \\p{L}, which
Python's built-in `re` module does not support. This module swaps in the
third-party `regex` module for the schema's `pattern` keyword.
"""
import json
import pathlib
import sys

import regex
from jsonschema import Draft7Validator, ValidationError, validators


def _pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string") and not regex.search(pattern, instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


OscalValidator = validators.extend(Draft7Validator, {"pattern": _pattern})


def errors(schema_path, document):
    schema = json.loads(pathlib.Path(schema_path).read_text())
    return sorted(OscalValidator(schema).iter_errors(document), key=str)


if __name__ == "__main__":
    doc = json.loads(pathlib.Path(sys.argv[2]).read_text())
    errs = errors(sys.argv[1], doc)
    for e in errs:
        print(f"{'/'.join(map(str, e.absolute_path))}: {e.message}")
    print(f"{len(errs)} error(s)")
    sys.exit(1 if errs else 0)
