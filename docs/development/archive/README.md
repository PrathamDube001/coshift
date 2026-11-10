# Historical Development Archive

This archive preserves development utilities, fixtures, and torture-test corpus
files that were previously stored in the repository root. They are not
maintained automated tests and are not collected by `pytest`.

Some files intentionally contain invalid, undefined, or unsafe-looking Python
patterns because they were used as analysis inputs or manual audit probes. Do not
assume they are executable examples. Several scripts predate the current writer
and CLI interfaces and may require adaptation before manual use.

Contents:

- `manual-tests/` - historical manual audit scripts, fixtures, and torture
  corpus files.
- `maintenance-scripts/` - one-off repository inspection helpers.

Maintained tests live only under `tests/`.
