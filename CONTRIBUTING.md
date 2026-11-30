# Contributing to Vantage

Thanks for your interest. Vantage is deliberately small, offline, and
dependency-free; contributions should keep it that way.

## Ground rules

- **Standard library only.** The tool must run on any Python 3.9+ with no
  `pip install`. New runtime dependencies are not accepted. (`pytest` is a
  test-only dependency.)
- **Read-only and offline.** Detectors parse files that were already
  collected. Nothing in this repo should ever touch a live target.
- **Derive findings from the data, never guess.** A field that is missing or
  `None` is "unknown", never a positive. Every finding must be traceable to a
  field present in the source.

## Development

```bash
git clone https://github.com/cybercom0101/vantage
cd vantage
pip install pytest
python -m pytest -q
```

Run it against the bundled sample data:

```bash
python -m vantage report --bloodhound samples/bloodhound \
  --certipy samples/certipy.json --netexec samples/netexec.log \
  --policy samples/netaccounts.txt --engagement "dev" -o out.html
```

## Adding a detector

1. Add parsing to the relevant adapter in `vantage/adapters/` only if the
   field isn't already on the normalized schema (`vantage/schema.py`).
2. Add a `detect_*` function in `vantage/findings.py` and register it in
   `ALL_DETECTORS`.
3. Add a regression test in `tests/test_pipeline.py` that proves it fires on a
   true positive **and** stays silent on the obvious false positive.
4. Run `python -m pytest -q` — all tests must pass.

## Pull requests

Keep PRs focused. Describe what the detector finds, the attack it maps to, and
the data it keys on. CI (tests on Python 3.9–3.12 plus a CLI smoke test) must
be green before merge.
