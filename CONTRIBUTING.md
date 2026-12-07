# Contributing

Thanks for taking the time. This project values small, well-argued changes over
large speculative ones, and correctness over features.

## Setup

```bash
git clone https://github.com/noahv10fox-byte/attack-path-finder.git
cd attack-path-finder
python -m pip install -e ".[dev]"
python -m pytest
ruff check .
```

No runtime dependency is permitted. The package must stay importable on a
pristine Python 3.9 with only the standard library.

## Rules of the model

These are not style preferences; a change that breaks them will be declined:

1. **Reachability is feed-driven.** Never infer that an account can reach a host
   because of its type, its group, or a global rule. A missing edge means a
   missing export, and the tool says so.
2. **No blanket assumptions about privilege.** A local administrator of a host
   inherits that host's shares; a plain user does not.
3. **One scoring override point.** `ScoringProfile.score_account` and
   `score_host` are the extension surface. Do not add special cases to findings
   that re-derive scores.
4. **Determinism.** Every list in every output has a documented sort order. Two
   runs over the same input must be byte-identical.
5. **Bounded work.** Any new traversal needs a budget, and truncation must be
   reported rather than hidden.
6. **No network, no shell, no `eval`.** The tool parses data and computes.

## Adding a finding category

1. Add the category to `CATEGORIES` and `CATEGORY_CODES` in `models.py`.
2. Write one builder in `findings.py` that returns `list[Finding]`, with a stable
   target, a score, reasons, and at least one control from `CONTROLS`.
3. Register it in `build_findings`.
4. Add the category to the renderers' section lists in `report.py`.
5. Cover it in `tests/test_findings.py`, including an empty and a populated case.

## Tests

* Every behaviour change needs a test that fails without it.
* Feeds in tests are built inline so the assertion states the posture fact.
* No test may touch the network or depend on a real environment.
* `python -m pytest` must pass on Python 3.9 and 3.13.

## Commits and pull requests

* One concern per commit; explain *why* in the message, not just what.
* Include the output of `python -m pytest` and `ruff check .` in the pull request
  description if CI cannot run.
* Do not commit a real posture feed, a generated report, or anything from a
  customer environment.

## Reporting a wrong result

If a finding looks wrong, the most useful report is the smallest feed that
reproduces it, the expected result, and what the tool said. Please do not paste a
real export — reduce it to fictional ids first.
