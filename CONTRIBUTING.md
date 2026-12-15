# Contributing

- Keep it stdlib-only and single-file (`muse_doctor.py`).
- Every new rule needs a test in `tests/test_muse_doctor.py` and a fix suggestion.
- Reports must never print a full secret — masked form only, with a test proving it.
- Run before submitting: `python3 -m unittest discover -s tests -v`
  and `python3 muse_doctor.py . --fail-on error`.
