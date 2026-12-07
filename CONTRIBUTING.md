# Contributing

Thanks for your interest! Each module lives in its own file under `src/osintscope/` (recon, mailsec, metadata, typo); tests use an in-memory fake DNS resolver, so they run offline.

1. Fork the repo and create a branch: `git checkout -b my-feature`
2. Install for development: `pip install -e ".[dev]"`
3. Add tests for your change in `tests/`
4. Run `pytest` and make sure everything passes
5. Open a pull request describing what you changed and why

Good first issues are labelled `good first issue`. The roadmap in the README lists bigger ideas.

Please don't include real documents or reports about organisations you are not allowed to share — build
test fixtures in code, like the existing tests do.
