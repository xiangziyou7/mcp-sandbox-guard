# Changelog

## v1.2.0

- Added `sanitize_tool_output` and `msg sanitize-output` for Unicode control removal, role delimiter handling, directive detection, UTF-8 byte limits and deterministic quarantine receipts.
- Added `evaluate_egress_url` and `msg check-egress` for offline destination policy checks, domain boundaries and caller-supplied IP addresses.
- Added the `sanitization_report` and `egress_decision` Draft 2020-12 schemas. Select `--artifact-version 1.2.0` for the twelve-artifact bundle. Existing version selectors and export defaults retain their previous inventories.
- Extended the benchmark and offline HTML scorecard to fourteen scenarios and 96 checks. Run `python benchmarks/run_suite.py --check` from the checkout.
