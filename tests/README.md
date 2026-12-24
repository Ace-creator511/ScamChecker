# Scam Checker regression suite

This suite exercises the active `../scam_checker.py` command-line program using Python's built-in `unittest`. It uses no third-party packages, network access, links, contacts, or Telegram settings.

## Run

From the project folder, with `testcases/` alongside `tests/`:

```text
python3 -m unittest discover -s tests -v
```

The test harness passes each message as subprocess standard input. It does not place message text in a shell command. The checker’s stderr prompt is captured; only its stdout verdict is tested.

## Case inventory and provenance

`regression_cases.json` is the original 54-case catalogue within the full regression suite. Every record has a unique test ID, category, exact input, expected verdict category/prefix, required evidence, prohibited unsupported claims, and source.

- **50 previously tested cases:** 13 inputs copied from the existing `testcases/*.txt` fixtures and checked against those files by a provenance test; plus 37 exact historical inputs recovered from earlier approved test prompts and, where available, their recorded test invocations.
- **4 supplemental cases:** new boundary tests labeled `supplemental`; they are not represented as historical cases and are excluded from the historical total.
- **54 total case verdict checks**, plus two suite-integrity tests (unique IDs/provenance counts and saved-fixture input matching).

The historical references identify the original test prompt and case number. The Telegram log is an aggregate test-history record, not a source for invented input text or detailed expected outputs. Expected verdict prefixes and constraints come from the original approved expectations, not from a fresh run of the active checker.

## Assertions

Each case verifies the checker exits successfully, returns a verdict in the expected category, includes important case-specific evidence, and omits any prohibited unsupported claim. Negative cases explicitly expect a no-flag or unverified category. In particular, cases guard against inventing callback payment demands, treating priced shipping options as an explicit payment request, inferring a romantic relationship, or treating isolated investment terminology as a scam.

These are regression checks for the current rule-based script, not proof that a message is safe, the sender is verified, or the checker catches every scam. A future behavior change may require review of an expectation against its recorded approval—not automatic acceptance of the new output.
