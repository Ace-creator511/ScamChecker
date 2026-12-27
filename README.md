# ScamChecker

ScamChecker is a rule-based command-line tool that looks for scam warning signs in pasted text. This local release uses Python 3 and its standard library.

## Quick start

Open Terminal in this folder and run:

```sh
python3 scam_checker.py
```

Paste the message, then press Control–D on a blank line to see the verdict. The verdict describes warning signs in the text. Coverage depends on the wording and details provided. A result with no warning does not establish that a message is legitimate. Use an independently verified contact or website to confirm a request.

For a QR destination check, supply the decoded URL and the expected website as text. ScamChecker compares those destinations without opening them.

```text
Scan to pay for parking.
QR destination: https://pay.example.invalid/pay
Expected website: https://parking.example.invalid
```

This example should report a QR destination mismatch.

## Regression suite

From this folder, run:

```sh
python3 -m unittest discover -s tests -v
```

This email-header preview has 642 tests. Keep `testcases/` alongside `tests/` and `scam_checker.py`. The suite compares 13 original fixtures in `testcases/` with their catalogue entries. See [the test README](tests/README.md) for details about the original 54-case catalogue.

## Check email headers

Run `python3 scam_checker.py --email-headers`, paste the original message
headers, then press Control–D. This mode compares the addresses declared in
`From` and `Reply-To`. It reports domains without repeating full addresses.
It also checks the bounce domain listed in `Return-Path`, separately from the
reply destination. Mailing services can use another domain for either role. A
blank bounce address (`<>`) lists no domain. The checker does not verify
authentication results or decide whether the email is safe.
