# LeakGuard

A small secret scanner in pure Python (3.8+), with no packages to install.
It helps catch credentials before they reach a public repository.

## How it works
- Regex rules for AWS, GitHub, Stripe and Google keys, private keys, database URLs and hardcoded passwords.
- A Shannon entropy check (20+ characters, mixed case and digits, score 3.8 or higher).
- A check for `.env` files that Git does not ignore.

## Usage
    python leakguard.py --path ./my-project --output report.json

Exit code is 1 if anything is found, 0 otherwise.

## Try it
    python make_test_data.py
    python leakguard.py --path testdata

## Limitations
- Scans current files only, not Git history.
- Skips binary files and files over 1 MB.
- Expect some false positives and missed secrets.
- A learning project. For production use, see Gitleaks or TruffleHog.

If a real secret was ever pushed, revoke it. Deleting the line is not enough.
