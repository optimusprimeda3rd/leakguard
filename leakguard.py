
import argparse, json, math, os, re, subprocess, sys
from collections import Counter

RULES = [
    ("AWS access key ID", "CRITICAL", r"\b(AKIA[0-9A-Z]{16})\b"),
    ("Private key", "CRITICAL", r"(-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA) )?PRIVATE KEY-----)"),
    ("GitHub token", "CRITICAL", r"\b(ghp_[A-Za-z0-9]{36})\b"),
    ("Stripe live key", "CRITICAL", r"\b(sk_live_[0-9A-Za-z]{24,})"),
    ("Google API key", "CRITICAL", r"\b(AIza[0-9A-Za-z_\-]{35})"),
    ("Database URL with password", "CRITICAL", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@]*:([^\s@/]+)@"),
    ("Hardcoded secret", "HIGH", r"(?i)(?:api_?key|secret|token|passw(?:or)?d)[\w\-]*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-!@#$%^&*+/=]{8,})(?=[\"'\s,;]|$)"),
]
RULES = [(n, s, re.compile(p)) for n, s, p in RULES]
CANDIDATE = re.compile(r"[A-Za-z0-9+/_\-=]{20,}")
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000


def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())


def redact(s):
    return s[:4] + "*" * 8 + s[-4:] if len(s) >= 16 else "*" * 8


def scan_line(line):
    found, spans = [], []
    for name, severity, rx in RULES:
        for m in rx.finditer(line):
            a, b = m.span(1)
            if any(a < y and x < b for x, y in spans):
                continue
            spans.append((a, b))
            found.append((name, severity, m.group(1)))
    for m in CANDIDATE.finditer(line):
        a, b = m.span()
        s = m.group()
        if any(a < y and x < b for x, y in spans):
            continue
        mixed = all(re.search(p, s) for p in ("[a-z]", "[A-Z]", "[0-9]"))
        if mixed and entropy(s) >= 3.8:
            found.append(("High-entropy string", "WARNING", s))
    return found


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            yield os.path.join(folder, f)


def scan(root, skip=None):
    results = []
    for path in iter_files(root):
        if skip and os.path.abspath(path) == skip:
            continue
        try:
            if os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if b"\0" in data:
            continue
        for number, line in enumerate(data.decode("utf-8", "ignore").splitlines(), 1):
            for name, severity, secret in scan_line(line):
                results.append({"file": path, "line": number, "severity": severity,
                                "type": name, "snippet": redact(secret)})
    return results


def env_warnings(root):
    """Warn about .env files that Git would not ignore."""
    warnings = []
    for path in iter_files(root):
        name = os.path.basename(path)
        if name != ".env" and not name.startswith(".env."):
            continue
        if name.endswith((".example", ".sample")):
            continue
        try:
            code = subprocess.run(
                ["git", "-C", os.path.dirname(os.path.abspath(path)), "check-ignore", "-q", name],
                capture_output=True).returncode
        except FileNotFoundError:
            code = None
        if code != 0:
            warnings.append(f"{path} is not confirmed as ignored by Git")
    return warnings


def main():
    ap = argparse.ArgumentParser(description="Scan files for leaked secrets.")
    ap.add_argument("--path", default=".", help="folder or file to scan")
    ap.add_argument("--output", help="write a JSON report here")
    args = ap.parse_args()
    if not os.path.exists(args.path):
        ap.error(f"path not found: {args.path}")

    out = os.path.abspath(args.output) if args.output else None
    findings = scan(args.path, skip=out)
    warnings = env_warnings(args.path)
    for f in findings:
        print(f"[{f['severity']}] {f['file']}:{f['line']}  {f['type']}  {f['snippet']}")
    for w in warnings:
        print(f"[WARNING] {w}")
    print(f"\n{len(findings)} finding(s), {len(warnings)} .env warning(s)")
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({"findings": findings, "env_warnings": warnings}, fh, indent=2)
    return 1 if findings or warnings else 0


if __name__ == "__main__":
    sys.exit(main())
