"""
banking-data-privacy-toolkit
Mask sensitive banking / customer data before it is shared.

Author : Muhammad Arsalan Khan — Branch Service Officer at UBL, IT Graduate
Purpose: Learning project. Demonstrates how sensitive data (CNIC, phone,
         email, account number, IBAN) can be masked or hashed before a
         file is shared with analysts or sent to the wrong inbox.

SAFETY:
- Always test with FAKE / sample data first.
- Never use real customer data to test a learning project.
- `--mode hash` uses a salt. In real life the salt is a secret kept by
  the data owner — the default salt here is only for demonstration.
- This is a learning tool, not a certified compliance product.
"""

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path


# ---------------------------------------------------------------------------
# Masking helpers
# ---------------------------------------------------------------------------

def mask_preserving_format(value, keep_last=4):
    """Replace all alphanumeric characters except the last `keep_last`
    with '*', preserving dashes/spaces. Example:
    35202-1234567-1 -> *****-***567-1  (approx. last 4 digits kept)
    """
    chars = list(value)
    remaining_keep = keep_last
    for i in range(len(chars) - 1, -1, -1):
        if chars[i].isalnum():
            if remaining_keep > 0:
                remaining_keep -= 1
            else:
                chars[i] = "*"
    return "".join(chars)


def mask_email(value):
    """ahmed.khan@example.com -> a***@example.com (domain kept for analysis)"""
    local, sep, domain = value.partition("@")
    if not sep or not local:
        return "***@***"
    first = local[0]
    return f"{first}***@{domain}"


def hash_value(value, salt):
    """Deterministic salted hash. Same input + same salt = same output,
    so analysts can still join records without seeing the real value."""
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()
    return f"hash:{digest[:16]}"


# ---------------------------------------------------------------------------
# Patterns (order matters: specific patterns first, generic numbers last)
# ---------------------------------------------------------------------------

PATTERNS = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("iban_pk", re.compile(r"\bPK\d{2}(?:[A-Z]{4})\d{4}(?:\d{4}){3}\b")),
    ("cnic_dashed", re.compile(r"\b\d{5}-\d{7}-\d{1}\b")),
    ("card_number", re.compile(r"\b\d{4}(?:[- ]\d{4}){3}\b")),
    ("phone_pk", re.compile(r"(?<!\d)(?:\+92[- ]?|92[- ]?|0)3\d{2}[- ]?\d{7}(?!\d)")),
    ("cnic_13_digit", re.compile(r"\b\d{13}\b")),
    ("account_or_long_number", re.compile(r"\b\d{10,16}\b")),
]


def mask_text(text, mode="mask", show_last=4, salt="demo-salt-change-me"):
    """Mask every sensitive pattern in a string.
    Returns (masked_text, Counter of hits per type)."""
    counts = Counter()
    result = text or ""

    for name, pattern in PATTERNS:
        def repl(match, name=name):
            value = match.group(0)
            counts[name] += 1
            if mode == "hash":
                return hash_value(value, salt)
            if name == "email":
                return mask_email(value)
            return mask_preserving_format(value, keep_last=show_last)

        result = pattern.sub(repl, result)

    return result, counts


# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------

def mask_csv_file(input_path, output_path, mode, show_last, salt):
    counts = Counter()
    with open(input_path, newline="", encoding="utf-8") as fin:
        reader = csv.reader(fin)
        rows = list(reader)

    with open(output_path, "w", newline="", encoding="utf-8") as fout:
        writer = csv.writer(fout, lineterminator="\n")
        for row in rows:
            new_row = []
            for cell in row:
                masked, cell_counts = mask_text(cell, mode, show_last, salt)
                counts.update(cell_counts)
                new_row.append(masked)
            writer.writerow(new_row)
    return counts


def mask_text_file(input_path, output_path, mode, show_last, salt):
    counts = Counter()
    with open(input_path, encoding="utf-8") as fin:
        lines = fin.readlines()

    with open(output_path, "w", encoding="utf-8") as fout:
        for line in lines:
            masked, line_counts = mask_text(line.rstrip("\n"), mode, show_last, salt)
            counts.update(line_counts)
            fout.write(masked + "\n")
    return counts


def print_report(counts, mode):
    """Print a summary. IMPORTANT: this report never prints original values."""
    total = sum(counts.values())
    print("\n--- Masking Report (original values are NOT shown) ---")
    print(f"Mode used        : {mode}")
    print(f"Total values masked: {total}")
    if counts:
        print("By type:")
        for kind, n in sorted(counts.items()):
            print(f"  - {kind:<24} {n}")
    else:
        print("No sensitive patterns were found.")
    print("-------------------------------------------------------")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Mask CNIC, phone, email, account number, IBAN and card "
                    "numbers in a CSV / text file before sharing it."
    )
    parser.add_argument("input", nargs="?", help="Input CSV or text file")
    parser.add_argument("-o", "--output", help="Output file (required for files)")
    parser.add_argument("--text", help="Mask a single piece of text (demo mode)")
    parser.add_argument("--mode", choices=["mask", "hash"], default="mask",
                        help="mask = hide with *, hash = salted SHA-256 (default: mask)")
    parser.add_argument("--show-last", type=int, default=4,
                        help="Digits to keep visible in mask mode (default: 4)")
    parser.add_argument("--salt", default="demo-salt-change-me",
                        help="Salt for hash mode (demo default — change in real use)")
    args = parser.parse_args(argv)

    # Demo mode: --text
    if args.text:
        masked, counts = mask_text(args.text, args.mode, args.show_last, args.salt)
        print("ORIGINAL (demo only — use fake data):", args.text)
        print("MASKED                              :", masked)
        print_report(counts, args.mode)
        return 0

    if not args.input:
        parser.print_help()
        return 2

    if not args.output:
        parser.error("For files, please give --output. Example: --output masked.csv")

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 1
    if input_path.resolve() == output_path.resolve():
        print("Error: output file must be different from input file. "
              "This protects your original file from being overwritten.", file=sys.stderr)
        return 1

    if input_path.suffix.lower() == ".csv":
        counts = mask_csv_file(input_path, output_path, args.mode, args.show_last, args.salt)
    else:
        counts = mask_text_file(input_path, output_path, args.mode, args.show_last, args.salt)

    print(f"Done. Masked file saved to: {output_path}")
    print_report(counts, args.mode)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
