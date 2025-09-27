#!/usr/bin/env python3
import argparse
import math
import string
import collections
import secrets
import sys

COMMON_PASSWORDS = {
    "123456","password","123456789","12345678","12345","qwerty","111111",
    "1234567","sunshine","iloveyou","princess","admin","welcome","letmein",
    "monkey","123123","abc123"
}

def shannon_entropy_total(s: str) -> float:
    """Shannon entropy (total bits) based on character frequency in the password."""
    if not s:
        return 0.0
    freq = collections.Counter(s)
    l = len(s)
    ent_per_symbol = 0.0
    for count in freq.values():
        p = count / l
        ent_per_symbol -= p * math.log2(p)
    return ent_per_symbol * l  # total entropy in bits

def pool_entropy_estimate(s: str):
    """Estimate entropy using character pool size concept: bits = length * log2(pool_size)."""
    pool = 0
    used_sets = []
    if any(c.islower() for c in s):
        pool += 26; used_sets.append('lower')
    if any(c.isupper() for c in s):
        pool += 26; used_sets.append('upper')
    if any(c.isdigit() for c in s):
        pool += 10; used_sets.append('digits')
    if any(c in string.punctuation for c in s):
        pool += len(string.punctuation); used_sets.append('special')
    # if password uses other unicode characters, include their unique count as fallback:
    other_chars = set(ch for ch in s if not (ch.isalnum() or ch in string.punctuation))
    if other_chars:
        pool += len(other_chars)
        used_sets.append('other_unicode')
    if pool <= 1:
        bits = 0.0
    else:
        bits = len(s) * math.log2(pool)
    return bits, pool, used_sets

def classify_by_bits(bits: float) -> str:
    """Map bit-estimate to human-friendly category."""
    if bits < 28:
        return "Very Weak"
    elif bits < 36:
        return "Weak"
    elif bits < 60:
        return "Moderate"
    elif bits < 128:
        return "Strong"
    else:
        return "Very Strong"

def analyze_password(pw: str) -> dict:
    """Return analysis dict with metrics and suggestions."""
    length = len(pw)
    has_lower = any(c.islower() for c in pw)
    has_upper = any(c.isupper() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_special = any(c in string.punctuation for c in pw)
    unique_chars = len(set(pw))
    repeats = {ch:cnt for ch,cnt in collections.Counter(pw).items() if cnt > 1}
    shannon_bits = shannon_entropy_total(pw)
    pool_bits, pool_size, used_sets = pool_entropy_estimate(pw)
    classification = classify_by_bits(pool_bits)
    is_common = (pw.lower() in COMMON_PASSWORDS)

    suggestions = []
    if length < 12:
        suggestions.append("Increase length to at least 12 characters (longer is better).")
    if not has_lower:
        suggestions.append("Add lowercase letters.")
    if not has_upper:
        suggestions.append("Add uppercase letters.")
    if not has_digit:
        suggestions.append("Include numbers/digits.")
    if not has_special:
        suggestions.append("Include special characters (e.g. !@#$%^&*).")
    if is_common:
        suggestions.append("Avoid common passwords (e.g., '123456', 'password').")
    if unique_chars < max(4, length // 2):
        suggestions.append("Use more unique characters; avoid repeated characters or simple patterns.")
    if pool_bits < 40:
        suggestions.append("Increase complexity (length or more character types) to raise entropy.")
    if not suggestions:
        suggestions.append("Good password — but ensure it's not reused across sites and consider using a password manager.")
    return {
        "password": pw,
        "length": length,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_special": has_special,
        "unique_chars": unique_chars,
        "repeats": repeats,
        "shannon_bits": round(shannon_bits, 2),
        "pool_bits": round(pool_bits, 2),
        "pool_size": pool_size,
        "used_sets": used_sets,
        "classification": classification,
        "is_common": is_common,
        "suggestions": suggestions
    }

def generate_strong_password(length=16):
    alphabet = string.ascii_letters + string.digits + string.punctuation
    # ensure at least one from each category
    pw = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation)
    ]
    while len(pw) < length:
        pw.append(secrets.choice(alphabet))
    secrets.SystemRandom().shuffle(pw)
    return ''.join(pw)

def print_report(r: dict, show_password=False):
    print("\n--- Password Strength Report ---")
    if show_password:
        print("Password:", r["password"])
    print("Length:", r["length"])
    print("Contains: lower:", r["has_lower"], " upper:", r["has_upper"],
          " digits:", r["has_digit"], " special:", r["has_special"])
    print("Unique characters:", r["unique_chars"])
    if r["repeats"]:
        print("Repeated characters (char:count):", r["repeats"])
    print(f"Shannon entropy (bits): {r['shannon_bits']}")
    print(f"Pool-based entropy estimate (bits): {r['pool_bits']} (pool size ≈ {r['pool_size']})")
    print("Detected sets used:", r["used_sets"])
    print("Classification:", r["classification"])
    if r["is_common"]:
        print("⚠️ This password appears in a small common-password list — avoid using it.")
    print("\nSuggestions:")
    for s in r["suggestions"]:
        print(" -", s)
    print("-------------------------------\n")

def main():
    parser = argparse.ArgumentParser(description="Password strength assessor")
    parser.add_argument("--password", "-p", help="Provide password on command line (not recommended)")
    parser.add_argument("--file", "-f", help="Analyze passwords from file (one per line)")
    parser.add_argument("--show", action="store_true", help="Show the password in the report (default hidden)")
    parser.add_argument("--generate", "-g", type=int, nargs='?', const=16,
                        help="Generate a strong password (optionally give length, default 16)")
    args = parser.parse_args()

    if args.generate:
        pw = generate_strong_password(length=args.generate)
        print("Generated strong password (keep it safe):\n", pw)
        print("You can analyze it by running without --generate.")
        return

    if args.file:
        try:
            with open(args.file, 'r', encoding='utf-8') as fh:
                lines = [ln.rstrip('\n') for ln in fh if ln.strip()]
            for i, pw in enumerate(lines, 1):
                r = analyze_password(pw)
                print(f"== Password #{i} ==")
                print_report(r, show_password=args.show)
            return
        except Exception as e:
            print("Error reading file:", e)
            sys.exit(1)

    if args.password:
        pw = args.password
    else:
        # VISIBLE input: characters will be shown in terminal while typing
        pw = input("Enter password to analyze (visible): ")
        if not pw:
            print("No password entered. Exiting.")
            return

    r = analyze_password(pw)
    print_report(r, show_password=args.show)

if __name__ == "__main__":
    main()
