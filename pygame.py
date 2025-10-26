#!/usr/bin/env python3
"""
random_password.py

Secure random password generator.

Usage examples:
    python random_password.py                 # interactive prompt
    python random_password.py -n 20 -u -d -s  # generate a 20-char password using upper, digits, symbols
    python random_password.py -n 16 -o       # generate a 16-char password using only lowercase (default)
"""

import secrets
import string
import argparse
import math

# Optional clipboard support (only used if installed)
try:
    import pyperclip
    CLIP_AVAILABLE = True
except Exception:
    CLIP_AVAILABLE = False

def build_charset(include_lower=True, include_upper=True, include_digits=True, include_symbols=True):
    charset = ""
    if include_lower:
        charset += string.ascii_lowercase
    if include_upper:
        charset += string.ascii_uppercase
    if include_digits:
        charset += string.digits
    if include_symbols:
        # a conservative set of symbols safe to use in most contexts
        charset += "!@#$%^&*()-_=+[]{};:,.<>?/~"
    return charset

def generate_password(length=12, charset=None):
    if not charset:
        charset = build_charset()
    if not charset:
        raise ValueError("Character set is empty. Enable at least one character type.")
    # Use secrets.choice for cryptographic randomness
    return ''.join(secrets.choice(charset) for _ in range(length))

def estimate_entropy(length, pool_size):
    # entropy in bits = length * log2(pool_size)
    if pool_size <= 1:
        return 0.0
    return length * math.log2(pool_size)

def main():
    parser = argparse.ArgumentParser(description="Secure random password generator")
    parser.add_argument("-n", "--length", type=int, default=12, help="Password length (default: 12)")
    parser.add_argument("-l", "--no-lower", action="store_true", help="Do NOT include lowercase letters")
    parser.add_argument("-u", "--upper", action="store_true", help="Include uppercase letters")
    parser.add_argument("-d", "--digits", action="store_true", help="Include digits")
    parser.add_argument("-s", "--symbols", action="store_true", help="Include symbols")
    parser.add_argument("-o", "--only-lower", action="store_true", help="Only use lowercase letters")
    parser.add_argument("-c", "--count", type=int, default=1, help="Generate multiple passwords")
    parser.add_argument("--no-copy", action="store_true", help="Do not copy result to clipboard even if available")
    args = parser.parse_args()

    # Build charset according to flags
    if args.only_lower:
        charset = build_charset(include_lower=True, include_upper=False, include_digits=False, include_symbols=False)
    else:
        include_lower = not args.no_lower
        include_upper = args.upper or False
        include_digits = args.digits or False
        include_symbols = args.symbols or False

        # If user didn't explicitly request any sets (besides maybe disabling lower),
        # default to typical set (lower + upper + digits + symbols) unless lower was disabled.
        if not (include_upper or include_digits or include_symbols):
            # if lower was explicitly disabled, fallback to uppercase+digits+symbols
            if not include_lower:
                include_upper = True
                include_digits = True
                include_symbols = True
            else:
                # default: include all for a strong password
                include_upper = True
                include_digits = True
                include_symbols = True

        charset = build_charset(include_lower, include_upper, include_digits, include_symbols)

    if len(charset) == 0:
        parser.error("Character set is empty. Enable at least one character type.")

    # generate and display
    passwords = [generate_password(args.length, charset) for _ in range(args.count)]
    pool_size = len(set(charset))
    entropy = estimate_entropy(args.length, pool_size)

    for i, pw in enumerate(passwords, start=1):
        label = f"Password #{i}:" if args.count > 1 else "Password:"
        print(f"{label} {pw}")

    print(f"\nOptions used: length={args.length}, pool_size={pool_size} characters.")
    print(f"Estimated entropy: {entropy:.1f} bits (length * log2(pool_size)).")
    if entropy < 60:
        print("Note: entropy < 60 bits — consider increasing length or character variety for better security.")

    # copy first password to clipboard if available and allowed
    if CLIP_AVAILABLE and not args.no_copy:
        try:
            pyperclip.copy(passwords[0])
            print("\nThe first password has been copied to your clipboard.")
        except Exception:
            print("\nFailed to copy to clipboard.")

if __name__ == "__main__":
    main()
