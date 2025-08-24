import argparse
import os
import sys
import logging
from datetime import datetime
from typing import Any, Dict, Optional

import pandas as pd
import whois

# ---------- Logging setup ----------python whois_lookup.py --domain google.com

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "whois_results.csv")


def _to_str(value: Any) -> Optional[str]:
    """Normalize WHOIS values to clean strings."""
    if value is None:
        return None
    # Some fields may arrive as lists/sets; join them
    if isinstance(value, (list, set, tuple)):
        # convert dates inside lists to isoformat strings
        def _item_to_str(x):
            try:
                # some whois libs return datetime or date
                if hasattr(x, "isoformat"):
                    return x.isoformat()
                return str(x)
            except Exception:
                return str(x)
        return ", ".join(_item_to_str(v) for v in value if v is not None)
    # Datetime-like objects
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)
    return str(value)


def clean_domain(raw: str) -> str:
    """Take a user-provided domain or URL and return a bare domain name."""
    s = raw.strip().lower()
    # Remove scheme
    if "://" in s:
        s = s.split("://", 1)[1]
    # Remove path/query/fragment
    s = s.split("/", 1)[0]
    s = s.split("?", 1)[0]
    s = s.split("#", 1)[0]
    # Strip leading 'www.'
    if s.startswith("www."):
        s = s[4:]
    return s


def fetch_whois(domain: str) -> Dict[str, Any]:
    """Fetch WHOIS data and normalize into a flat dictionary."""
    logging.info(f"Looking up WHOIS for: {domain}")
    w = whois.whois(domain)

    data = {
        "domain": _to_str(w.domain_name) or domain,
        "registrar": _to_str(w.registrar),
        "status": _to_str(getattr(w, "status", None)),
        "creation_date": _to_str(w.creation_date),
        "updated_date": _to_str(getattr(w, "updated_date", None)),
        "expiration_date": _to_str(w.expiration_date),
        "name_servers": _to_str(w.name_servers),
        "emails": _to_str(w.emails),
        "dnssec": _to_str(getattr(w, "dnssec", None)),
        "country": _to_str(getattr(w, "country", None)),
        "org": _to_str(getattr(w, "org", None)),
        "raw": _to_str(getattr(w, "text", None)),  # raw text if available
        "fetched_at": datetime.utcnow().isoformat() + "Z",
    }
    return data


def save_csv(row: Dict[str, Any], path: str) -> None:
    """Append a single row to CSV, creating it with headers if needed."""
    df = pd.DataFrame([row])
    if not os.path.exists(path):
        df.to_csv(path, index=False)
    else:
        df.to_csv(path, mode="a", header=False, index=False)


def main():
    parser = argparse.ArgumentParser(description="Single WHOIS lookup")
    parser.add_argument("--domain", "-d", type=str, help="Domain or URL, e.g. example.com")
    args = parser.parse_args()

    domain = args.domain
    if not domain:
        # Prompt user interactively
        domain = input("Enter domain (e.g., example.com): ").strip()

    domain = clean_domain(domain)
    if not domain:
        logging.error("No valid domain provided.")
        sys.exit(1)

    try:
        data = fetch_whois(domain)
        save_csv(data, OUTPUT_FILE)
        logging.info(f"Saved to: {OUTPUT_FILE}")
        print("\n=== WHOIS RESULT ===")
        for k in ["domain", "registrar", "creation_date", "expiration_date", "name_servers", "emails"]:
            print(f"{k.capitalize().replace('_',' ')}: {data.get(k)}")
        print("\n✅ Done.")
    except Exception as e:
        logging.exception(f"WHOIS lookup failed for {domain}: {e}")
        print(f"\n❌ Error: {e}")


if __name__ == "__main__":
    main()


