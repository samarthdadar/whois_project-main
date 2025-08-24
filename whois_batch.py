
import argparse
import os
import time
import logging
from typing import List
import pandas as pd

from whois_lookup import clean_domain, fetch_whois, save_csv, OUTPUT_DIR  # reuse helpers

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

OUTPUT_FILE = os.path.join(OUTPUT_DIR, "whois_results_batch.csv")


def read_domains(csv_path: str) -> List[str]:
    df = pd.read_csv(csv_path)
    col = None
    for candidate in ["domain", "domains", "url", "urls"]:
        if candidate in df.columns:
            col = candidate
            break
    if col is None:
        raise ValueError("Input CSV must have a 'domain' column.")
    domains = []
    for raw in df[col].dropna().astype(str).tolist():
        d = clean_domain(raw)
        if d:
            domains.append(d)
    return list(dict.fromkeys(domains))  # de-duplicate, keep order


def main():
    parser = argparse.ArgumentParser(description="Batch WHOIS lookup from CSV")
    parser.add_argument("--input", "-i", required=True, help="Path to CSV with a 'domain' column")
    parser.add_argument("--delay", "-t", type=float, default=1.0, help="Seconds to wait between lookups")
    args = parser.parse_args()

    domains = read_domains(args.input)
    logging.info(f"Loaded {len(domains)} unique domains from {args.input}")

    # Prepare output
    if os.path.exists(OUTPUT_FILE):
        os.remove(OUTPUT_FILE)

    success, fail = 0, 0
    for idx, d in enumerate(domains, 1):
        try:
            data = fetch_whois(d)
            save_csv(data, OUTPUT_FILE)
            success += 1
        except Exception as e:
            logging.exception(f"Failed: {d} | {e}")
            fail += 1
        time.sleep(args.delay)

    logging.info(f"Complete. Success: {success} | Failed: {fail}")
    print(f"\n📄 Output saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
