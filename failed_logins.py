import argparse
from collections import Counter
from pathlib import Path


def find_failed_logins(log_path: Path) -> Counter:
    failed_ips = Counter()

    with log_path.open("r", encoding="utf-8") as log_file:
        for line in log_file:
            if "FAILED_LOGIN" not in line:
                continue

            # Extract the value after "ip="
            for field in line.split():
                if field.startswith("ip="):
                    ip_address = field.removeprefix("ip=")
                    failed_ips[ip_address] += 1
                    break

    return failed_ips


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Count failed logins by source IP."
    )
    parser.add_argument("logfile", type=Path, help="Path to the auth log")
    parser.add_argument(
        "--threshold",
        type=int,
        default=3,
        help="Flag IPs with at least this many failures (default: 3)",
    )
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    try:
        failed_ips = find_failed_logins(args.logfile)
    except FileNotFoundError:
        parser.error(f"Log file not found: {args.logfile}")

    if not failed_ips:
        print("No failed login attempts found.")
        return

    print("Failed login counts:")
    for ip_address, count in failed_ips.most_common():
        status = "FLAGGED" if count >= args.threshold else "below threshold"
        print(f"{ip_address}: {count} — {status}")


if __name__ == "__main__":
    main()
