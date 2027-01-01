import argparse
import json

from .scanner import scan


def main():
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Syravon Sentinel passive assessment CLI"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser("scan")
    scan_parser.add_argument("url")
    scan_parser.add_argument(
        "--output",
        default="sentinel-report.json"
    )

    args = parser.parse_args()

    if args.command == "scan":
        result = scan(args.url)

        with open(args.output, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=2)

        print(f"Report saved to {args.output}")
        print(
            f"Status: {result['status_code']} | "
            f"Findings: {len(result['findings'])}"
        )


if __name__ == "__main__":
    main()
