"""Mini SOC CLI entrypoint for log ingestion, threat detection, and reporting."""

from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
from pathlib import Path

from src.analyzer import MiniSOCAnalyzer, load_config
from src.ingest import load_auth_events, load_network_events
from src.models import Severity
from src.reporter import (
    export_csv_report,
    export_html_dashboard,
    export_json_report,
    filter_alerts,
    render_terminal_report,
)

BASE_DIR = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser for Mini SOC."""
    parser = argparse.ArgumentParser(
        description="Mini SOC - Rule-based log correlation and incident triage engine.",
    )
    parser.add_argument(
        "--auth-log",
        type=Path,
        default=BASE_DIR / "logs" / "authentication.csv",
        help="Path to authentication CSV log file.",
    )
    parser.add_argument(
        "--net-log",
        type=Path,
        default=BASE_DIR / "logs" / "network.csv",
        help="Path to network/firewall CSV log file (optional).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=BASE_DIR / "config" / "soc_config.json",
        help="Path to JSON detection configuration and watchlist.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=BASE_DIR / "reports",
        help="Directory where JSON, CSV, and HTML reports are written.",
    )
    parser.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default=None,
        help="Only display and export alerts at or above this severity.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress terminal report output (only write report files).",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start a local HTTP server to preview reports/dashboard.html.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port used with --serve (default: 8080).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the Mini SOC pipeline and return an exit status code."""
    args = build_parser().parse_args(argv)
    config = load_config(args.config)

    auth_events, warnings = load_auth_events(args.auth_log)
    net_events = []
    if args.net_log and args.net_log.exists():
        net_events, net_warnings = load_network_events(args.net_log)
        warnings.extend(net_warnings)

    analyzer = MiniSOCAnalyzer(config)
    result = analyzer.analyze(auth_events, net_events, warnings=warnings)

    min_sev = Severity(args.min_severity) if args.min_severity else None
    filtered = filter_alerts(result.alerts, min_sev)

    json_path = export_json_report(result, args.output_dir / "alerts.json", alerts=filtered)
    csv_path = export_csv_report(filtered, args.output_dir / "alerts.csv")
    html_path = export_html_dashboard(result, filtered, args.output_dir / "dashboard.html")

    if not args.quiet:
        print(render_terminal_report(result, filtered, use_color=not args.no_color))
        print("\nGenerated reports:")
        print(f"  JSON     : {json_path}")
        print(f"  CSV      : {csv_path}")
        print(f"  Dashboard: {html_path}")

    if args.serve:
        handler = functools.partial(
            http.server.SimpleHTTPRequestHandler,
            directory=str(args.output_dir),
        )
        with socketserver.TCPServer(("127.0.0.1", args.port), handler) as httpd:
            print(f"\nServing dashboard at http://127.0.0.1:{args.port}/dashboard.html (Ctrl+C to stop)")
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                print("\nServer stopped.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
