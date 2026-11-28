"""Analyse the supplied teaching logs without contacting any logged address."""

import argparse
import csv
import json
import re
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
FIELDS = {
    "firewall": {"src", "dst", "proto", "port", "bytes"},
    "authentication": {"user", "src", "host", "method"},
}
EVENT_TYPES = {
    "firewall": ["ALLOWED", "BLOCKED"],
    "authentication": ["LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT"],
}


def load_settings(filename):
    """Read and validate the three analyst-defined investigation thresholds."""
    with open(filename, encoding="utf-8") as file:
        settings = json.load(file)
    expected = {"blocked_event_threshold", "failed_login_threshold", "distinct_port_threshold"}
    if not isinstance(settings, dict) or set(settings) != expected:
        raise ValueError("Settings must contain exactly the three documented threshold keys.")
    for name, value in settings.items():
        # bool is a subclass of int, so require an actual integer here.
        if type(value) is not int or not 1 <= value <= 100000:
            raise ValueError(f"{name} must be a whole number between 1 and 100000.")
    return settings


def parse_line(line, kind):
    """Turn one non-blank log line into a validated event dictionary."""
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+([A-Z_]+)\s+(.+)", line)
    if not match:
        raise ValueError("Expected a timestamp, event type and key=value fields.")
    timestamp, event_type, body = match.groups()
    datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
    if event_type not in EVENT_TYPES[kind]:
        raise ValueError(f"Unsupported {kind} event type: {event_type}")

    fields = {}
    for token in body.split():
        field = re.fullmatch(r"([a-z]+)=([^\s=]+)", token)
        if not field:
            raise ValueError(f"Invalid key=value field: {token}")
        key, value = field.groups()
        if key in fields:
            raise ValueError(f"Duplicate field: {key}")
        fields[key] = value
    if set(fields) != FIELDS[kind]:
        raise ValueError("Missing or unexpected fields for this log format.")
    # Regex extracts text; IPv4Address also checks that each octet is valid.
    IPv4Address(fields["src"])
    if kind == "firewall":
        IPv4Address(fields["dst"])
        if fields["proto"] not in ["TCP", "UDP"]:
            raise ValueError("Protocol must be TCP or UDP.")
        for key in ["port", "bytes"]:
            if not fields[key].isascii() or not fields[key].isdigit():
                raise ValueError(f"{key} must be a non-negative whole number.")
            fields[key] = int(fields[key])
        if not 1 <= fields["port"] <= 65535:
            raise ValueError("Destination port must be between 1 and 65535.")
    return {"timestamp": timestamp, "event": event_type, **fields}


def load_log(filename, kind):
    """Read line by line; retain rejected line numbers and reasons for review."""
    events = []
    stats = {"file": Path(filename).name, "total_lines": 0, "valid": 0, "blank": 0, "rejected": []}
    with open(filename, encoding="utf-8") as file:
        for number, raw_line in enumerate(file, start=1):
            stats["total_lines"] += 1
            line = raw_line.strip()
            if not line:
                stats["blank"] += 1
                continue
            try:
                events.append(parse_line(line, kind))
            except ValueError as error:
                stats["rejected"].append({
                    "file": stats["file"], "line": number,
                    "reason": str(error), "text": line,
                })
    stats["valid"] = len(events)
    return events, stats


def load_watchlist(filename):
    """Validate IPs, ignore blanks/comments and remove duplicate addresses."""
    ips = []
    stats = {"file": Path(filename).name, "total_lines": 0, "valid": 0,
             "blank": 0, "comments": 0, "duplicates": 0, "rejected": []}
    with open(filename, encoding="utf-8") as file:
        for number, raw_line in enumerate(file, start=1):
            stats["total_lines"] += 1
            ip = raw_line.strip()
            if not ip:
                stats["blank"] += 1
                continue
            if ip.startswith("#"):
                stats["comments"] += 1
                continue
            try:
                IPv4Address(ip)
            except ValueError as error:
                stats["rejected"].append({"file": stats["file"], "line": number,
                                           "reason": str(error), "text": ip})
                continue
            if ip in ips:
                stats["duplicates"] += 1
            else:
                ips.append(ip)
    stats["valid"] = len(ips)
    return ips, stats


def count_values(events, field):
    """Count values with a dictionary, following the Week 4 counting pattern."""
    counts = {}
    for event in events:
        value = event[field]
        if value not in counts:
            counts[value] = 0
        counts[value] += 1
    return counts


def rank_counts(counts):
    """Sort largest counts first; break ties consistently using the value."""
    ordered = sorted(counts, key=lambda value: (-counts[value], value))
    return [{"value": value, "count": counts[value]} for value in ordered]


def analyse_firewall(events):
    blocked = [event for event in events if event["event"] == "BLOCKED"]
    allowed = [event for event in events if event["event"] == "ALLOWED"]
    return {
        "valid_events": len(events), "allowed": len(allowed), "blocked": len(blocked),
        "unique_source_ips": len(count_values(events, "src")),
        "blocked_sources": rank_counts(count_values(blocked, "src")),
        "destination_ports_all_events": rank_counts(count_values(events, "port")),
        "destination_ports_blocked_only": rank_counts(count_values(blocked, "port")),
    }


def analyse_authentication(events):
    totals = {name: 0 for name in EVENT_TYPES["authentication"]}
    for event in events:
        totals[event["event"]] += 1
    failed = [event for event in events if event["event"] == "LOGIN_FAILED"]
    locked = [event for event in events if event["event"] == "ACCOUNT_LOCKED"]
    return {
        "valid_events": len(events), "event_counts": totals,
        "failed_login_sources": rank_counts(count_values(failed, "src")),
        "targeted_usernames": rank_counts(count_values(failed, "user")),
        "locked_usernames": rank_counts(count_values(locked, "user")),
    }


def correlate_sources(firewall, authentication, watchlist):
    """Combine both logs by source IP without claiming the events are one session."""
    sources = {}
    for event in firewall + authentication:
        ip = event["src"]
        if ip not in sources:
            sources[ip] = {
                "source_ip": ip, "watchlisted": ip in watchlist,
                "firewall_events": 0, "authentication_events": 0,
                "blocked_events": 0, "allowed_events": 0,
                "failed_logins": 0, "successful_logins": 0, "account_locks": 0,
                "blocked_ports": [], "targeted_users": [],
                "first_seen": event["timestamp"], "last_seen": event["timestamp"],
            }
        source = sources[ip]
        source["first_seen"] = min(source["first_seen"], event["timestamp"])
        source["last_seen"] = max(source["last_seen"], event["timestamp"])
        event_type = event["event"]
        if "port" in event:
            source["firewall_events"] += 1
            if event_type == "BLOCKED":
                source["blocked_events"] += 1
                if event["port"] not in source["blocked_ports"]:
                    source["blocked_ports"].append(event["port"])
            else:
                source["allowed_events"] += 1
        else:
            source["authentication_events"] += 1
            if event_type == "LOGIN_FAILED":
                source["failed_logins"] += 1
                if event["user"] not in source["targeted_users"]:
                    source["targeted_users"].append(event["user"])
            elif event_type == "LOGIN_SUCCESS":
                source["successful_logins"] += 1
            elif event_type == "ACCOUNT_LOCKED":
                source["account_locks"] += 1
    for source in sources.values():
        source["blocked_ports"].sort()
        source["targeted_users"].sort()
        source["distinct_blocked_ports"] = len(source["blocked_ports"])
    return sources


def build_findings(sources, settings):
    """Assign review priorities using explicit rules, not a reputation score."""
    findings = []
    for source in sources.values():
        repeated_blocks = source["blocked_events"] >= settings["blocked_event_threshold"]
        repeated_failures = source["failed_logins"] >= settings["failed_login_threshold"]
        many_ports = source["distinct_blocked_ports"] >= settings["distinct_port_threshold"]
        reasons = []
        if repeated_blocks:
            reasons.append(f"{source['blocked_events']} blocked firewall events")
        if repeated_failures:
            reasons.append(f"{source['failed_logins']} failed logins")
        if many_ports:
            reasons.append(f"{source['distinct_blocked_ports']} distinct blocked destination ports")
        if source["account_locks"]:
            reasons.append(f"{source['account_locks']} account-lock events")
        if source["watchlisted"]:
            reasons.append("source is on the supplied teaching watchlist")

        if repeated_failures and (repeated_blocks or source["account_locks"] > 0):
            priority = "HIGH"
        elif repeated_blocks or repeated_failures or many_ports or source["account_locks"]:
            priority = "MEDIUM"
        elif source["watchlisted"]:
            priority = "LOW"
        else:
            continue
        finding = dict(source)
        finding.update({"priority": priority, "reasons": reasons,
                        "interpretation": (
                            "Review the related hosts, accounts and timestamps. Repeated failures may "
                            "indicate password guessing; blocked multi-port activity may indicate probing. "
                            "Mistakes, approved testing and shared IPs can also explain activity. "
                            "This priority is not proof of compromise."
                        )})
        findings.append(finding)
    priority_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(findings, key=lambda item: (
        priority_order[item["priority"]], -item["failed_logins"],
        -item["blocked_events"], item["source_ip"],
    ))


def generate_report(firewall, authentication, watchlist, quality, settings):
    sources = correlate_sources(firewall, authentication, watchlist)
    matches = []
    for ip in watchlist:
        source = sources.get(ip, {})
        matches.append({"source_ip": ip, "observed": ip in sources,
                        "firewall_events": source.get("firewall_events", 0),
                        "authentication_events": source.get("authentication_events", 0)})
    warnings = []
    for name in ["firewall", "authentication"]:
        if quality[name]["valid"] == 0:
            warnings.append(f"No valid {name} events; that part of the analysis has no coverage.")
    if not watchlist:
        warnings.append("The watchlist has no valid addresses; watchlist correlation has no coverage.")
    return {
        "title": "Python Security Log Investigator",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "Supplied synthetic data only. Offline analysis; no network requests.",
        "time_basis": "Log timestamps have no timezone and are retained as supplied.",
        "settings": settings, "data_quality": quality, "warnings": warnings,
        "firewall": analyse_firewall(firewall),
        "authentication": analyse_authentication(authentication),
        "watchlist_matches": matches, "findings": build_findings(sources, settings),
        "limitations": [
            "Only recognised, valid records are included in event totals; inspect rejected lines.",
            "Thresholds apply to the whole supplied period, not a sliding time window.",
            "An IP links observations, not necessarily a single person or session; NAT can share an IP.",
            "A blocked event does not prove compromise; an allowed event does not prove a successful login.",
            "An IP below the thresholds is not necessarily safe; slow or distributed activity may be missed.",
            "The supplied watchlist is a teaching aid, not a live reputation service.",
        ],
    }


def format_summary(report):
    """Use the same readable summary for the console and the TXT report."""
    firewall = report["firewall"]
    auth = report["authentication"]
    lines = [report["title"], "=" * 55, report["scope"], report["time_basis"],
             "", "DATA QUALITY"]
    for name, stats in report["data_quality"].items():
        lines.append(f"{name}: {stats['valid']} valid, {len(stats['rejected'])} rejected, "
                     f"{stats['blank']} blank; {stats['total_lines']} lines read")
    for warning in report["warnings"]:
        lines.append("WARNING: " + warning)
    lines.extend(["", "FIREWALL", f"Valid events: {firewall['valid_events']}",
                  f"ALLOWED: {firewall['allowed']} | BLOCKED: {firewall['blocked']}",
                  f"Unique source IPs: {firewall['unique_source_ips']}", "", "AUTHENTICATION"])
    for event, count in auth["event_counts"].items():
        lines.append(f"{event}: {count}")
    tables = [
        ("TOP BLOCKED SOURCE IPS", firewall["blocked_sources"]),
        ("TOP DESTINATION PORTS - ALL EVENTS", firewall["destination_ports_all_events"]),
        ("TOP DESTINATION PORTS - BLOCKED ONLY", firewall["destination_ports_blocked_only"]),
        ("TOP FAILED-LOGIN SOURCE IPS", auth["failed_login_sources"]),
        ("TOP TARGETED USERNAMES - FAILED LOGINS", auth["targeted_usernames"]),
        ("LOCKED USERNAMES", auth["locked_usernames"]),
    ]
    for heading, rows in tables:
        lines.extend(["", heading])
        if not rows:
            lines.append("No matching events.")
        for row in rows[:5]:
            lines.append(f"  {str(row['value']):<20} {row['count']}")
    lines.extend(["", "WATCHLIST CORRELATION"])
    for match in report["watchlist_matches"]:
        lines.append(f"  {match['source_ip']:<16} firewall={match['firewall_events']} "
                     f"authentication={match['authentication_events']} observed={match['observed']}")
    lines.extend(["", "RANKED FINDINGS - REVIEW PRIORITIES"])
    for finding in report["findings"]:
        lines.append(f"  [{finding['priority']}] {finding['source_ip']}: " + "; ".join(finding["reasons"]))
        lines.append(f"    Evidence: {finding['blocked_events']} blocked, {finding['allowed_events']} allowed, "
                     f"{finding['failed_logins']} failed logins, {finding['successful_logins']} successful logins, "
                     f"{finding['account_locks']} account locks")
        lines.append(f"    Blocked ports: {finding['blocked_ports']} | Failed-login users: {finding['targeted_users']}")
    if not report["findings"]:
        lines.append("No rules triggered. This does not establish that the activity is safe.")
    lines.extend(["", "ANALYST INTERPRETATION",
                  "Prioritise repeated login failures accompanied by repeated blocks or account locks.",
                  "These are source-level correlations, not proof of a single attack or successful compromise.",
                  "Review account locks and multi-port activity in context; approved testing can look similar.",
                  "", "LIMITATIONS"])
    lines.extend("- " + limitation for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def save_reports(report, output_dir):
    """Write text, JSON and CSV outputs; let main explain file-writing failures."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "investigation.txt").write_text(format_summary(report), encoding="utf-8")
    with open(output_dir / "investigation.json", "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    fields = ["priority", "source_ip", "watchlisted", "blocked_events", "allowed_events",
              "failed_logins", "successful_logins", "account_locks", "distinct_blocked_ports",
              "blocked_ports", "targeted_users", "first_seen", "last_seen", "reasons"]
    with open(output_dir / "findings.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        for finding in report["findings"]:
            row = {field: finding[field] for field in fields}
            for field in ["blocked_ports", "targeted_users", "reasons"]:
                row[field] = "; ".join(str(value) for value in row[field])
            writer.writerow(row)
    with open(output_dir / "rejected_lines.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=["file", "line", "reason", "text"])
        writer.writeheader()
        for stats in report["data_quality"].values():
            writer.writerows(stats["rejected"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=BASE_DIR / "data")
    parser.add_argument("--output-dir", type=Path, default=BASE_DIR / "output")
    parser.add_argument("--settings", type=Path, default=BASE_DIR / "settings.json")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.settings)
        firewall, firewall_quality = load_log(args.data_dir / "firewall.log", "firewall")
        authentication, auth_quality = load_log(args.data_dir / "authentication.log", "authentication")
        watchlist, watch_quality = load_watchlist(args.data_dir / "suspicious_ips.txt")
        quality = {"firewall": firewall_quality, "authentication": auth_quality, "watchlist": watch_quality}
        report = generate_report(firewall, authentication, watchlist, quality, settings)
        save_reports(report, args.output_dir)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"ERROR: {error}")
        print("Check input paths, UTF-8 files, settings and output permissions. No complete run was saved.")
        return 1
    print(format_summary(report), end="")
    print(f"\nReports saved to: {args.output_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
