#!/usr/bin/env python3
"""
Extract KMIP error handling tables from all KMIP specification HTML files.

Parses the "Error Handling" sections for each operation across all KMIP spec
versions (v1.0–v3.0) and outputs structured JSON containing:
- Per version, per operation: the list of (result_status, [result_reasons]) pairs

Two HTML table formats are handled:
- v1.x (3-column): Error Definition | Action | Result Reason
- v2.x/v3.x (2-column): Result Status | Result Reason (comma-separated list)

Usage:
    python3 scripts/extract_kmip_errors.py [--output scripts/kmip_errors_extracted.json]
"""

import argparse
import glob
import json
import os
import re
import sys
from pathlib import Path

from bs4 import BeautifulSoup, NavigableString


def find_spec_files(kmip_dir: str) -> list[dict]:
    """Find all KMIP spec HTML files and return metadata about each."""
    specs = []
    for version_dir in sorted(glob.glob(os.path.join(kmip_dir, "v*"))):
        version = os.path.basename(version_dir)  # e.g. "v2.1"
        html_files = glob.glob(os.path.join(version_dir, "kmip-spec-*.html"))
        for html_file in html_files:
            specs.append({
                "version": version,
                "path": html_file,
            })
    return specs


def get_text_content(element) -> str:
    """Extract clean text from an HTML element, handling nested tags."""
    if element is None:
        return ""
    text = element.get_text(separator=" ", strip=True)
    # Normalize whitespace
    text = re.sub(r"\s+", " ", text).strip()
    # Remove non-breaking spaces and other Unicode whitespace
    text = text.replace("\u00a0", " ").replace("\xa0", " ")
    return text


def normalize_reason(reason: str) -> str:
    """Normalize a Result Reason string to a canonical form."""
    reason = reason.strip()
    # Remove trailing periods
    reason = reason.rstrip(".")
    # Remove leading Unicode replacement chars, dashes, bullets
    reason = re.sub(r"^[\ufffd�\-–—·•\s]+", "", reason)
    # Normalize whitespace
    reason = re.sub(r"\s+", " ", reason)
    return reason.strip()


def parse_comma_separated_reasons(text: str) -> list[str]:
    """Parse a comma-separated list of Result Reasons from v2.x/v3.x format."""
    reasons = []
    # Split on commas, but be careful about commas inside parentheses
    # Simple split works for KMIP specs since reason names don't contain commas
    for part in text.split(","):
        reason = normalize_reason(part)
        if reason and reason.lower() not in ("n/a", "none", ""):
            reasons.append(reason)
    return reasons


def normalize_operation_name(name: str) -> str:
    """Normalize an operation name by stripping section numbers, dashes, whitespace."""
    # Remove leading dashes/en-dashes/em-dashes/replacement chars and whitespace
    name = re.sub(r"^[\s\-–—·•�\ufffd]+", "", name)
    # Remove "Error Handling" prefix if still present (shouldn't be, but safety)
    name = re.sub(r"^Error\s+Handling\s*[-–—:�\ufffd]*\s*", "", name, flags=re.IGNORECASE)
    # Remove trailing whitespace
    name = name.strip()
    return name


def is_error_handling_header(tag) -> bool:
    """Check if a tag is an Error Handling section header (h1, h2, h3, or h4)."""
    if tag.name not in ("h1", "h2", "h3", "h4"):
        return False
    text = get_text_content(tag)
    return "error handling" in text.lower()


def extract_operation_from_header(text: str) -> str:
    """Extract the operation name from an Error Handling header text."""
    # Patterns like:
    # "6.1.1.1 Error Handling – Activate"
    # "6.1.8.1 Error Handling - Create"
    # "11.2 Create"  (v1.4 format - section number + operation name)
    # "Error Handling - MAC Verify"
    text = text.strip()

    # Remove leading section numbers like "6.1.1.1" or "11.2"
    text = re.sub(r"^\d+(\.\d+)*\s*", "", text)

    # Try to extract after "Error Handling" delimiter
    # Handle various dash characters: -, –, —, and also Unicode replacement char
    match = re.search(r"Error\s+Handling\s*[-–—\u2013\u2014\ufffd:]\s*(.+)", text, re.IGNORECASE)
    if match:
        op = match.group(1).strip()
        # Remove any remaining section numbers
        op = re.sub(r"^\d+(\.\d+)*\s*", "", op)
        return op

    # Try without any delimiter (some headers just have "Error Handling OperationName")
    match = re.search(r"Error\s+Handling\s+(.+)", text, re.IGNORECASE)
    if match:
        op = match.group(1).strip()
        op = re.sub(r"^\d+(\.\d+)*\s*", "", op)
        # Remove leading dashes
        op = re.sub(r"^[-–—\ufffd\s]+", "", op)
        return op

    # Fallback: the remaining text after removing section number IS the operation
    return text


def find_next_table(element):
    """Find the next table element after the given element."""
    current = element
    # Walk through siblings and descendants
    for sibling in element.find_all_next():
        if sibling.name == "table":
            return sibling
        # Stop if we hit another header of same or higher level
        if sibling.name in ("h1", "h2", "h3", "h4") and sibling != element:
            # Check if this is a different section
            text = get_text_content(sibling)
            if "error handling" not in text.lower():
                break
    return None


def detect_table_format(table) -> str:
    """Detect whether this is a 2-column or 3-column error table."""
    header_row = table.find("tr")
    if header_row is None:
        return "unknown"
    cells = header_row.find_all(["td", "th"])
    if len(cells) >= 3:
        # Check if it's the 3-column v1.x format
        texts = [get_text_content(c).lower() for c in cells]
        if any("error definition" in t for t in texts):
            return "3col"
        if any("action" in t for t in texts):
            return "3col"
    if len(cells) >= 2:
        texts = [get_text_content(c).lower() for c in cells]
        if any("result status" in t for t in texts) and any("result reason" in t for t in texts):
            return "2col"
    # Fallback: count columns
    if len(cells) == 3:
        return "3col"
    if len(cells) == 2:
        return "2col"
    return "unknown"


def parse_2col_table(table) -> list[dict]:
    """Parse a 2-column error table (Result Status | Result Reason)."""
    rows = table.find_all("tr")
    entries = []
    for row in rows[1:]:  # Skip header row
        cells = row.find_all(["td", "th"])
        if len(cells) < 2:
            continue
        result_status = get_text_content(cells[0])
        result_reason_text = get_text_content(cells[1])
        if not result_status or not result_reason_text:
            continue
        # Skip header-like rows
        if "result status" in result_status.lower():
            continue
        reasons = parse_comma_separated_reasons(result_reason_text)
        if reasons:
            entries.append({
                "result_status": result_status,
                "result_reasons": reasons,
            })
    return entries


def parse_3col_table(table) -> list[dict]:
    """Parse a 3-column error table (Error Definition | Action | Result Reason)."""
    rows = table.find_all("tr")
    entries = []
    for row in rows[1:]:  # Skip header row
        cells = row.find_all(["td", "th"])
        if len(cells) < 3:
            continue
        error_def = get_text_content(cells[0])
        action = get_text_content(cells[1])
        result_reason = get_text_content(cells[2])
        if not result_reason:
            continue
        # Skip header-like rows
        if "error definition" in error_def.lower():
            continue
        reason = normalize_reason(result_reason)
        if reason and reason.lower() not in ("n/a", "none"):
            entries.append({
                "error_definition": error_def,
                "action": action,
                "result_reason": reason,
            })
    return entries


def parse_v1x_spec(soup, version: str) -> dict:
    """
    Parse a v1.x spec (uses section 11 with h2 headers for each operation).
    Format: h2 "11.X OperationName" followed by 3-column tables.
    """
    operations = {}

    # In v1.x, section 11 is "Error Handling" with subsections per operation
    # Find the main "Error Handling" h1/h2 header, then iterate sub-sections
    # v1.4: h1 "11 Error Handling", h2 "11.1 General", h2 "11.2 Create", etc.

    all_headers = soup.find_all(["h1", "h2", "h3", "h4"])

    in_error_section = False
    for header in all_headers:
        text = get_text_content(header)

        # Detect the start of section 11 (Error Handling)
        if re.match(r"11\s+Error\s+Handling", text, re.IGNORECASE):
            in_error_section = True
            continue

        # Detect the end of section 11 (next top-level section)
        if in_error_section and header.name == "h1":
            if not re.match(r"11", text):
                break

        if not in_error_section:
            continue

        # Each h2 in section 11 is an operation
        if header.name == "h2":
            # Extract operation name from "11.2 Create" format
            match = re.match(r"11\.\d+\s+(.+)", text)
            if match:
                operation = normalize_operation_name(match.group(1).strip())
            else:
                operation = normalize_operation_name(text)

            # Find the table after this header
            table = find_next_table(header)
            if table is None:
                continue

            fmt = detect_table_format(table)
            if fmt == "3col":
                entries = parse_3col_table(table)
                if entries:
                    # Convert 3col entries to unified format
                    reasons = list(set(e["result_reason"] for e in entries))
                    operations[operation] = {
                        "entries_3col": entries,
                        "result_reasons": sorted(reasons),
                    }
            elif fmt == "2col":
                entries = parse_2col_table(table)
                if entries:
                    all_reasons = []
                    for entry in entries:
                        all_reasons.extend(entry["result_reasons"])
                    operations[operation] = {
                        "entries_2col": entries,
                        "result_reasons": sorted(set(all_reasons)),
                    }

    return operations


def parse_v2x_spec(soup, version: str) -> dict:
    """
    Parse a v2.x or v3.x spec (uses "Error Handling" h4 subsections).
    Format: h4 "6.1.X.1 Error Handling – OperationName" followed by 2-column tables.
    """
    operations = {}

    all_headers = soup.find_all(["h1", "h2", "h3", "h4"])

    for header in all_headers:
        text = get_text_content(header)
        if "error handling" not in text.lower():
            continue

        operation = extract_operation_from_header(text)
        if not operation:
            continue
        operation = normalize_operation_name(operation)

        # Find the error table after this header
        table = find_next_table(header)
        if table is None:
            continue

        fmt = detect_table_format(table)
        if fmt == "2col":
            entries = parse_2col_table(table)
            if entries:
                all_reasons = []
                for entry in entries:
                    all_reasons.extend(entry["result_reasons"])
                operations[operation] = {
                    "entries_2col": entries,
                    "result_reasons": sorted(set(all_reasons)),
                }
        elif fmt == "3col":
            entries = parse_3col_table(table)
            if entries:
                reasons = list(set(e["result_reason"] for e in entries))
                operations[operation] = {
                    "entries_3col": entries,
                    "result_reasons": sorted(reasons),
                }

    return operations


def parse_spec_file(spec: dict) -> dict:
    """Parse a single KMIP spec HTML file and extract error handling info."""
    version = spec["version"]
    path = spec["path"]

    print(f"  Parsing {version}: {os.path.basename(path)}...", file=sys.stderr)

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    soup = BeautifulSoup(content, "lxml")

    # Determine parsing strategy based on version
    version_num = version.lstrip("v")
    major = int(version_num.split(".")[0])

    if major == 1:
        operations = parse_v1x_spec(soup, version)
    else:
        operations = parse_v2x_spec(soup, version)

    return operations


def build_unified_error_map(all_versions: dict) -> dict:
    """
    Build a unified map: operation -> { reasons: [...], by_version: {...} }
    combining data from all spec versions.
    """
    unified = {}

    for version, operations in all_versions.items():
        for operation, data in operations.items():
            # Normalize operation name for grouping
            op_key = operation.strip()

            if op_key not in unified:
                unified[op_key] = {
                    "result_reasons": set(),
                    "by_version": {},
                }

            unified[op_key]["by_version"][version] = data
            for reason in data.get("result_reasons", []):
                unified[op_key]["result_reasons"].add(reason)

    # Convert sets to sorted lists for JSON serialization
    for op_key in unified:
        unified[op_key]["result_reasons"] = sorted(unified[op_key]["result_reasons"])

    return unified


def main():
    parser = argparse.ArgumentParser(
        description="Extract KMIP error handling tables from spec HTML files"
    )
    parser.add_argument(
        "--kmip-dir",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "kmip"),
        help="Path to the kmip/ directory containing version subdirectories",
    )
    parser.add_argument(
        "--output", "-o",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "kmip_errors_extracted.json"),
        help="Output JSON file path",
    )
    args = parser.parse_args()

    kmip_dir = args.kmip_dir
    if not os.path.isdir(kmip_dir):
        print(f"Error: KMIP directory not found: {kmip_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning KMIP specs in: {kmip_dir}", file=sys.stderr)
    specs = find_spec_files(kmip_dir)
    if not specs:
        print("Error: No spec files found", file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(specs)} spec file(s)", file=sys.stderr)

    # Parse each spec file
    all_versions = {}
    for spec in specs:
        operations = parse_spec_file(spec)
        if operations:
            all_versions[spec["version"]] = operations
            print(f"    -> {len(operations)} operations with error tables", file=sys.stderr)
        else:
            print(f"    -> No error tables found", file=sys.stderr)

    # Build unified error map
    unified = build_unified_error_map(all_versions)

    # Output structure
    output = {
        "metadata": {
            "versions_parsed": list(all_versions.keys()),
            "total_operations": len(unified),
            "spec_files": [s["path"] for s in specs],
        },
        "by_version": all_versions,
        "unified": unified,
    }

    # Write output
    output_path = args.output
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False, default=str)

    print(f"\nOutput written to: {output_path}", file=sys.stderr)
    print(f"Versions parsed: {', '.join(all_versions.keys())}", file=sys.stderr)
    print(f"Total operations with error data: {len(unified)}", file=sys.stderr)

    # Print summary
    print("\n--- Summary ---", file=sys.stderr)
    for op in sorted(unified.keys()):
        reasons = unified[op]["result_reasons"]
        versions = list(unified[op]["by_version"].keys())
        print(f"  {op}: {len(reasons)} error reasons (in {', '.join(versions)})", file=sys.stderr)


if __name__ == "__main__":
    main()
