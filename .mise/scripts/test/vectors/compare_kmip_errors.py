#!/usr/bin/env python3
"""
Compare KMIP spec error requirements with current test vector coverage.

Reads the extracted KMIP errors JSON and compares against:
1. Existing test vectors in test_data/vectors/negative/
2. Server operation implementations in crate/server/src/core/operations/

Produces a coverage report: scripts/kmip_error_coverage.md

Usage:
    python3 scripts/compare_kmip_errors.py
"""

import json
import os
import re
import sys
from pathlib import Path

# Operations implemented by this KMS server (maps spec names to server file names)
IMPLEMENTED_OPERATIONS = {
    "Activate": "activate",
    "Certify": "certify",
    "Check": "check",
    "Create": "create",
    "Create Key Pair": "create_key_pair",
    "Decrypt": "decrypt",
    "Derive Key": "derive_key",
    "Destroy": "destroy",
    "Discover Versions": "discover_versions",
    "Encrypt": "encrypt",
    "Export": "export",
    "Get": "get",
    "Get Attributes": "get",  # combined with Get in this KMS
    "Get Attribute List": "get",  # combined with Get in this KMS
    "HASH": "hash",
    "Import": "import",
    "Locate": "locate",
    "MAC": "mac",
    "MAC Verify": "mac",
    "Modify Attribute": "get",  # attribute operations
    "Set Attribute": "get",
    "Delete Attribute": "get",
    "Add Attribute": "get",
    "Query": "query",
    "Register": "register",
    "Revoke": "revoke",
    "Re-certify": "certify",
    "Re-key": "rekey",
    "Re-key Key Pair": "rekey_keypair",
    "RNG Retrieve": "rng_retrieve",
    "RNG Seed": "rng_seed",
    "Sign": "sign",
    "Signature Verify": "signature_verify",
    "Validate": "validate",
}

# Error reasons that are NOT testable in practice (require features not implemented)
UNTESTABLE_REASONS = {
    "Attestation Failed",  # Attestation not implemented
    "Attestation Required",  # Attestation not implemented
    "Response Too Large",  # No MaxResponseSize enforcement
    "Object Archived",  # Archive/Recover not implemented
    "Usage Limit Exceeded",  # Usage allocation not implemented
    "Key Value Not Present",  # Always present in this KMS
    "Protection Storage Unavailable",  # No protection storage concept
    "Server Limit Exceeded",  # No server limits
    "Invalid Correlation Value",  # Multi-part operations not fully implemented
    "Sensitive",  # Sensitive attribute blocking not enforced
}

# Map from spec reason names to our ErrorReason enum variants
REASON_TO_ENUM = {
    "Item Not Found": "Item_Not_Found",
    "Object Not Found": "Item_Not_Found",  # alias
    "Response Too Large": "Response_Too_Large",
    "Authentication Not Successful": "Authentication_Not_Successful",
    "Invalid Message": "Invalid_Message",
    "Operation Not Supported": "Operation_Not_Supported",
    "Missing Data": "Missing_Data",
    "Invalid Field": "Invalid_Field",
    "Feature Not Supported": "Feature_Not_Supported",
    "Permission Denied": "Permission_Denied",
    "Object Archived": "Object_Archived",
    "Key Format Type Not Supported": "Key_Format_Type_Not_Supported",
    "Object Already Exists": "Object_Already_Exists",
    "Usage Limit Exceeded": "Usage_Limit_Exceeded",
    "Read Only Attribute": "Read_Only_Attribute",
    "Attribute Read Only": "Read_Only_Attribute",
    "Attribute Single Valued": "Attribute_Single_Valued",
    "Bad Cryptographic Parameters": "Bad_Cryptographic_Parameters",
    "Internal Server Error": "Internal_Server_Error",
    "Invalid Attribute": "Invalid_Attribute",
    "Invalid Attribute Value": "Invalid_Attribute_Value",
    "Invalid Object Type": "Invalid_Object_Type",
    "Object Destroyed": "Object_Destroyed",
    "Wrong Key Lifecycle State": "Wrong_Key_Lifecycle_State",
    "Constraint Violation": "Constraint_Violation",
    "General Failure": "General_Failure",
    "Cryptographic Failure": "Cryptographic_Failure",
    "Illegal Operation": "Illegal_Operation",
    "Incompatible Cryptographic Usage Mask": "Incompatible_Cryptographic_Usage_Mask",
    "Key Value Not Present": "Key_Value_Not_Present",
    "Non Unique Name Attribute": "Non_Unique_Name_Attribute",
    "Unsupported Attribute": "Unsupported_Attribute",
    "Unsupported Cryptographic Parameters": "Unsupported_Cryptographic_Parameters",
    "Missing Initialization Vector": "Missing_Initialization_Vector",
    "Attestation Failed": "Attestation_Failed",
    "Attestation Required": "Attestation_Required",
    "Protection Storage Unavailable": "Protection_Storage_Unavailable",
    "Server Limit Exceeded": "Server_Limit_Exceeded",
    "Invalid Correlation Value": "Invalid_Correlation_Value",
    "Sensitive": "Sensitive",
}


def load_extracted_errors(json_path: str) -> dict:
    """Load the extracted KMIP errors JSON."""
    with open(json_path, "r") as f:
        return json.load(f)


def scan_existing_vectors(vectors_dir: str) -> dict:
    """Scan existing negative test vectors and return coverage info."""
    coverage = {}  # operation -> set of tested error patterns

    for root, dirs, files in os.walk(vectors_dir):
        if "manifest.toml" not in files:
            continue
        manifest_path = os.path.join(root, "manifest.toml")
        with open(manifest_path, "r") as f:
            content = f.read()

        # Extract operations used in this vector
        operations = re.findall(r'^operation\s*=\s*"(\w+)"', content, re.MULTILINE)
        # Extract error assertions
        error_reasons = re.findall(r'assert_error_reason\s*=\s*"([^"]+)"', content)
        error_contains = re.findall(r'assert_error_contains\s*=\s*"([^"]+)"', content)

        # The last operation in the vector is typically the one being tested for errors
        # (earlier operations are setup steps)
        if operations:
            # Find which step has assert_success = false
            steps = content.split("[[steps]]")
            for step in steps:
                if "assert_success = false" in step:
                    op_match = re.search(r'operation\s*=\s*"(\w+)"', step)
                    if op_match:
                        op = op_match.group(1)
                        if op not in coverage:
                            coverage[op] = []
                        entry = {
                            "vector_path": os.path.relpath(root, vectors_dir),
                        }
                        if error_reasons:
                            entry["error_reason"] = error_reasons[-1]
                        if error_contains:
                            entry["error_contains"] = error_contains[-1]
                        coverage[op].append(entry)

    return coverage


def map_vector_op_to_spec_op(vector_op: str) -> str:
    """Map a vector operation name (e.g. 'CreateKeyPair') to spec name ('Create Key Pair')."""
    # CamelCase to space-separated
    mapping = {
        "Activate": "Activate",
        "Certify": "Certify",
        "Check": "Check",
        "Create": "Create",
        "CreateKeyPair": "Create Key Pair",
        "Decrypt": "Decrypt",
        "DeriveKey": "Derive Key",
        "Destroy": "Destroy",
        "DiscoverVersions": "Discover Versions",
        "Encrypt": "Encrypt",
        "Export": "Export",
        "Get": "Get",
        "GetAttributes": "Get Attributes",
        "GetAttributeList": "Get Attribute List",
        "Hash": "HASH",
        "Import": "Import",
        "Locate": "Locate",
        "Mac": "MAC",
        "MAC": "MAC",
        "MACVerify": "MAC Verify",
        "MacVerify": "MAC Verify",
        "ModifyAttribute": "Modify Attribute",
        "SetAttribute": "Set Attribute",
        "DeleteAttribute": "Delete Attribute",
        "AddAttribute": "Add Attribute",
        "Query": "Query",
        "Register": "Register",
        "Revoke": "Revoke",
        "ReCertify": "Re-certify",
        "ReKey": "Re-key",
        "ReKeyKeyPair": "Re-key Key Pair",
        "RNGRetrieve": "RNG Retrieve",
        "RNGSeed": "RNG Seed",
        "Sign": "Sign",
        "SignatureVerify": "Signature Verify",
        "Validate": "Validate",
    }
    return mapping.get(vector_op, vector_op)


def generate_coverage_report(
    extracted: dict,
    vector_coverage: dict,
    output_path: str,
):
    """Generate a markdown coverage report."""
    unified = extracted["unified"]

    lines = []
    lines.append("# KMIP Error Coverage Report\n")
    lines.append(f"Generated from {len(extracted['metadata']['versions_parsed'])} spec versions.\n")
    lines.append("")

    # Map vector coverage to spec operation names
    spec_coverage = {}
    for vec_op, entries in vector_coverage.items():
        spec_op = map_vector_op_to_spec_op(vec_op)
        if spec_op not in spec_coverage:
            spec_coverage[spec_op] = []
        spec_coverage[spec_op].extend(entries)

    total_required = 0
    total_covered = 0
    total_untestable = 0
    gaps = []

    lines.append("## Per-Operation Coverage\n")
    lines.append("")

    for op_name in sorted(IMPLEMENTED_OPERATIONS.keys()):
        if op_name not in unified:
            continue

        spec_reasons = set(unified[op_name]["result_reasons"])
        testable_reasons = spec_reasons - UNTESTABLE_REASONS
        untestable = spec_reasons & UNTESTABLE_REASONS

        # Check what's covered
        covered_reasons = set()
        if op_name in spec_coverage:
            for entry in spec_coverage[op_name]:
                # Try to match error_reason to spec reasons
                if "error_reason" in entry:
                    enum_val = entry["error_reason"]
                    # Reverse-map enum to spec name
                    for spec_name, enum_name in REASON_TO_ENUM.items():
                        if enum_name == enum_val and spec_name in testable_reasons:
                            covered_reasons.add(spec_name)
                # error_contains gives partial coverage - mark as covered if we can match
                if "error_contains" in entry:
                    pattern = entry["error_contains"].lower()
                    for reason in testable_reasons:
                        reason_lower = reason.lower().replace(" ", "_")
                        # Heuristic matching
                        if pattern in reason_lower or reason_lower in pattern:
                            covered_reasons.add(reason)

        missing = testable_reasons - covered_reasons
        total_required += len(testable_reasons)
        total_covered += len(covered_reasons)
        total_untestable += len(untestable)

        if missing:
            pct = (len(covered_reasons) / len(testable_reasons) * 100) if testable_reasons else 100
            lines.append(f"### {op_name} ({len(covered_reasons)}/{len(testable_reasons)} covered, {pct:.0f}%)\n")
            lines.append("")
            lines.append("| Reason | Status |")
            lines.append("|--------|--------|")
            for reason in sorted(testable_reasons):
                status = "✅ Covered" if reason in covered_reasons else "❌ **MISSING**"
                lines.append(f"| {reason} | {status} |")
            if untestable:
                lines.append("")
                lines.append(f"*Untestable ({len(untestable)}): {', '.join(sorted(untestable))}*")
            lines.append("")
            gaps.append({
                "operation": op_name,
                "missing_reasons": sorted(missing),
                "testable_total": len(testable_reasons),
                "covered": len(covered_reasons),
            })

    # Summary
    pct = (total_covered / total_required * 100) if total_required else 100
    summary = [
        "## Summary\n",
        "",
        f"- **Total testable error conditions**: {total_required}",
        f"- **Currently covered**: {total_covered} ({pct:.1f}%)",
        f"- **Missing**: {total_required - total_covered}",
        f"- **Untestable (spec-only)**: {total_untestable}",
        "",
        "## Gap List (for test vector generation)\n",
        "",
    ]

    for gap in sorted(gaps, key=lambda g: -len(g["missing_reasons"])):
        summary.append(f"### {gap['operation']} — {len(gap['missing_reasons'])} missing")
        summary.append("")
        for reason in gap["missing_reasons"]:
            enum_name = REASON_TO_ENUM.get(reason, reason.replace(" ", "_"))
            summary.append(f"- `{enum_name}` ({reason})")
        summary.append("")

    # Insert summary at the top of the report
    lines = lines[:3] + summary + ["---\n", ""] + lines[3:]

    with open(output_path, "w") as f:
        f.write("\n".join(lines))

    # Also write a JSON gaps file for the generator script
    gaps_json_path = output_path.replace(".md", "_gaps.json")
    with open(gaps_json_path, "w") as f:
        json.dump(gaps, f, indent=2)

    return total_required, total_covered, gaps


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(script_dir)

    extracted_path = os.path.join(script_dir, "kmip_errors_extracted.json")
    vectors_dir = os.path.join(repo_root, "test_data", "vectors", "negative")
    output_path = os.path.join(script_dir, "kmip_error_coverage.md")

    if not os.path.exists(extracted_path):
        print("Error: Run extract_kmip_errors.py first", file=sys.stderr)
        sys.exit(1)

    print("Loading extracted errors...", file=sys.stderr)
    extracted = load_extracted_errors(extracted_path)

    print("Scanning existing test vectors...", file=sys.stderr)
    vector_coverage = scan_existing_vectors(vectors_dir)
    print(f"  Found coverage for {len(vector_coverage)} operations:", file=sys.stderr)
    for op, entries in sorted(vector_coverage.items()):
        print(f"    {op}: {len(entries)} vector(s)", file=sys.stderr)

    print("\nGenerating coverage report...", file=sys.stderr)
    total_req, total_cov, gaps = generate_coverage_report(
        extracted, vector_coverage, output_path
    )

    print(f"\nReport written to: {output_path}", file=sys.stderr)
    print(f"Coverage: {total_cov}/{total_req} ({total_cov/total_req*100:.1f}%)", file=sys.stderr)
    print(f"Gaps: {len(gaps)} operations need more vectors", file=sys.stderr)
    print(f"Gaps JSON: {output_path.replace('.md', '_gaps.json')}", file=sys.stderr)


if __name__ == "__main__":
    main()
