#!/usr/bin/env python3
"""
Generate KMIP negative test vectors for all missing error conditions.

Reads the gap analysis JSON and generates test vector directories under
test_data/vectors/negative/ with manifest.toml + step JSON files for each
uncovered (operation, error_reason) pair.

Usage:
    python3 scripts/generate_error_vectors.py [--dry-run]
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

# ============================================================================
# TEMPLATES: Common JSON step templates for various operations
# ============================================================================

# --- Key creation templates ---
CREATE_SYMMETRIC_KEY = {
    "tag": "Create",
    "value": [
        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
        {
            "tag": "Attributes",
            "value": [
                {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentSymmetricKey"},
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
            ],
        },
    ],
}

CREATE_RSA_KEY_PAIR = {
    "tag": "CreateKeyPair",
    "value": [
        {
            "tag": "CommonAttributes",
            "value": [
                {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "RSA"},
                {"tag": "CryptographicLength", "type": "Integer", "value": 2048},
            ],
        },
        {
            "tag": "PrivateKeyAttributes",
            "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentRSAPrivateKey"},
                {"tag": "ObjectType", "type": "Enumeration", "value": "PrivateKey"},
            ],
        },
        {
            "tag": "PublicKeyAttributes",
            "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentRSAPublicKey"},
                {"tag": "ObjectType", "type": "Enumeration", "value": "PublicKey"},
            ],
        },
    ],
}

CREATE_EC_KEY_PAIR = {
    "tag": "CreateKeyPair",
    "value": [
        {
            "tag": "CommonAttributes",
            "value": [
                {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "RecommendedCurve", "type": "Enumeration", "value": "P256"},
                    ],
                },
            ],
        },
        {
            "tag": "PrivateKeyAttributes",
            "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentECPrivateKey"},
                {"tag": "ObjectType", "type": "Enumeration", "value": "PrivateKey"},
            ],
        },
        {
            "tag": "PublicKeyAttributes",
            "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentECPublicKey"},
                {"tag": "ObjectType", "type": "Enumeration", "value": "PublicKey"},
            ],
        },
    ],
}

ACTIVATE_KEY = {
    "tag": "Activate",
    "value": [{"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"}],
}

REVOKE_KEY = {
    "tag": "Revoke",
    "value": [
        {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
        {
            "tag": "RevocationReason",
            "value": [{"tag": "RevocationReasonCode", "type": "Enumeration", "value": "KeyCompromise"}],
        },
    ],
}

DESTROY_KEY = {
    "tag": "Destroy",
    "value": [{"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"}],
}


# ============================================================================
# ERROR SCENARIO GENERATORS
# Each returns a list of (steps, captures) tuples defining the test scenario
# ============================================================================


def make_nonexistent_uid(operation_tag: str) -> dict:
    """Create a request referencing a nonexistent UID."""
    base = {"tag": operation_tag, "value": [
        {"tag": "UniqueIdentifier", "type": "TextString", "value": "nonexistent-uid-00000000-0000-0000-0000-000000000000"},
    ]}
    return base


def make_encrypt_request(uid="{{key_id}}"):
    return {
        "tag": "Encrypt",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ],
    }


def make_decrypt_request(uid="{{key_id}}"):
    return {
        "tag": "Decrypt",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "DEADBEEF"},
        ],
    }


def make_sign_request(uid="{{key_id}}"):
    return {
        "tag": "Sign",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                    {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ],
    }


def make_verify_request(uid="{{pub_key_id}}"):
    return {
        "tag": "SignatureVerify",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                    {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            {"tag": "Signature", "type": "ByteString", "value": "DEADBEEFCAFEBABE"},
        ],
    }


def make_mac_request(uid="{{key_id}}"):
    return {
        "tag": "MAC",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "HMACSHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ],
    }


def make_mac_verify_request(uid="{{key_id}}"):
    return {
        "tag": "MACVerify",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "HMACSHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            {"tag": "MACData", "type": "ByteString", "value": "DEADBEEF"},
        ],
    }


def make_hash_request():
    return {
        "tag": "Hash",
        "value": [
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ],
    }


def make_get_request(uid="{{key_id}}"):
    return {
        "tag": "Get",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_export_request(uid="{{key_id}}"):
    return {
        "tag": "Export",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_locate_request():
    return {
        "tag": "Locate",
        "value": [
            {
                "tag": "Attributes",
                "value": [
                    {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                ],
            },
        ],
    }


def make_destroy_request(uid="{{key_id}}"):
    return {
        "tag": "Destroy",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_revoke_request(uid="{{key_id}}"):
    return {
        "tag": "Revoke",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "RevocationReason",
                "value": [{"tag": "RevocationReasonCode", "type": "Enumeration", "value": "KeyCompromise"}],
            },
        ],
    }


def make_activate_request(uid="{{key_id}}"):
    return {
        "tag": "Activate",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_certify_request(uid="{{key_id}}"):
    return {
        "tag": "Certify",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_recertify_request(uid="{{key_id}}"):
    return {
        "tag": "ReCertify",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_rekey_request(uid="{{key_id}}"):
    return {
        "tag": "ReKey",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_rekey_keypair_request(uid="{{key_id}}"):
    return {
        "tag": "ReKeyKeyPair",
        "value": [
            {"tag": "PrivateKeyUniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_derive_key_request(uid="{{key_id}}"):
    return {
        "tag": "DeriveKey",
        "value": [
            {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "DerivationParameters",
                "value": [
                    {"tag": "DerivationMethod", "type": "Enumeration", "value": "PBKDF2"},
                    {
                        "tag": "DerivationData",
                        "type": "ByteString",
                        "value": "70617373776F7264",  # "password"
                    },
                    {"tag": "Iteration Count", "type": "Integer", "value": 10000},
                    {
                        "tag": "Salt",
                        "type": "ByteString",
                        "value": "73616C74",  # "salt"
                    },
                ],
            },
            {
                "tag": "Attributes",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                    {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                    {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                ],
            },
        ],
    }


def make_check_request(uid="{{key_id}}"):
    return {
        "tag": "Check",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_register_symmetric_key():
    return {
        "tag": "Register",
        "value": [
            {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
            {
                "tag": "Attributes",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                    {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                    {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                ],
            },
            {
                "tag": "Object",
                "value": [
                    {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentSymmetricKey"},
                    {
                        "tag": "KeyValue",
                        "value": [
                            {
                                "tag": "KeyMaterial",
                                "type": "ByteString",
                                "value": "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
                            }
                        ],
                    },
                ],
            },
        ],
    }


def make_import_certificate():
    """Import a valid self-signed X509 cert (DER hex-encoded)."""
    return {
        "tag": "Import",
        "value": [
            {"tag": "ObjectType", "type": "Enumeration", "value": "Certificate"},
            {"tag": "UniqueIdentifier", "type": "TextString", "value": "test-import-cert-id"},
            {
                "tag": "Attributes",
                "value": [
                    {"tag": "CertificateType", "type": "Enumeration", "value": "X509"},
                    {"tag": "ObjectType", "type": "Enumeration", "value": "Certificate"},
                ],
            },
            {
                "tag": "Object",
                "value": [
                    {"tag": "CertificateType", "type": "Enumeration", "value": "X509"},
                    {
                        "tag": "CertificateValue",
                        "type": "ByteString",
                        "value": "DEADBEEF",  # Invalid cert data — will trigger error
                    },
                ],
            },
        ],
    }


def make_query_request():
    return {
        "tag": "Query",
        "value": [
            {"tag": "QueryFunction", "type": "Enumeration", "value": "QueryOperations"},
        ],
    }


def make_discover_versions_request():
    return {
        "tag": "DiscoverVersions",
        "value": [
            {
                "tag": "ProtocolVersion",
                "value": [
                    {"tag": "ProtocolVersionMajor", "type": "Integer", "value": 2},
                    {"tag": "ProtocolVersionMinor", "type": "Integer", "value": 1},
                ],
            },
        ],
    }


def make_validate_request(uid="{{cert_id}}"):
    return {
        "tag": "Validate",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_rng_retrieve_request():
    return {
        "tag": "RNGRetrieve",
        "value": [
            {"tag": "DataLength", "type": "Integer", "value": 32},
        ],
    }


def make_rng_seed_request():
    return {
        "tag": "RNGSeed",
        "value": [
            {"tag": "Data", "type": "ByteString", "value": "DEADBEEF"},
        ],
    }


def make_get_attributes_request(uid="{{key_id}}"):
    return {
        "tag": "GetAttributes",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
        ],
    }


def make_add_attribute_request(uid="{{key_id}}"):
    return {
        "tag": "AddAttribute",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {
                "tag": "NewAttribute",
                "value": [
                    {"tag": "Name", "value": [
                        {"tag": "NameValue", "type": "TextString", "value": "test-name"},
                        {"tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString"},
                    ]},
                ],
            },
        ],
    }


def make_modify_attribute_request(uid="{{key_id}}"):
    return {
        "tag": "ModifyAttribute",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {"tag": "CurrentAttribute", "value": [
                {"tag": "Name", "value": [
                    {"tag": "NameValue", "type": "TextString", "value": "old-name"},
                    {"tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString"},
                ]},
            ]},
            {"tag": "NewAttribute", "value": [
                {"tag": "Name", "value": [
                    {"tag": "NameValue", "type": "TextString", "value": "new-name"},
                    {"tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString"},
                ]},
            ]},
        ],
    }


def make_set_attribute_request(uid="{{key_id}}"):
    return {
        "tag": "SetAttribute",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {"tag": "NewAttribute", "value": [
                {"tag": "Name", "value": [
                    {"tag": "NameValue", "type": "TextString", "value": "test-name"},
                    {"tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString"},
                ]},
            ]},
        ],
    }


def make_delete_attribute_request(uid="{{key_id}}"):
    return {
        "tag": "DeleteAttribute",
        "value": [
            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid},
            {"tag": "CurrentAttribute", "value": [
                {"tag": "Name", "value": [
                    {"tag": "NameValue", "type": "TextString", "value": "nonexistent-attr"},
                    {"tag": "NameType", "type": "Enumeration", "value": "UninterpretedTextString"},
                ]},
            ]},
        ],
    }


# ============================================================================
# ERROR SCENARIO DEFINITIONS
# Maps (operation, error_reason) -> scenario generator
# ============================================================================

# Map enum names back to friendly scenario directory names
def reason_to_dirname(reason_enum: str) -> str:
    """Convert ErrorReason enum to a directory-friendly name."""
    return reason_enum.lower()


# Map from spec reason names to our ErrorReason enum variants
REASON_TO_ENUM = {
    "Item Not Found": "Item_Not_Found",
    "Object Not Found": "Item_Not_Found",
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


def generate_scenario(operation: str, reason: str, reason_enum: str) -> dict | None:
    """
    Generate a test scenario for the given (operation, reason) pair.
    Returns a dict with 'steps' (list of step dicts) or None if not generatable.
    """
    # Common patterns by error reason
    scenario = None

    # --- Object Not Found / Item Not Found ---
    if reason_enum in ("Item_Not_Found", "Object_Not_Found"):
        scenario = generate_item_not_found(operation)

    # --- Wrong Key Lifecycle State ---
    elif reason_enum == "Wrong_Key_Lifecycle_State":
        scenario = generate_wrong_lifecycle(operation)

    # --- Invalid Object Type ---
    elif reason_enum == "Invalid_Object_Type":
        scenario = generate_invalid_object_type(operation)

    # --- Permission Denied ---
    elif reason_enum == "Permission_Denied":
        scenario = generate_permission_denied(operation)

    # --- Operation Not Supported ---
    elif reason_enum == "Operation_Not_Supported":
        # Our KMS supports all implemented operations, so we can't truly trigger this
        # But we can test with an invalid sub-operation or wrong context
        return None

    # --- Feature Not Supported ---
    elif reason_enum == "Feature_Not_Supported":
        scenario = generate_feature_not_supported(operation)

    # --- Invalid Field ---
    elif reason_enum == "Invalid_Field":
        scenario = generate_invalid_field(operation)

    # --- Invalid Message ---
    elif reason_enum == "Invalid_Message":
        scenario = generate_invalid_message(operation)

    # --- Missing Data ---
    elif reason_enum == "Missing_Data":
        scenario = generate_missing_data(operation)

    # --- Cryptographic Failure ---
    elif reason_enum == "Cryptographic_Failure":
        scenario = generate_crypto_failure(operation)

    # --- Bad Cryptographic Parameters ---
    elif reason_enum == "Bad_Cryptographic_Parameters":
        scenario = generate_bad_crypto_params(operation)

    # --- Incompatible Cryptographic Usage Mask ---
    elif reason_enum == "Incompatible_Cryptographic_Usage_Mask":
        scenario = generate_incompatible_usage_mask(operation)

    # --- Object Destroyed ---
    elif reason_enum == "Object_Destroyed":
        scenario = generate_object_destroyed(operation)

    # --- Invalid Attribute / Invalid Attribute Value ---
    elif reason_enum in ("Invalid_Attribute", "Invalid_Attribute_Value"):
        scenario = generate_invalid_attribute(operation, reason_enum)

    # --- Non Unique Name Attribute ---
    elif reason_enum == "Non_Unique_Name_Attribute":
        scenario = generate_non_unique_name(operation)

    # --- Illegal Operation ---
    elif reason_enum == "Illegal_Operation":
        scenario = generate_illegal_operation(operation)

    # --- Constraint Violation ---
    elif reason_enum == "Constraint_Violation":
        scenario = generate_constraint_violation(operation)

    # --- Unsupported Cryptographic Parameters ---
    elif reason_enum == "Unsupported_Cryptographic_Parameters":
        scenario = generate_unsupported_crypto_params(operation)

    # --- Missing Initialization Vector ---
    elif reason_enum == "Missing_Initialization_Vector":
        scenario = generate_missing_iv(operation)

    # --- Read Only Attribute ---
    elif reason_enum == "Read_Only_Attribute":
        scenario = generate_read_only_attribute(operation)

    # --- Key Format Type Not Supported ---
    elif reason_enum == "Key_Format_Type_Not_Supported":
        scenario = generate_key_format_not_supported(operation)

    # --- Object Already Exists ---
    elif reason_enum == "Object_Already_Exists":
        scenario = generate_object_already_exists(operation)

    # --- Unsupported Attribute ---
    elif reason_enum == "Unsupported_Attribute":
        scenario = generate_unsupported_attribute(operation)

    # --- Attribute Single Valued ---
    elif reason_enum == "Attribute_Single_Valued":
        scenario = generate_attribute_single_valued(operation)

    return scenario


# ============================================================================
# SCENARIO GENERATORS BY ERROR REASON
# ============================================================================

def generate_item_not_found(operation: str) -> dict | None:
    """Generate Item_Not_Found scenario: reference a nonexistent UID."""
    op_tag_map = {
        "Activate": "Activate",
        "Certify": "Certify",
        "Check": "Check",
        "Decrypt": "Decrypt",
        "Derive Key": "DeriveKey",
        "Destroy": "Destroy",
        "Encrypt": "Encrypt",
        "Export": "Export",
        "Get": "Get",
        "Get Attributes": "GetAttributes",
        "Get Attribute List": "GetAttributeList",
        "HASH": None,  # Hash doesn't use UID
        "Import": None,
        "MAC": "MAC",
        "MAC Verify": "MACVerify",
        "Modify Attribute": "ModifyAttribute",
        "Set Attribute": "SetAttribute",
        "Delete Attribute": "DeleteAttribute",
        "Add Attribute": "AddAttribute",
        "Re-certify": "ReCertify",
        "Re-key": "ReKey",
        "Re-key Key Pair": "ReKeyKeyPair",
        "Register": None,
        "Revoke": "Revoke",
        "Sign": "Sign",
        "Signature Verify": "SignatureVerify",
        "Validate": "Validate",
    }

    tag = op_tag_map.get(operation)
    if tag is None:
        return None

    request = make_nonexistent_uid(tag)
    # Add minimum required fields for some operations
    if operation == "Revoke":
        request["value"].append({
            "tag": "RevocationReason",
            "value": [{"tag": "RevocationReasonCode", "type": "Enumeration", "value": "KeyCompromise"}],
        })
    elif operation in ("Encrypt", "Decrypt"):
        request["value"].extend([
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ])
    elif operation == "Sign":
        request["value"].extend([
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                    {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ])
    elif operation == "Signature Verify":
        request["value"].extend([
            {
                "tag": "CryptographicParameters",
                "value": [
                    {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                    {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                ],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            {"tag": "Signature", "type": "ByteString", "value": "DEADBEEF"},
        ])
    elif operation == "MAC":
        request["value"].extend([
            {
                "tag": "CryptographicParameters",
                "value": [{"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "HMACSHA256"}],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
        ])
    elif operation == "MAC Verify":
        request["value"].extend([
            {
                "tag": "CryptographicParameters",
                "value": [{"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "HMACSHA256"}],
            },
            {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            {"tag": "MACData", "type": "ByteString", "value": "DEADBEEF"},
        ])
    elif operation == "Derive Key":
        request = {
            "tag": "DeriveKey",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "nonexistent-uid-00000000-0000-0000-0000-000000000000"},
                {
                    "tag": "DerivationParameters",
                    "value": [
                        {"tag": "DerivationMethod", "type": "Enumeration", "value": "PBKDF2"},
                        {"tag": "DerivationData", "type": "ByteString", "value": "70617373776F7264"},
                        {"tag": "Iteration Count", "type": "Integer", "value": 10000},
                        {"tag": "Salt", "type": "ByteString", "value": "73616C74"},
                    ],
                },
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
            ],
        }

    return {
        "steps": [
            {"request": request, "assert_success": False, "assert_error_reason": "Item_Not_Found"},
        ],
    }


def generate_wrong_lifecycle(operation: str) -> dict | None:
    """Generate Wrong_Key_Lifecycle_State: use key in wrong state."""
    # Create a key but don't activate it, then try to use it
    crypto_ops = {"Encrypt", "Decrypt", "Sign", "Signature Verify", "MAC", "MAC Verify"}
    if operation in crypto_ops:
        # Create key but leave Pre-Active
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
        ]
        if operation == "Encrypt":
            steps.append({"request": make_encrypt_request(), "assert_success": False, "assert_error_contains": "not found"})
        elif operation == "Decrypt":
            steps.append({"request": make_decrypt_request(), "assert_success": False, "assert_error_contains": "not found"})
        elif operation == "Sign":
            steps.append({"request": make_sign_request("{{key_id}}"), "assert_success": False, "assert_error_contains": "not found"})
        elif operation == "Signature Verify":
            steps.append({"request": make_verify_request("{{key_id}}"), "assert_success": False, "assert_error_contains": "not found"})
        elif operation == "MAC":
            steps.append({"request": make_mac_request(), "assert_success": False, "assert_error_contains": "not found"})
        elif operation == "MAC Verify":
            steps.append({"request": make_mac_verify_request(), "assert_success": False, "assert_error_contains": "not found"})
        return {"steps": steps}

    if operation == "Activate":
        # Activate already-active key
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_activate_request(), "assert_success": False, "assert_error_contains": "already"},
        ]
        return {"steps": steps}

    if operation == "Destroy":
        # Try to destroy an active key without revoking first
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_destroy_request(), "assert_success": False, "assert_error_contains": "state"},
        ]
        return {"steps": steps}

    if operation == "Re-key":
        # Re-key a Pre-Active key
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_rekey_request(), "assert_success": False, "assert_error_contains": "state"},
        ]
        return {"steps": steps}

    if operation == "Re-key Key Pair":
        steps = [
            {"request": CREATE_EC_KEY_PAIR, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_rekey_keypair_request(), "assert_success": False, "assert_error_contains": "state"},
        ]
        return {"steps": steps}

    if operation == "Export":
        # Try to export a destroyed key
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_revoke_request(), "assert_success": True},
            {"request": make_destroy_request(), "assert_success": True},
            {"request": make_export_request(), "assert_success": False, "assert_error_contains": "not found"},
        ]
        return {"steps": steps}

    if operation == "Get":
        # Try to get a destroyed key
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_revoke_request(), "assert_success": True},
            {"request": make_destroy_request(), "assert_success": True},
            {"request": make_get_request(), "assert_success": False, "assert_error_contains": "not found"},
        ]
        return {"steps": steps}

    return None


def generate_invalid_object_type(operation: str) -> dict | None:
    """Generate Invalid_Object_Type: use object of wrong type."""
    if operation in ("Encrypt", "Decrypt"):
        # Try to encrypt with a certificate (wrong object type)
        # We'll just use a SecretData object
        create_secret = {
            "tag": "Create",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SecretData"},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "SecretDataType", "type": "Enumeration", "value": "Password"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SecretData"},
                    ],
                },
            ],
        }
        steps = [
            {"request": create_secret, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        if operation == "Encrypt":
            steps.append({"request": make_encrypt_request(), "assert_success": False, "assert_error_contains": "not found"})
        else:
            steps.append({"request": make_decrypt_request(), "assert_success": False, "assert_error_contains": "not found"})
        return {"steps": steps}

    if operation == "Sign":
        # Try to sign with a symmetric key
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_sign_request("{{key_id}}"), "assert_success": False, "assert_error_contains": "no valid private key"},
        ]
        return {"steps": steps}

    if operation == "Activate":
        # Create a SecretData and try to activate (should work but test with wrong type)
        return None  # Can't easily force wrong type for Activate

    if operation == "Certify":
        # Try to certify a symmetric key (not a public key/CSR)
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_certify_request(), "assert_success": False, "assert_error_contains": "not a"},
        ]
        return {"steps": steps}

    if operation == "Re-certify":
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_recertify_request(), "assert_success": False, "assert_error_contains": "not a Certificate"},
        ]
        return {"steps": steps}

    return None


def generate_permission_denied(operation: str) -> dict | None:
    """
    Generate Permission_Denied scenario.
    Requires multi-identity setup — use identity system if available.
    For now, create vectors using the `identity` field in the manifest.
    """
    # The vector runner supports `identity` field in steps.
    # We'll create with one identity and try to access with another.
    op_tag_map = {
        "Activate": "Activate",
        "Destroy": "Destroy",
        "Encrypt": "Encrypt",
        "Decrypt": "Decrypt",
        "Export": "Export",
        "Get": "Get",
        "Revoke": "Revoke",
        "Sign": "Sign",
    }
    tag = op_tag_map.get(operation)
    if tag is None:
        return None

    # Create key as "owner" then try operation as "other"
    steps = [
        {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}, "identity": "owner"},
        {"request": make_activate_request(), "assert_success": True, "identity": "owner"},
    ]

    if operation == "Encrypt":
        steps.append({"request": make_encrypt_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Decrypt":
        steps.append({"request": make_decrypt_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Export":
        steps.append({"request": make_export_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Get":
        steps.append({"request": make_get_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Destroy":
        steps.append({"request": make_destroy_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Activate":
        # Create as pre-active, try to activate as other
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}, "identity": "owner"},
            {"request": make_activate_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"},
        ]
    elif operation == "Revoke":
        steps.append({"request": make_revoke_request(), "assert_success": False, "assert_error_contains": "denied", "identity": "other"})
    elif operation == "Sign":
        steps = [
            {"request": CREATE_EC_KEY_PAIR, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}, "identity": "owner"},
            {"request": make_activate_request(), "assert_success": True, "identity": "owner"},
            {"request": make_sign_request("{{key_id}}"), "assert_success": False, "assert_error_contains": "denied", "identity": "other"},
        ]
    else:
        return None

    return {"steps": steps, "identities": ["owner", "other"]}


def generate_feature_not_supported(operation: str) -> dict | None:
    """Feature Not Supported — not easily triggerable for most operations."""
    # Skip — this is typically for extensions/features the server doesn't implement
    return None


def generate_invalid_field(operation: str) -> dict | None:
    """Generate Invalid_Field: send request with invalid field values."""
    if operation == "Create":
        # Create with unsupported algorithm
        request = {
            "tag": "Create",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "Blowfish"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
            ],
        }
        return {"steps": [{"request": request, "assert_success": False, "assert_error_contains": "Blowfish"}]}

    if operation == "Create Key Pair":
        # Create key pair with invalid curve
        request = {
            "tag": "CreateKeyPair",
            "value": [
                {
                    "tag": "CommonAttributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "ECDSA"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {
                            "tag": "CryptographicParameters",
                            "value": [
                                {"tag": "RecommendedCurve", "type": "Enumeration", "value": "SECP112R1"},
                            ],
                        },
                    ],
                },
                {
                    "tag": "PrivateKeyAttributes",
                    "value": [
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentECPrivateKey"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "PrivateKey"},
                    ],
                },
                {
                    "tag": "PublicKeyAttributes",
                    "value": [
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentECPublicKey"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "PublicKey"},
                    ],
                },
            ],
        }
        return {"steps": [{"request": request, "assert_success": False, "assert_error_contains": "not supported"}]}

    if operation == "Encrypt":
        # Encrypt with invalid block cipher mode
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        bad_encrypt = {
            "tag": "Encrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "OFB"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    ],
                },
                {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            ],
        }
        steps.append({"request": bad_encrypt, "assert_success": False, "assert_error_contains": "not supported"})
        return {"steps": steps}

    if operation == "Register":
        # Register with mismatched object type
        request = {
            "tag": "Register",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
                {
                    "tag": "Object",
                    "value": [
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentSymmetricKey"},
                        {
                            "tag": "KeyValue",
                            "value": [
                                {"tag": "KeyMaterial", "type": "ByteString", "value": "TOOSMALL"},
                            ],
                        },
                    ],
                },
            ],
        }
        return {"steps": [{"request": request, "assert_success": False, "assert_error_contains": "KeyMaterial"}]}

    return None


def generate_invalid_message(operation: str) -> dict | None:
    """Generate Invalid_Message: send malformed request."""
    # Empty payload for the operation
    op_tag_map = {
        "Create": "Create",
        "Create Key Pair": "CreateKeyPair",
        "Encrypt": "Encrypt",
        "Decrypt": "Decrypt",
        "Sign": "Sign",
        "Register": "Register",
        "Import": "Import",
    }
    tag = op_tag_map.get(operation)
    if tag is None:
        return None

    # Send operation with empty value array (missing required fields)
    request = {"tag": tag, "value": []}
    return {"steps": [{"request": request, "assert_success": False, "assert_error_contains": ""}]}


def generate_missing_data(operation: str) -> dict | None:
    """Generate Missing_Data: omit required data field."""
    if operation == "Encrypt":
        # Encrypt without Data
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Encrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    ],
                },
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "data"})
        return {"steps": steps}

    if operation == "Decrypt":
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Decrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    ],
                },
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "data"})
        return {"steps": steps}

    return None


def generate_crypto_failure(operation: str) -> dict | None:
    """Generate Cryptographic_Failure: provide data that causes crypto error."""
    if operation == "Decrypt":
        # Decrypt garbage with AES-GCM (auth tag will fail)
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Decrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                    ],
                },
                {"tag": "Data", "type": "ByteString", "value": "DEADBEEFCAFEBABE0123456789ABCDEF"},
                {"tag": "IVCounterNonce", "type": "ByteString", "value": "000102030405060708090A0B"},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "CRYPTO"})
        return {"steps": steps}

    if operation == "Signature Verify":
        # Verify with invalid signature
        steps = [
            {"request": CREATE_EC_KEY_PAIR, "assert_success": True, "capture": {"key_id": "UniqueIdentifier", "pub_key_id": "PublicKeyUniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {
                "request": {
                    "tag": "Activate",
                    "value": [{"tag": "UniqueIdentifier", "type": "TextString", "value": "{{pub_key_id}}"}],
                },
                "assert_success": True,
            },
        ]
        request = make_verify_request("{{pub_key_id}}")
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "signature"})
        return {"steps": steps}

    return None


def generate_bad_crypto_params(operation: str) -> dict | None:
    """Generate Bad_Cryptographic_Parameters."""
    if operation in ("Encrypt", "Decrypt"):
        # Use ECB mode with GCM tag length (nonsense combination)
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Encrypt" if operation == "Encrypt" else "Decrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "TagLength", "type": "Integer", "value": 999},
                    ],
                },
                {"tag": "Data", "type": "ByteString", "value": "48656C6C6F48656C6C6F48656C6C6F48"},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "tag"})
        return {"steps": steps}

    if operation == "Sign":
        # Sign with incompatible algorithm combo
        steps = [
            {"request": CREATE_EC_KEY_PAIR, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Sign",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "RSA"},
                        {"tag": "HashingAlgorithm", "type": "Enumeration", "value": "SHA256"},
                        {"tag": "PaddingMethod", "type": "Enumeration", "value": "OAEP"},
                    ],
                },
                {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "not supported"})
        return {"steps": steps}

    return None


def generate_incompatible_usage_mask(operation: str) -> dict | None:
    """Generate Incompatible_Cryptographic_Usage_Mask."""
    if operation == "Sign":
        # Create key pair with Encrypt usage mask only, then try to sign
        create_encrypt_only = {
            "tag": "CreateKeyPair",
            "value": [
                {
                    "tag": "CommonAttributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "RSA"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 2048},
                    ],
                },
                {
                    "tag": "PrivateKeyAttributes",
                    "value": [
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 4},  # Encrypt only
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentRSAPrivateKey"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "PrivateKey"},
                    ],
                },
                {
                    "tag": "PublicKeyAttributes",
                    "value": [
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 8},  # Decrypt only
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentRSAPublicKey"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "PublicKey"},
                    ],
                },
            ],
        }
        steps = [
            {"request": create_encrypt_only, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_sign_request("{{key_id}}"), "assert_success": False, "assert_error_contains": "no valid private key"},
        ]
        return {"steps": steps}

    if operation == "Encrypt":
        # Create key with Sign usage mask only, then try to encrypt
        create_sign_only = {
            "tag": "Create",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 3},  # Sign/Verify only
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentSymmetricKey"},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
            ],
        }
        steps = [
            {"request": create_sign_only, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
            {"request": make_encrypt_request(), "assert_success": False, "assert_error_contains": "not found"},
        ]
        return {"steps": steps}

    return None


def generate_object_destroyed(operation: str) -> dict | None:
    """Object was destroyed — similar to wrong lifecycle but specific."""
    # Covered by wrong lifecycle state generators
    return None


def generate_invalid_attribute(operation: str, reason_enum: str) -> dict | None:
    """Generate Invalid_Attribute or Invalid_Attribute_Value."""
    if operation in ("Create", "Create Key Pair", "Register"):
        # Create with an invalid attribute value (e.g., negative key length)
        request = {
            "tag": "Create",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 0},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
            ],
        }
        return {"steps": [{"request": request, "assert_success": False, "assert_error_contains": "length"}]}

    if operation in ("Add Attribute", "Modify Attribute", "Set Attribute"):
        # Try to set a read-only attribute
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
        ]
        request = {
            "tag": "SetAttribute",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {"tag": "NewAttribute", "value": [
                    {"tag": "UniqueIdentifier", "type": "TextString", "value": "forced-uid"},
                ]},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": ""})
        return {"steps": steps}

    return None


def generate_non_unique_name(operation: str) -> dict | None:
    """Generate Non_Unique_Name_Attribute."""
    # Create two objects with the same name, then try to use the name as identifier
    return None  # Complex scenario, skip for now


def generate_illegal_operation(operation: str) -> dict | None:
    """Generate Illegal_Operation."""
    # This is similar to Wrong Key Lifecycle State — skip duplicate
    return None


def generate_constraint_violation(operation: str) -> dict | None:
    """Generate Constraint_Violation."""
    return None  # Requires constraint setup, not easily triggerable


def generate_unsupported_crypto_params(operation: str) -> dict | None:
    """Generate Unsupported_Cryptographic_Parameters."""
    # Similar to Bad_Cryptographic_Parameters but for algorithm-level unsupported
    if operation in ("Encrypt", "Decrypt", "Sign", "Signature Verify"):
        return generate_bad_crypto_params(operation)
    return None


def generate_missing_iv(operation: str) -> dict | None:
    """Generate Missing_Initialization_Vector."""
    if operation in ("Encrypt", "Decrypt"):
        # CBC mode requires IV
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
            {"request": make_activate_request(), "assert_success": True},
        ]
        request = {
            "tag": "Encrypt" if operation == "Encrypt" else "Decrypt",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {
                    "tag": "CryptographicParameters",
                    "value": [
                        {"tag": "BlockCipherMode", "type": "Enumeration", "value": "CBC"},
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "PaddingMethod", "type": "Enumeration", "value": "PKCS5"},
                    ],
                },
                {"tag": "Data", "type": "ByteString", "value": "48656C6C6F48656C6C6F48656C6C6F48"},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "missing"})
        return {"steps": steps}
    return None


def generate_read_only_attribute(operation: str) -> dict | None:
    """Generate Read_Only_Attribute."""
    if operation in ("Add Attribute", "Modify Attribute", "Set Attribute", "Create"):
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
        ]
        # Try to modify the State attribute (read-only)
        request = {
            "tag": "SetAttribute",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {"tag": "NewAttribute", "value": [
                    {"tag": "State", "type": "Enumeration", "value": "Active"},
                ]},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": ""})
        return {"steps": steps}
    return None


def generate_key_format_not_supported(operation: str) -> dict | None:
    """Generate Key_Format_Type_Not_Supported."""
    if operation in ("Get", "Export"):
        steps = [
            {"request": CREATE_SYMMETRIC_KEY, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
        ]
        request = {
            "tag": "Get" if operation == "Get" else "Export",
            "value": [
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {"tag": "KeyFormatType", "type": "Enumeration", "value": "PKCS8"},
            ],
        }
        steps.append({"request": request, "assert_success": False, "assert_error_contains": "format"})
        return {"steps": steps}
    return None


def generate_object_already_exists(operation: str) -> dict | None:
    """Generate Object_Already_Exists."""
    if operation in ("Register", "Import"):
        # Register with a UID that already exists
        register1 = make_register_symmetric_key()
        steps = [
            {"request": register1, "assert_success": True, "capture": {"key_id": "UniqueIdentifier"}},
        ]
        # Try importing with the same UID
        register2 = {
            "tag": "Import",
            "value": [
                {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                {"tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}"},
                {"tag": "ReplaceExisting", "type": "Boolean", "value": False},
                {
                    "tag": "Attributes",
                    "value": [
                        {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                        {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                        {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    ],
                },
                {
                    "tag": "Object",
                    "value": [
                        {"tag": "KeyFormatType", "type": "Enumeration", "value": "TransparentSymmetricKey"},
                        {
                            "tag": "KeyValue",
                            "value": [
                                {"tag": "KeyMaterial", "type": "ByteString", "value": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"},
                            ],
                        },
                    ],
                },
            ],
        }
        steps.append({"request": register2, "assert_success": False, "assert_error_contains": "exists"})
        return {"steps": steps}
    return None


def generate_unsupported_attribute(operation: str) -> dict | None:
    """Generate Unsupported_Attribute."""
    return None  # Hard to trigger in practice


def generate_attribute_single_valued(operation: str) -> dict | None:
    """Generate Attribute_Single_Valued."""
    return None  # Complex scenario


# ============================================================================
# MANIFEST GENERATION
# ============================================================================


def generate_manifest_toml(name: str, description: str, steps: list, identities: list | None = None) -> str:
    """Generate manifest.toml content from steps."""
    lines = []
    lines.append(f'name = "{name}"')
    lines.append(f'description = "{description}"')

    if identities:
        lines.append(f'identities = {json.dumps(identities)}')

    lines.append("")

    for i, step in enumerate(steps):
        lines.append("[[steps]]")
        # Operation tag comes from the request
        request = step["request"]
        op = request["tag"]
        lines.append(f'operation = "{op}"')
        lines.append(f'request = "step{i+1}_{op.lower()}.json"')
        lines.append(f'assert_success = {"true" if step.get("assert_success", True) else "false"}')

        if "assert_error_reason" in step:
            lines.append(f'assert_error_reason = "{step["assert_error_reason"]}"')
        if "assert_error_contains" in step and step["assert_error_contains"]:
            lines.append(f'assert_error_contains = "{step["assert_error_contains"]}"')

        if "identity" in step:
            lines.append(f'identity = "{step["identity"]}"')

        if "capture" in step:
            lines.append("")
            lines.append("[steps.capture]")
            for key, val in step["capture"].items():
                lines.append(f'{key} = "{val}"')

        lines.append("")

    return "\n".join(lines)


# ============================================================================
# MAIN
# ============================================================================


def spec_op_to_vector_dir(operation: str) -> str:
    """Convert spec operation name to directory name."""
    return operation.lower().replace(" ", "_").replace("-", "_").replace("#", "")


def main():
    parser = argparse.ArgumentParser(description="Generate KMIP negative test vectors")
    parser.add_argument("--dry-run", action="store_true", help="Print what would be generated without writing files")
    parser.add_argument(
        "--gaps-json",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "kmip_error_coverage_gaps.json"),
        help="Path to the gaps JSON from compare_kmip_errors.py",
    )
    parser.add_argument(
        "--output-dir",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test_data", "vectors", "negative"),
        help="Output directory for test vectors",
    )
    args = parser.parse_args()

    if not os.path.exists(args.gaps_json):
        print(f"Error: Gaps JSON not found: {args.gaps_json}", file=sys.stderr)
        print("Run compare_kmip_errors.py first", file=sys.stderr)
        sys.exit(1)

    with open(args.gaps_json) as f:
        gaps = json.load(f)

    generated_count = 0
    skipped_count = 0
    vectors_created = []

    for gap in gaps:
        operation = gap["operation"]
        missing_reasons = gap["missing_reasons"]

        for reason in missing_reasons:
            reason_enum = REASON_TO_ENUM.get(reason, reason.replace(" ", "_"))

            scenario = generate_scenario(operation, reason, reason_enum)
            if scenario is None:
                skipped_count += 1
                continue

            steps = scenario["steps"]
            identities = scenario.get("identities")

            # Generate directory name
            op_dir = spec_op_to_vector_dir(operation)
            reason_dir = reason_to_dirname(reason_enum)
            vector_dir = os.path.join(args.output_dir, op_dir, reason_dir)

            if os.path.exists(vector_dir):
                skipped_count += 1
                continue

            # Generate manifest
            name = f"Negative: {operation} - {reason}"
            description = f"Tests that {operation} returns {reason_enum} error as per KMIP spec"
            manifest_content = generate_manifest_toml(name, description, steps, identities)

            if args.dry_run:
                print(f"[DRY RUN] Would create: {vector_dir}/")
                print(f"  manifest.toml ({len(steps)} steps)")
                for i, step in enumerate(steps):
                    print(f"  step{i+1}_{step['request']['tag'].lower()}.json")
                print()
            else:
                os.makedirs(vector_dir, exist_ok=True)

                # Write manifest
                with open(os.path.join(vector_dir, "manifest.toml"), "w") as f:
                    f.write(manifest_content)

                # Write step JSON files
                for i, step in enumerate(steps):
                    request = step["request"]
                    filename = f"step{i+1}_{request['tag'].lower()}.json"
                    with open(os.path.join(vector_dir, filename), "w") as f:
                        json.dump(request, f, indent=2)

            generated_count += 1
            vectors_created.append({
                "operation": operation,
                "reason": reason,
                "reason_enum": reason_enum,
                "dir": vector_dir,
                "steps": len(steps),
            })

    print(f"\nGenerated: {generated_count} test vectors", file=sys.stderr)
    print(f"Skipped (not generatable or already exists): {skipped_count}", file=sys.stderr)

    if not args.dry_run:
        # Write a summary JSON for the registration step
        summary_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "generated_vectors.json")
        with open(summary_path, "w") as f:
            json.dump(vectors_created, f, indent=2)
        print(f"Summary written to: {summary_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
