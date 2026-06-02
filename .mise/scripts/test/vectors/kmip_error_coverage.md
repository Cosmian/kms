# KMIP Error Coverage Report

Generated from 8 spec versions.

## Summary

- **Total testable error conditions**: 391
- **Currently covered**: 13 (3.3%)
- **Missing**: 378
- **Untestable (spec-only)**: 161

## Gap List (for test vector generation)

### Get — 22 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Encoding_Option_Error` (Encoding Option Error)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Key_Compression_Type_Not_Supported` (Key Compression Type Not Supported)
- `Key_Format_Type_Not_Supported` (Key Format Type Not Supported)
- `Key_Format_Type_and/or_Key_Compression_Type_Not_Supported` (Key Format Type and/or Key Compression Type Not Supported)
- `Key_Wrap_Type_Not_Supported` (Key Wrap Type Not Supported)
- `Not_Extractable` (Not Extractable)
- `Not_Extractble` (Not Extractble)
- `Not_Supported` (Not Supported)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrapping_Object_Archived` (Wrapping Object Archived)
- `Wrapping_Object_Destroyed` (Wrapping Object Destroyed)
- `Wrapping_Object_Not_Found` (Wrapping Object Not Found)

### Export — 20 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Encoding_Option_Error` (Encoding Option Error)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Key_Compression_Type_Not_Supported` (Key Compression Type Not Supported)
- `Key_Format_Type_Not_Supported` (Key Format Type Not Supported)
- `Key_Format_Type_and/or_Key_Compression_Type_Not_Supported` (Key Format Type and/or Key Compression Type Not Supported)
- `Key_Wrap_Type_Not_Supported` (Key Wrap Type Not Supported)
- `Not_Supported` (Not Supported)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrapping_Object_Archived` (Wrapping Object Archived)
- `Wrapping_Object_Destroyed` (Wrapping Object Destroyed)
- `Wrapping_Object_Not_Found` (Wrapping Object Not Found)

### Create — 17 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Read_Only_Attribute` (Attribute Read Only)
- `Attribute_Single_Valued` (Attribute Single Valued)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Index_Out_of_Bounds` (Index Out of Bounds)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Attribute_Value` (Invalid Attribute Value)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Read_Only_Attribute` (Read Only Attribute)
- `Unsupported_Attribute` (Unsupported Attribute)

### Register — 17 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Read_Only_Attribute` (Attribute Read Only)
- `Attribute_Single_Valued` (Attribute Single Valued)
- `Bad_Password` (Bad Password)
- `Encoding_Option_Error` (Encoding Option Error)
- `Feature_Not_Supported` (Feature Not Supported)
- `Index_Out_of_Bounds` (Index Out of Bounds)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Attribute_Value` (Invalid Attribute Value)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Object_Already_Exists` (Object Already Exists)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Create Key Pair — 16 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Read_Only_Attribute` (Attribute Read Only)
- `Attribute_Single_Valued` (Attribute Single Valued)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Index_Out_of_Bounds` (Index Out of Bounds)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Attribute_Value` (Invalid Attribute Value)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Private_Protection_Storage_Unavailable` (Private Protection Storage Unavailable)
- `Public_Protection_Storage_Unavailable` (Public Protection Storage Unavailable)

### Derive Key — 16 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Bad_Cryptographic_parameters` (Bad Cryptographic parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Unsupported_Cryptographic_Parameters` (Unsupported Cryptographic Parameters)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Add Attribute — 15 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Attribute_Single_Valued` (Attribute Single Valued)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Index_Out_of_Bounds` (Index Out of Bounds)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Read_Only_Attribute` (Read Only Attribute)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Import — 14 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Read_Only_Attribute` (Attribute Read Only)
- `Attribute_Single_Valued` (Attribute Single Valued)
- `Encoding_Option_Error` (Encoding Option Error)
- `Feature_Not_Supported` (Feature Not Supported)
- `Index_Out_of_Bounds` (Index Out of Bounds)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Attribute_Value` (Invalid Attribute Value)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Object_Already_Exists` (Object Already Exists)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Modify Attribute — 14 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Attribute_Instance_Not_Found` (Attribute Instance Not Found)
- `Attribute_Not_Found` (Attribute Not Found)
- `Read_Only_Attribute` (Attribute Read Only)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Re-key Key Pair — 13 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Private_Protection_Storage_Unavailable` (Private Protection Storage Unavailable)
- `Public_Protection_Storage_Unavailable` (Public Protection Storage Unavailable)

### Sign — 13 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Unsupported_Cryptographic_Parameters` (Unsupported Cryptographic Parameters)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Signature Verify — 13 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Unsupported_Cryptographic_Parameters` (Unsupported Cryptographic Parameters)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Delete Attribute — 12 missing

- `Attribute_Instance_Not_Found` (Attribute Instance Not Found)
- `Attribute_Not_Found` (Attribute Not Found)
- `Read_Only_Attribute` (Attribute Read Only)
- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Encrypt — 12 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Missing_Initialization_Vector` (Missing Initialization Vector)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Unsupported_Cryptographic_Parameters` (Unsupported Cryptographic Parameters)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### MAC Verify — 12 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Re-key — 11 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Set Attribute — 11 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Attribute_Value` (Invalid Attribute Value)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Multi_Valued_Attribute` (Multi Valued Attribute)
- `Non_Unique_Name_Attribute` (Non Unique Name Attribute)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Read_Only_Attribute` (Read Only Attribute)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Activate — 10 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Check — 10 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Object_Type` (Illegal Object Type)
- `Illegal_Operation` (Illegal Operation)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### MAC — 10 missing

- `Bad_Cryptographic_Parameters` (Bad Cryptographic Parameters)
- `Cryptographic_Failure` (Cryptographic Failure)
- `Incompatible_Cryptographic_Usage_Mask` (Incompatible Cryptographic Usage Mask)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Re-certify — 10 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_CSR` (Invalid CSR)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Revoke — 10 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Illegal_Operation` (Illegal Operation)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Certify — 9 missing

- `Application_Namespace_Not_Supported` (Application Namespace Not Supported)
- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_CSR` (Invalid CSR)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Item Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Destroy — 9 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Object_Destroyed` (Object Destroyed)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Get Attributes — 8 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Decrypt — 7 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)
- `Wrong_Key_Lifecycle_State` (Wrong Key Lifecycle State)

### Get Attribute List — 7 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Validate — 7 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Invalid_Object_Type` (Invalid Object Type)
- `Item_Not_Found` (Object Not Found)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Locate — 6 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Attribute` (Invalid Attribute)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### RNG Retrieve — 6 missing

- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### RNG Seed — 6 missing

- `Cryptographic_Failure` (Cryptographic Failure)
- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### Discover Versions — 5 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

### HASH — 5 missing

- `Cryptographic_Failure` (Cryptographic Failure)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Item_Not_Found` (Item Not Found)
- `Permission_Denied` (Permission Denied)

### Query — 5 missing

- `Feature_Not_Supported` (Feature Not Supported)
- `Invalid_Field` (Invalid Field)
- `Invalid_Message` (Invalid Message)
- `Operation_Not_Supported` (Operation Not Supported)
- `Permission_Denied` (Permission Denied)

---

## Per-Operation Coverage

### Activate (0/10 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Add Attribute (0/15 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Single Valued | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Index Out of Bounds | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Read Only Attribute | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Object Archived, Response Too Large, Server Limit Exceeded*

### Certify (0/9 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Invalid CSR | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Object Archived, Protection Storage Unavailable, Response Too Large*

### Check (0/10 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Illegal Object Type | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Object Archived, Response Too Large, Usage Limit Exceeded*

### Create (0/17 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Attribute Single Valued | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Index Out of Bounds | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Attribute Value | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Read Only Attribute | ❌ **MISSING** |
| Unsupported Attribute | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Object Archived, Protection Storage Unavailable, Response Too Large, Server Limit Exceeded*

### Create Key Pair (0/16 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Attribute Single Valued | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Index Out of Bounds | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Attribute Value | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Private Protection Storage Unavailable | ❌ **MISSING** |
| Public Protection Storage Unavailable | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Object Archived, Response Too Large, Server Limit Exceeded*

### Decrypt (7/14 covered, 50%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ✅ Covered |
| Cryptographic Failure | ✅ Covered |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ✅ Covered |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ✅ Covered |
| Missing Initialization Vector | ✅ Covered |
| Object Not Found | ✅ Covered |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Unsupported Cryptographic Parameters | ✅ Covered |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large*

### Delete Attribute (0/12 covered, 0%)

| Reason | Status |
|--------|--------|
| Attribute Instance Not Found | ❌ **MISSING** |
| Attribute Not Found | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Derive Key (0/16 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Bad Cryptographic parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Unsupported Cryptographic Parameters | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Key Value Not Present, Object Archived, Response Too Large*

### Destroy (0/9 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Destroyed | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Discover Versions (0/5 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### Encrypt (2/14 covered, 14%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ✅ Covered |
| Missing Initialization Vector | ❌ **MISSING** |
| Object Not Found | ✅ Covered |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Unsupported Cryptographic Parameters | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (7): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large, Usage Limit Exceeded*

### Export (0/20 covered, 0%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Encoding Option Error | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Key Compression Type Not Supported | ❌ **MISSING** |
| Key Format Type Not Supported | ❌ **MISSING** |
| Key Format Type and/or Key Compression Type Not Supported | ❌ **MISSING** |
| Key Wrap Type Not Supported | ❌ **MISSING** |
| Not Supported | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrapping Object Archived | ❌ **MISSING** |
| Wrapping Object Destroyed | ❌ **MISSING** |
| Wrapping Object Not Found | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Key Value Not Present, Response Too Large*

### Get (0/22 covered, 0%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Encoding Option Error | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Key Compression Type Not Supported | ❌ **MISSING** |
| Key Format Type Not Supported | ❌ **MISSING** |
| Key Format Type and/or Key Compression Type Not Supported | ❌ **MISSING** |
| Key Wrap Type Not Supported | ❌ **MISSING** |
| Not Extractable | ❌ **MISSING** |
| Not Extractble | ❌ **MISSING** |
| Not Supported | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrapping Object Archived | ❌ **MISSING** |
| Wrapping Object Destroyed | ❌ **MISSING** |
| Wrapping Object Not Found | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Key Value Not Present, Object Archived, Response Too Large, Sensitive*

### Get Attribute List (0/7 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Get Attributes (0/8 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### HASH (2/7 covered, 29%)

| Reason | Status |
|--------|--------|
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ✅ Covered |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Operation Not Supported | ✅ Covered |
| Permission Denied | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Invalid Correlation Value, Response Too Large*

### Import (0/14 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Attribute Single Valued | ❌ **MISSING** |
| Encoding Option Error | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Index Out of Bounds | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Attribute Value | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Already Exists | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Protection Storage Unavailable, Response Too Large, Server Limit Exceeded*

### Locate (0/6 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### MAC (2/12 covered, 17%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ✅ Covered |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ✅ Covered |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (7): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large, Usage Limit Exceeded*

### MAC Verify (0/12 covered, 0%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large*

### Modify Attribute (0/14 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Instance Not Found | ❌ **MISSING** |
| Attribute Not Found | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Query (0/5 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### RNG Retrieve (0/6 covered, 0%)

| Reason | Status |
|--------|--------|
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### RNG Seed (0/6 covered, 0%)

| Reason | Status |
|--------|--------|
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### Re-certify (0/10 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Invalid CSR | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Object Archived, Protection Storage Unavailable, Response Too Large*

### Re-key (0/11 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Key Value Not Present, Object Archived, Protection Storage Unavailable, Response Too Large*

### Re-key Key Pair (0/13 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Private Protection Storage Unavailable | ❌ **MISSING** |
| Public Protection Storage Unavailable | ❌ **MISSING** |

*Untestable (5): Attestation Failed, Attestation Required, Key Value Not Present, Object Archived, Response Too Large*

### Register (0/17 covered, 0%)

| Reason | Status |
|--------|--------|
| Application Namespace Not Supported | ❌ **MISSING** |
| Attribute Read Only | ❌ **MISSING** |
| Attribute Single Valued | ❌ **MISSING** |
| Bad Password | ❌ **MISSING** |
| Encoding Option Error | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Index Out of Bounds | ❌ **MISSING** |
| Invalid Attribute | ❌ **MISSING** |
| Invalid Attribute Value | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Already Exists | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Object Archived, Protection Storage Unavailable, Response Too Large, Server Limit Exceeded*

### Revoke (0/10 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Illegal Operation | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*

### Set Attribute (0/11 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Attribute Value | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Multi Valued Attribute | ❌ **MISSING** |
| Non Unique Name Attribute | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Read Only Attribute | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (3): Attestation Failed, Attestation Required, Response Too Large*

### Sign (0/13 covered, 0%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Unsupported Cryptographic Parameters | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (7): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large, Usage Limit Exceeded*

### Signature Verify (0/13 covered, 0%)

| Reason | Status |
|--------|--------|
| Bad Cryptographic Parameters | ❌ **MISSING** |
| Cryptographic Failure | ❌ **MISSING** |
| Feature Not Supported | ❌ **MISSING** |
| Incompatible Cryptographic Usage Mask | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Item Not Found | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |
| Unsupported Cryptographic Parameters | ❌ **MISSING** |
| Wrong Key Lifecycle State | ❌ **MISSING** |

*Untestable (6): Attestation Failed, Attestation Required, Invalid Correlation Value, Key Value Not Present, Object Archived, Response Too Large*

### Validate (0/7 covered, 0%)

| Reason | Status |
|--------|--------|
| Feature Not Supported | ❌ **MISSING** |
| Invalid Field | ❌ **MISSING** |
| Invalid Message | ❌ **MISSING** |
| Invalid Object Type | ❌ **MISSING** |
| Object Not Found | ❌ **MISSING** |
| Operation Not Supported | ❌ **MISSING** |
| Permission Denied | ❌ **MISSING** |

*Untestable (4): Attestation Failed, Attestation Required, Object Archived, Response Too Large*
