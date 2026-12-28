## Features

### KMIP

- Archive and Recover (KMIP 1.0-2.1 §6.1.4, §6.1.42): Archive records the request in the Archive Date and Last Change Date, and the object stays on-line and usable; a second Archive returns `Object_Archived`. Recover deletes the Archive Date. Both are reserved to the object owner and Crypto Officers. An Archive Date in a Create, Create Key Pair or Register request is ignored, and Re-key and Re-certify replacements start without one ([#1857](https://github.com/Cosmian/kms/issues/1857)).
- Adjust Attribute (KMIP 2.0-2.1 §6.1.3): increments or decrements Protection Period, Rotate Interval, Rotate Offset and the Activation, Deactivation, Process Start and Protect Stop Dates, and negates Sensitive, Extractable, Quantum Safe and Rotate Automatic, with the Set Attribute permission and rules. Concurrent adjustments are not lost ([#1857](https://github.com/Cosmian/kms/issues/1857)).
- Get Usage Allocation (KMIP 1.0-2.1 §6.1.23): reserves units of an Active key's Usage Limits Count for client-side protection; the Count is shared with server-side Encrypt, Sign and MAC and can never be overrun. The KMIP 1.4 request and response now follow KMIP 1.4 §4.18 (Usage Limits Count) ([#1857](https://github.com/Cosmian/kms/issues/1857)).
- Set Defaults (KMIP 2.1 §6.1.53) and Query Defaults Information: a Crypto Officer sets server-wide default key parameters that fill the attributes a KMIP Create or Create Key Pair request omits, optionally scoped to Object Groups (the Table 374 `ObjectGroups` structure). Defaults are held in memory (lost on restart, not shared between instances, like Set Constraints) and refused when no Crypto Officer is configured ([#1857](https://github.com/Cosmian/kms/issues/1857)).
- Re-key accepts a new Cryptographic Length in its request Attributes (KMIP 2.1 §6.1.46, "analogous to the Create operation"): an AES-128 key can be re-keyed to AES-256. The length is checked as for Create and against the `aes_key_sizes` allowlist of the configured algorithm policy; a new algorithm or curve is still refused with `Invalid_Field`, and Re-key Key Pair is unchanged ([#1857](https://github.com/Cosmian/kms/issues/1857)).

## Bug Fixes

### KMIP

- A vendor attribute value of type Interval is sent as a TTLV Interval instead of an Integer in binary and JSON TTLV, so it keeps its type over a round trip.

---

Closes #1857
