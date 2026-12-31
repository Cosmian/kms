from typing import List, Optional, Tuple, Union

UidOrTags = Union[str, List[str]]
"""A KMS object is referenced by its unique identifier or by a list of tags."""

class KmsObject:
    def unique_identifier(self) -> str: ...
    def object_type(self) -> str: ...
    def key_block(self) -> bytes: ...

class KmsEncryptResponse:
    def unique_identifier(self) -> str: ...
    def data(self) -> bytes: ...
    def iv_counter_nonce(self) -> bytes: ...
    def authenticated_encryption_tag(self) -> bytes: ...

class CertificateOptions:
    def __init__(
        self,
        issuer_private_key_id: Optional[str] = None,
        issuer_certificate_id: Optional[str] = None,
        number_of_days: int = 365,
        certificate_id: Optional[str] = None,
        tags: Optional[List[str]] = None,
    ) -> None: ...

class SignatureOptions:
    def __init__(
        self,
        hashing_algorithm: Optional[str] = None,
        digital_signature_algorithm: Optional[str] = None,
        digested: bool = False,
    ) -> None: ...

class KmsClient:
    def __init__(
        self,
        server_url: str,
        api_key: Optional[str] = None,
        client_pkcs12_path: Optional[str] = None,
        client_pkcs12_password: Optional[str] = None,
        database_secret: Optional[str] = None,
        insecure_mode: bool = False,
        allowed_tee_tls_cert: Optional[str] = None,
    ) -> None: ...
    @staticmethod
    def from_config(conf_path: Optional[str] = None) -> "KmsClient": ...
    async def create_symmetric_key(
        self,
        key_len_in_bits: int,
        algorithm: str = "AES",
        sensitive: bool = False,
        tags: Optional[List[str]] = None,
        wrapping_key_id: Optional[str] = None,
        key_usage: Optional[List[str]] = None,
    ) -> str: ...
    async def create_key_pair(
        self,
        algorithm: str = "rsa3072",
        sensitive: bool = False,
        tags: Optional[List[str]] = None,
    ) -> Tuple[str, str]: ...
    async def import_key(
        self,
        key: bytes,
        key_format: str = "aes",
        unique_identifier: Optional[str] = None,
        tags: Optional[List[str]] = None,
        replace_existing: bool = False,
        key_usage: Optional[List[str]] = None,
    ) -> str: ...
    async def get_object(self, unique_identifier: UidOrTags) -> KmsObject: ...
    async def export_object(
        self,
        unique_identifier: UidOrTags,
        key_format: Optional[str] = None,
        allow_revoked: bool = False,
    ) -> KmsObject: ...
    async def locate(
        self,
        tags: Optional[List[str]] = None,
        cryptographic_algorithm: Optional[str] = None,
        cryptographic_length: Optional[int] = None,
        object_type: Optional[str] = None,
    ) -> List[str]: ...
    async def revoke_key(
        self, revocation_reason: str, key_identifier: UidOrTags
    ) -> Union[str, List[str]]: ...
    async def destroy_key(self, key_identifier: UidOrTags) -> Union[str, List[str]]: ...
    async def encrypt(
        self,
        data: bytes,
        key_identifier: UidOrTags,
        *,
        iv_counter_nonce: Optional[bytes] = None,
        authentication_data: Optional[bytes] = None,
    ) -> KmsEncryptResponse: ...
    async def decrypt(
        self,
        encrypted_data: bytes,
        key_identifier: UidOrTags,
        *,
        iv_counter_nonce: Optional[bytes] = None,
        authentication_encryption_tag: Optional[bytes] = None,
        authentication_data: Optional[bytes] = None,
    ) -> bytes: ...
    async def sign(
        self,
        data: bytes,
        key_identifier: UidOrTags,
        options: Optional[SignatureOptions] = None,
    ) -> bytes: ...
    async def signature_verify(
        self,
        data: bytes,
        signature: bytes,
        key_identifier: UidOrTags,
        options: Optional[SignatureOptions] = None,
    ) -> bool: ...
    async def mac(
        self,
        data: bytes,
        key_identifier: UidOrTags,
        mode: str = "hmac",
        hashing_algorithm: Optional[str] = None,
    ) -> bytes: ...
    async def mac_verify(
        self,
        data: bytes,
        mac: bytes,
        key_identifier: UidOrTags,
        mode: str = "hmac",
        hashing_algorithm: Optional[str] = None,
    ) -> bool: ...
    async def certify(
        self,
        subject_name: Optional[str] = None,
        algorithm: Optional[str] = None,
        public_key_id: Optional[str] = None,
        certificate_signing_request: Optional[bytes] = None,
        options: Optional[CertificateOptions] = None,
    ) -> str: ...
