use cosmian_kms_access::events::EventType;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    kmip_operations::{
        Activate, ActivateResponse, AddAttribute, AddAttributeResponse, AdjustAttribute,
        AdjustAttributeResponse, Archive, ArchiveResponse, Certify, CertifyResponse, Create,
        CreateKeyPair, CreateKeyPairResponse, CreateResponse, CreateSplitKey,
        CreateSplitKeyResponse, Decrypt, DecryptResponse, DeleteAttribute, DeleteAttributeResponse,
        DeriveKey, DeriveKeyResponse, Destroy, DestroyResponse, Encrypt, EncryptResponse, Export,
        ExportResponse, Get, GetAttributes, GetAttributesResponse, GetResponse, GetUsageAllocation,
        GetUsageAllocationResponse, Hash, HashResponse, Import, ImportResponse, JoinSplitKey,
        JoinSplitKeyResponse, Locate, LocateResponse, MAC, MACResponse, MACVerify,
        MACVerifyResponse, ModifyAttribute, ModifyAttributeResponse, PKCS11, PKCS11Response, Query,
        QueryResponse, RNGRetrieve, RNGRetrieveResponse, RNGSeed, RNGSeedResponse, ReCertify,
        ReCertifyResponse, ReKey, ReKeyKeyPair, ReKeyKeyPairResponse, ReKeyResponse, Recover,
        RecoverResponse, Register, RegisterResponse, Revoke, RevokeResponse, SetAttribute,
        SetAttributeResponse, Sign, SignResponse, SignatureVerify, SignatureVerifyResponse,
        Validate, ValidateResponse,
    },
    kmip_types::QueryFunction,
};
use tracing::Instrument;

use crate::{
    core::{KMS, operations},
    middlewares::UserId,
    result::KResult,
};

impl KMS {
    /// KMIP Adjust Attribute (§6.1.3): increments, decrements or negates an attribute value.
    pub(crate) async fn adjust_attribute(
        &self,
        request: AdjustAttribute,
        user: &UserId,
    ) -> KResult<AdjustAttributeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "adjust_attribute");
        Box::pin(operations::adjust_attribute(self, request, user))
            .instrument(span)
            .await
    }

    /// KMIP Archive (§6.1.4): records the archive request in the Archive Date; the object
    /// stays on-line.
    pub(crate) async fn archive(
        &self,
        request: Archive,
        user: &UserId,
    ) -> KResult<ArchiveResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "archive");
        Box::pin(operations::archive(self, request, user))
            .instrument(span)
            .await
    }

    /// KMIP Recover (§6.1.42): deletes the Archive Date.
    pub(crate) async fn recover(
        &self,
        request: Recover,
        user: &UserId,
    ) -> KResult<RecoverResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "recover");
        Box::pin(operations::recover(self, request, user))
            .instrument(span)
            .await
    }

    /// KMIP Get Usage Allocation (§6.1.23): draws units from the key's Usage Limits Count.
    pub(crate) async fn get_usage_allocation(
        &self,
        request: GetUsageAllocation,
        user: &UserId,
    ) -> KResult<GetUsageAllocationResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "get_usage_allocation");
        Box::pin(operations::get_usage_allocation(self, request, user))
            .instrument(span)
            .await
    }

    pub(crate) async fn activate(
        &self,
        request: Activate,
        user: &UserId,
    ) -> KResult<ActivateResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "activate");

        let response = Box::pin(operations::activate(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(EventType::Activated, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    /// This operation requests the server to add a new attribute instance to be associated with a
    /// Managed Object and set its value. The request contains the Unique Identifier of the
    /// Managed Object to which the attribute pertains, along with the attribute name and value.
    /// For single-instance attributes, this creates the attribute value. For multi-instance
    /// attributes, this is how the first and subsequent values are created. Existing attribute
    /// values SHALL NOT be changed by this operation. Read-Only attributes SHALL NOT be added
    /// using the Add Attribute operation.
    pub(crate) async fn add_attribute(
        &self,
        request: AddAttribute,
        user: &UserId,
    ) -> KResult<AddAttributeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "add_attribute");

        Box::pin(operations::add_attribute(self, request, user))
            .instrument(span)
            .await
    }

    /// This request is used to generate a Certificate object for a public key.
    /// This request supports the certification of a new public key, as well as
    /// the certification of a public key that has already been certified (i.e.,
    /// certificate update). Only a single certificate SHALL be requested at a
    /// time. The Certificate Request object MAY be omitted, in which case
    /// the public key for which a Certificate object is generated SHALL be
    /// specified by its Unique Identifier only. If the Certificate Request Type
    /// and the Certificate Request objects are omitted from the request, then
    /// the Certificate Type SHALL be specified using the Attributes object.
    /// The Certificate Request is passed as a Byte String, which allows
    /// multiple certificate request types for X.509 certificates (e.g.,
    /// PKCS#10, PEM, etc.) to be submitted to the server. The generated
    /// Certificate object whose Unique Identifier is returned MAY be obtained
    /// by the client via a Get operation in the same batch, using the ID
    /// Placeholder mechanism. For the public key, the server SHALL create a
    /// Link attribute of Link Type Certificate pointing to the generated
    /// certificate. For the generated certificate, the server SHALL create a
    /// Link attribute of Link Type Public Key pointing to the Public Key.
    /// The server SHALL copy the Unique Identifier of the generated certificate
    /// returned by this operation into the ID Placeholder variable.
    /// If the information in the Certificate Request conflicts with the
    /// attributes specified in the Attributes, then the information in the
    /// Certificate Request takes precedence.
    pub(crate) async fn certify(
        &self,
        request: Certify,
        user: &UserId,
    ) -> KResult<CertifyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "certify");

        let response = Box::pin(operations::certify(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(EventType::Created, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    /// This operation requests the server to generate a new symmetric key or
    /// generate Secret Data as a Managed Cryptographic Object.
    /// The request contains information about the type of object being created,
    /// and some of the attributes to be assigned to the object (e.g.,
    /// Cryptographic Algorithm, Cryptographic Length, etc.). The response
    /// contains the Unique Identifier of the created object. The server SHALL
    /// copy the Unique Identifier returned by this operation into the ID
    /// Placeholder variable.
    pub(crate) async fn create(&self, request: Create, user: &UserId) -> KResult<CreateResponse> {
        let response = Box::pin(operations::create(self, request, user)).await?;
        self.publish_event(EventType::Created, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    /// Internal `Create` helper that atomically attaches server-owned system tags alongside
    /// validated user tags.
    pub(crate) async fn create_with_system_tags(
        &self,
        request: Create,
        user: &UserId,
        system_tags: &[&str],
    ) -> KResult<CreateResponse> {
        Box::pin(operations::create_with_system_tags(
            self,
            request,
            user,
            system_tags,
        ))
        .await
    }

    /// This operation requests the server to generate a new public/private key
    /// pair and register the two corresponding new Managed Cryptographic Object
    /// The request contains attributes to be assigned to the objects (e.g.,
    /// Cryptographic Algorithm, Cryptographic Length, etc.). Attributes MAY
    /// be specified for both keys at the same time by specifying a Common
    /// Attributes object in the request. Attributes not common to both keys
    /// (e.g., Name, Cryptographic Usage Mask) MAY be specified
    /// using the Private Key Attributes and Public Key Attributes objects in
    /// the request, which take precedence over the Common Attributes object.
    /// For the Private Key, the server SHALL create a Link attribute of Link
    /// Type Public Key pointing to the Public Key. For the Public Key, the
    /// server SHALL create a Link attribute of Link Type Private Key pointing
    /// to the Private Key. The response contains the Unique Identifiers of
    /// both created objects. The ID Placeholder value SHALL be set to the
    /// Unique Identifier of the Private Key
    pub(crate) async fn create_key_pair(
        &self,
        request: CreateKeyPair,
        user: &UserId,
    ) -> KResult<CreateKeyPairResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "create_key_pair");

        let response = Box::pin(operations::create_key_pair(self, request, user))
            .instrument(span)
            .await?;
        for uid in [
            &response.private_key_unique_identifier,
            &response.public_key_unique_identifier,
        ] {
            self.publish_event(EventType::Created, uid, user, &[]).await;
        }
        Ok(response)
    }

    /// Internal `CreateKeyPair` helper that atomically attaches server-owned system tags to
    /// both generated keys.
    pub(crate) async fn create_key_pair_with_system_tags(
        &self,
        request: CreateKeyPair,
        user: &UserId,
        system_tags: &[&str],
    ) -> KResult<CreateKeyPairResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "create_key_pair");

        Box::pin(operations::create_key_pair_with_system_tags(
            self,
            request,
            user,
            system_tags,
        ))
        .instrument(span)
        .await
    }

    /// This operation requests the server to split an existing Managed Cryptographic Object
    /// into N parts, each stored as a `SplitKey` KMIP object.
    /// KMIP 2.1 §4.28.
    pub(crate) async fn create_split_key(
        &self,
        request: CreateSplitKey,
        user: &UserId,
    ) -> KResult<CreateSplitKeyResponse> {
        let response = Box::pin(operations::create_split_key(self, request, user)).await?;
        for uid in &response.unique_identifier {
            self.publish_event(EventType::Created, uid, user, &[]).await;
        }
        Ok(response)
    }

    /// This operation reconstructs a Managed Cryptographic Object from split-key shares.
    /// KMIP 2.1 §4.29.
    pub(crate) async fn join_split_key(
        &self,
        request: JoinSplitKey,
        user: &UserId,
    ) -> KResult<JoinSplitKeyResponse> {
        Box::pin(operations::join_split_key(self, request, user)).await
    }

    /// This operation requests the server to perform a decryption operation on
    /// the provided data using a Managed Cryptographic Object as the key
    /// for the decryption operation.
    ///
    /// The request contains information about the cryptographic parameters
    /// (mode and padding method), the data to be decrypted, and the
    /// IV/Counter/Nonce to use. The cryptographic parameters MAY be omitted
    /// from the request as they can be specified as associated attributes of
    /// the Managed Cryptographic Object.
    ///
    /// The initialization vector/counter/nonce MAY also be omitted from the
    /// request if the algorithm does not use an IV/Counter/Nonce.
    ///
    /// The response contains the Unique Identifier of the Managed Cryptographic
    /// Object used as the key and the result of the decryption operation.
    ///
    /// The success or failure of the operation is indicated by the Result
    /// Status (and if failure the Result Reason) in the response header.
    pub(crate) async fn decrypt(
        &self,
        request: Decrypt,
        user: &UserId,
    ) -> KResult<DecryptResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "decrypt");

        Box::pin(operations::decrypt(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to delete an attribute associated with a Managed Object. The request contains the Unique Identifier of the Managed Object whose attribute is to be deleted, the Current Attribute of the attribute. Attributes that are always REQUIRED to have a value SHALL never be deleted by this operation. Attempting to delete a non-existent attribute or specifying an Current Attribute for which there exists no attribute value SHALL result in an error. If no Current Attribute is specified in the request, and an Attribute Reference is specified, then all instances of the specified attribute SHALL be deleted.
    pub(crate) async fn delete_attribute(
        &self,
        request: DeleteAttribute,
        user: &UserId,
    ) -> KResult<DeleteAttributeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "delete_attribute");

        Box::pin(operations::delete_attribute(self, request, user))
            .instrument(span)
            .await
    }

    /// This request is used to derive a Symmetric Key or Secret Data object from keys or Secret Data objects that are already known to the key management system. The request SHALL only apply to Managed Objects that have the Derive Key bit set in the Cryptographic Usage Mask attribute of the specified Managed Object (i.e., are able to be used for key derivation). If the operation is issued for an object that does not have this bit set, then the server SHALL return an error. For all derivation methods, the client SHALL specify the desired length of the derived key or Secret Data object using the Cryptographic Length attribute. If a key is created, then the client SHALL specify both its Cryptographic Length and Cryptographic Algorithm. If the specified length exceeds the output of the derivation method, then the server SHALL return an error. Clients MAY derive multiple keys and IVs by requesting the creation of a Secret Data object and specifying a Cryptographic Length that is the total length of the derived object. If the specified length exceeds the output of the derivation method, then the server SHALL return an error.
    ///
    /// The fields in the Derive Key request specify the Unique Identifiers of the keys or Secret Data objects to be used for derivation (e.g., some derivation methods MAY use multiple keys or Secret Data objects to derive the result), the method to be used to perform the derivation, and any parameters needed by the specified method.
    ///
    /// The server SHALL perform the derivation function, and then register the derived object as a new Managed Object, returning the new Unique Identifier for the new object in the response. The server SHALL copy the Unique Identifier returned by this operation into the ID Placeholder variable.
    ///
    /// For the keys or Secret Data objects from which the key or Secret Data object is derived, the server SHALL create a Link attribute of Link Type Derived Key pointing to the Symmetric Key or Secret Data object derived as a result of this operation. For the Symmetric Key or Secret Data object derived as a result of this operation, the server SHALL create a Link attribute of Link Type Derivation Base Object pointing to the keys or Secret Data objects from which the key or Secret Data object is derived.
    pub(crate) async fn derive_key(
        &self,
        request: DeriveKey,
        user: &UserId,
    ) -> KResult<DeriveKeyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "derive_key");

        let response = Box::pin(operations::derive_key(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(EventType::Created, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    /// This operation is used to indicate to the server that the key material
    /// for the specified Managed Object SHALL be destroyed or rendered
    /// inaccessible. The meta-data for the key material SHALL be retained by
    /// the server.  Objects SHALL only be destroyed if they are in either
    /// Pre-Active or Deactivated state.
    pub(crate) async fn destroy(
        &self,
        request: Destroy,
        user: &UserId,
    ) -> KResult<DestroyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "destroy");

        operations::destroy_operation(self, request, user)
            .instrument(span)
            .await
    }

    /// This operation requests the server to perform an encryption operation on
    /// the provided data using a Managed Cryptographic Object as the key
    /// for the encryption operation.
    ///
    /// The request contains information about the cryptographic parameters
    /// (mode and padding method), the data to be encrypted, and the
    /// IV/Counter/Nonce to use. The cryptographic parameters MAY be omitted
    /// from the request as they can be specified as associated attributes of
    /// the Managed Cryptographic Object.
    ///
    /// The IV/Counter/Nonce MAY also be omitted from the request if the
    /// cryptographic parameters indicate that the server shall generate a
    /// Random IV on behalf of the client or the encryption algorithm does not
    /// need an IV/Counter/Nonce. The server does not store or otherwise
    /// manage the IV/Counter/Nonce.
    ///
    /// If the Managed Cryptographic Object referenced has a Usage Limits
    /// attribute, then the server SHALL obtain an allocation from the
    /// current Usage Limits value prior to performing the encryption operation.
    /// If the allocation is unable to be obtained the operation SHALL
    /// return with a result status of Operation Failed and result reason of
    /// Permission Denied.
    ///
    /// The response contains the Unique Identifier of the Managed Cryptographic
    /// Object used as the key and the result of the encryption operation.
    ///
    /// The success or failure of the operation is indicated by the Result
    /// Status (and if failure is the Result Reason) in the response header.
    pub(crate) async fn encrypt(
        &self,
        request: Encrypt,
        user: &UserId,
    ) -> KResult<EncryptResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "encrypt");

        Box::pin(operations::encrypt(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests that the server returns a Managed Object specified by its Unique Identifier,
    /// together with its attributes.
    /// The Key Format Type, Key Wrap Type, Key Compression Type and Key Wrapping Specification
    /// SHALL have the same semantics as for the Get operation.
    /// If the Managed Object has been Destroyed then the key material for the specified managed object
    /// SHALL not be returned in the response.
    /// The server SHALL copy the Unique Identifier returned by this operation
    /// into the ID Placeholder variable.
    pub(crate) async fn export(&self, request: Export, user: &UserId) -> KResult<ExportResponse> {
        self.export_with_protocol_version(request, user, None).await
    }

    pub(crate) async fn export_with_protocol_version(
        &self,
        request: Export,
        user: &UserId,
        protocol_version: Option<
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ProtocolVersion,
        >,
    ) -> KResult<ExportResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "export");

        operations::export_with_protocol_version(self, request, user, protocol_version)
            .instrument(span)
            .await
    }

    /// This operation requests that the server returns the Managed Object
    /// specified by its Unique Identifier. Only a single object is
    /// returned. The response contains the Unique Identifier of the object,
    /// along with the object itself, which MAY be wrapped using a wrapping
    /// key as specified in the request. The following key format
    /// capabilities SHALL be assumed by the client; restrictions apply when the
    /// client requests the server to return an object in a particular
    /// format: • If a client registered a key in a given format, the server
    /// SHALL be able to return the key during the Get operation in the same
    /// format that was used when the key was registered. • Any other format
    /// conversion MAY be supported by the server. If Key Format Type is
    /// specified to be PKCS#12 then the response payload shall be a PKCS#12
    /// container as specified by RFC7292. The Unique Identifier shall be
    /// either that of a private key or certificate to be included in the
    /// response. The container shall be protected using the Secret Data object
    /// specified via the private key or certificate's PKCS#12 Password
    /// Link. The current certificate chain shall also be included
    /// as determined by using the private key's Public Key link to get the
    /// corresponding public key (where relevant), and then using that
    /// public key's PKCS#12 Certificate Link to get the base certificate, and
    /// then using each certificate's Certificate Link to get the next.
    pub(crate) async fn get(&self, request: Get, user: &UserId) -> KResult<GetResponse> {
        self.get_with_protocol_version(request, user, None).await
    }

    pub(crate) async fn get_with_protocol_version(
        &self,
        request: Get,
        user: &UserId,
        protocol_version: Option<
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ProtocolVersion,
        >,
    ) -> KResult<GetResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "get");

        operations::get_with_protocol_version(self, request, user, protocol_version)
            .instrument(span)
            .await
    }

    /// This operation requests one or more attributes associated with a Managed
    /// Object. The object is specified by its Unique Identifier, and the
    /// attributes are specified by their name in the request. If a specified
    /// attribute has multiple instances, then all instances are returned. If a
    /// specified attribute does not exist (i.e., has no value), then it
    /// SHALL NOT be present in the returned response. If none of the requested
    /// attributes exist, then the response SHALL consist only of the Unique
    /// Identifier. The same Attribute Reference SHALL NOT be present more
    /// than once in a request. If no Attribute Reference is provided, the
    /// server SHALL return all attributes.
    pub(crate) async fn get_attributes(
        &self,
        request: GetAttributes,
        user: &UserId,
    ) -> KResult<GetAttributesResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "get_attributes");

        Box::pin(operations::get_attributes(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to perform a hash operation on the data provided.
    ///
    /// The request contains information about the cryptographic parameters (hash algorithm) and the data to be hashed.
    /// The response contains the result of the hash operation.
    ///
    /// The success or failure of the operation is indicated by the Result Status (and if failure the Result Reason) in the response header.
    pub(crate) async fn hash(&self, request: Hash, user: &UserId) -> KResult<HashResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "hash");

        operations::hash_operation(self, request, user)
            .instrument(span)
            .await
    }

    /// This operation requests the server to return cryptographically secure random data.
    pub(crate) async fn rng_retrieve(
        &self,
        request: RNGRetrieve,
        user: &UserId,
    ) -> KResult<RNGRetrieveResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "rng_retrieve");

        operations::rng_retrieve(self, request, user)
            .instrument(span)
            .await
    }

    /// This operation requests the server to seed an RNG instance with provided data.
    pub(crate) async fn rng_seed(
        &self,
        request: RNGSeed,
        user: &UserId,
    ) -> KResult<RNGSeedResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "rng_seed");

        operations::rng_seed(self, request, user)
            .instrument(span)
            .await
    }

    /// This operation enables the server to perform a PKCS#11 operation.
    ///
    /// According to KMIP 2.1 specification section 6.1.37:
    /// - PKCS#11 Function: REQUIRED - The function to perform (`C_Initialize`, `C_GetInfo`, `C_Finalize`, etc.)
    /// - Correlation Value: Optional - Must be returned if provided in a previous response
    /// - PKCS#11 Input Parameters: Optional - Parameters to the function
    ///
    /// The response contains:
    /// - PKCS#11 Function: REQUIRED - The function that was performed
    /// - PKCS#11 Return Code: REQUIRED - The PKCS#11 return code
    /// - Correlation Value: Optional - Server-defined value for client to return next
    /// - PKCS#11 Output Parameters: Optional - Parameters output from the function
    pub(crate) async fn pkcs11(&self, request: PKCS11, user: &UserId) -> KResult<PKCS11Response> {
        let span = tracing::span!(tracing::Level::ERROR, "pkcs11");

        operations::pkcs11(self, request, user)
            .instrument(span)
            .await
    }

    /// This operation requests the server to Import a Managed Object specified
    /// by its Unique Identifier. The request specifies the object being
    /// imported and all the attributes to be assigned to the object. The
    /// attribute rules for each attribute for "Initially set by" and "When
    /// implicitly set" SHALL NOT be enforced as all attributes MUST be set
    /// to the supplied values rather than any server-generated values.
    /// The response contains the Unique Identifier provided in the request or
    /// assigned by the server. The server SHALL copy the Unique Identifier
    /// returned by this operation into the ID Placeholder variable.
    ///
    /// Cosmian specific: unique identifiers starting with `[` are reserved
    /// for queries on tags. See tagging.
    /// For instance, a request for a unique identifier `[tag1]` will
    /// attempt to find a valid single object tagged with `tag1`
    pub(crate) async fn import(&self, request: Import, user: &UserId) -> KResult<ImportResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "import");

        // Box::pin :: see https://rust-lang.github.io/rust-clippy/master/index.html#large_futures
        let response = Box::pin(operations::import(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(EventType::Created, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    /// This operation requests that the server search for one or more Managed
    /// Objects, depending on the attributes specified in the request. All
    /// attributes are allowed to be used. The request MAY contain a Maximum
    /// Items field, which specifies the maximum number of objects to be
    /// returned. If the Maximum Items field is omitted, then the server MAY
    /// return all objects matched, or MAY impose an internal maximum limit due
    /// to resource limitations.
    ///
    /// The request MAY contain an Offset Items field, which specifies the
    /// number of objects to skip that satisfy the identification criteria
    /// specified in the request. An Offset Items field of 0 is the same as
    /// omitting the Offset Items field. If both Offset Items and Maximum Items
    /// are specified in the request, the server skips Offset Items objects and
    /// returns up to Maximum Items objects.
    ///
    /// If more than one object satisfies the identification criteria specified
    /// in the request, then the response MAY contain Unique Identifiers for
    /// multiple Managed Objects. Responses containing Unique Identifiers for
    /// multiple objects SHALL be returned in descending order of object
    /// creation (most recently created object first).  Returned objects SHALL
    /// match all of the attributes in the request. If no objects match, then an
    /// empty response payload is returned. If no attribute is specified in the
    /// request, any object SHALL be deemed to match the Locate request. The
    /// response MAY include Located Items which is the count of all objects
    /// that satisfy the identification criteria.
    ///
    /// The server returns a list of Unique Identifiers of the found objects,
    /// which then MAY be retrieved using the Get operation. If the objects are
    /// archived, then the Recover and Get operations are REQUIRED to be used to
    /// obtain those objects. If a single Unique Identifier is returned to the
    /// client, then the server SHALL copy the Unique Identifier returned by
    /// this operation into the ID Placeholder variable.  If the Locate
    /// operation matches more than one object, and the Maximum Items value is
    /// omitted in the request, or is set to a value larger than one, then the
    /// server SHALL empty the ID Placeholder, causing any subsequent operations
    /// that are batched with the Locate, and which do not specify a Unique
    /// Identifier explicitly, to fail. This ensures that these batched
    /// operations SHALL proceed only if a single object is returned by Locate.
    ///
    /// The Date attributes in the Locate request (e.g., Initial Date,
    /// Activation Date, etc.) are used to specify a time or a time range for
    /// the search. If a single instance of a given Date attribute is used in
    /// the request (e.g., the Activation Date), then objects with the same Date
    /// attribute are considered to be matching candidate objects. If two
    /// instances of the same Date attribute are used (i.e., with two different
    /// values specifying a range), then objects for which the Date attribute is
    /// inside or at a limit of the range are considered to be matching
    /// candidate objects. If a Date attribute is set to its largest possible
    /// value, then it is equivalent to an undefined attribute. The KMIP Usage
    /// Guide [KMIP-UG] provides examples.
    ///
    /// When the Cryptographic Usage Mask attribute is specified in the request,
    /// candidate objects are compared against this field via an operation that
    /// consists of a logical AND of the requested mask with the mask in the
    /// candidate object, and then a comparison of the resulting value with the
    /// requested mask. For example, if the request contains a mask value of
    /// 10001100010000, and a candidate object mask contains 10000100010000,
    /// then the logical AND of the two masks is 10000100010000, which is
    /// compared against the mask value in the request (10001100010000) and the
    /// match fails. This means that a matching candidate object has all of the
    /// bits set in its mask that are set in the requested mask, but MAY have
    /// additional bits set.
    ///
    /// When the Usage Limits attribute is specified in the request, matching
    /// candidate objects SHALL have a Usage Limits Count and Usage Limits Total
    /// equal to or larger than the values specified in the request.
    ///
    /// When an attribute that is defined as a structure is specified, all of
    /// the structure fields are not REQUIRED to be specified. For instance, for
    /// the Link attribute, if the Linked Object Identifier value is specified
    /// without the Link Type value, then matching candidate objects have the
    /// Linked Object Identifier as specified, irrespective of their Link Type.
    ///
    /// When the Object Group attribute and the Object Group Member flag are
    /// specified in the request, and the value specified for Object Group
    /// Member is 'Group Member Fresh', matching candidate objects SHALL be
    /// fresh objects from the object group. If there are no more fresh objects
    /// in the group, the server MAY choose to generate a new object on-the-fly,
    /// based on server policy. If the value specified for Object Group Member
    /// is 'Group Member Default', the server locates the default object as
    /// defined by server policy.
    ///
    /// The Storage Status Mask field is used to indicate whether on-line
    /// objects (not archived or destroyed), archived objects, destroyed objects
    /// or any combination of the above are to be searched. The server SHALL NOT
    /// return unique identifiers for objects that are destroyed unless the
    /// Storage Status Mask field includes the Destroyed Storage indicator. The
    /// server SHALL NOT return unique identifiers for objects that are archived
    /// unless the Storage Status Mask field includes the Archived Storage
    /// indicator.
    pub(crate) async fn locate(&self, request: Locate, user: &UserId) -> KResult<LocateResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "locate");

        // Do not over-constrain Locate by state here; filtering is handled in the
        // operation layer to include both PreActive and Active by default.
        operations::locate(self, request, None, user)
            .instrument(span)
            .await
    }

    /// This operation is used by the client to interrogate the server
    /// to determine its capabilities and/or protocol mechanisms.
    /// The Query operation SHOULD be invocable by unauthenticated clients
    /// to interrogate server features and functions.
    /// The Query Function field in the request SHALL contain one or more of the following items:
    ///         Query Operations
    ///         Query Objects
    ///         Query Server Information
    ///         Query Application Namespaces
    ///         Query Extension List
    ///         Query Extension Map
    ///         Query Attestation Types
    ///         Query RNGs
    ///         Query Validations
    ///         Query Profiles
    ///         Query Capabilities
    ///         Query Client Registration Methods
    pub(crate) async fn query(&self, request: Query) -> KResult<QueryResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "query");

        // PKCS11 is only served with an HSM and a configured Crypto Officer (see dispatch.rs).
        let pkcs11_available = self.hsm.is_some() && self.params.crypto_officer.is_configured();
        let wants_defaults = request
            .query_function
            .as_ref()
            .is_some_and(|functions| functions.contains(&QueryFunction::QueryDefaultsInformation));
        let mut response = operations::query(request, self.vendor_id(), pkcs11_available)
            .instrument(span)
            .await?;
        // The defaults set by Set Defaults (KMIP 2.1 §6.1.40 Query Defaults Information)
        if wants_defaults {
            response.defaults_information = operations::defaults::defaults_information(self);
        }
        Ok(response)
    }

    /// This operation requests the server to perform message authentication code (MAC) operation on the provided data using a Managed Cryptographic Object as the key for the MAC operation.
    ///
    /// The request contains information about the cryptographic parameters (cryptographic algorithm) and the data to be `MACed`. The cryptographic parameters MAY be omitted from the request as they can be specified as associated attributes of the Managed Cryptographic Object.
    ///
    /// The response contains the Unique Identifier of the Managed Cryptographic Object used as the key and the result of the MAC operation.
    ///
    /// The success or failure of the operation is indicated by the Result Status (and if failure the Result Reason) in the response header.
    pub(crate) async fn mac(&self, request: MAC, user: &UserId) -> KResult<MACResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "mac");

        Box::pin(operations::mac(self, request, user))
            .instrument(span)
            .await
    }

    pub(crate) async fn mac_verify(
        &self,
        request: MACVerify,
        user: &UserId,
    ) -> KResult<MACVerifyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "mac_verify");

        Box::pin(operations::mac_verify(self, request, user))
            .instrument(span)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn message(
        &self,
        request: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_messages::RequestMessage,
        user: &UserId,
    ) -> KResult<
        cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_messages::ResponseMessage,
    > {
        let span = tracing::span!(tracing::Level::ERROR, "message");

        // This is a large future, hence pinning
        Box::pin(operations::message(self, request, user))
            .instrument(span)
            .await
    }

    pub(crate) async fn register(
        &self,
        request: Register,
        user: &UserId,
    ) -> KResult<RegisterResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "register");

        let response = Box::pin(operations::register(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(EventType::Created, &response.unique_identifier, user, &[])
            .await;
        Ok(response)
    }

    // This request is used to generate a replacement key pair for an existing
    // public/private key pair.  It is analogous to the Create Key Pair operation,
    // except that attributes of the replacement key pair are copied from the
    // existing key pair, with the exception of the attributes listed in Re-key Key
    // Pair Attribute Requirements tor.
    //
    // As the replacement of the key pair takes over the name attribute for the
    // existing public/private key pair, Re-key Key Pair SHOULD only be performed
    // once on a given key pair.
    //
    // For both the existing public key and private key, the server SHALL create a
    // Link attribute of Link Type Replacement Key pointing to the replacement
    // public and private key, respectively. For both the replacement public and
    // private key, the server SHALL create a Link attribute of Link Type Replaced
    // Key pointing to the existing public and private key, respectively.
    //
    // The server SHALL copy the Private Key Unique Identifier of the replacement
    // private key returned by this operation into the ID Placeholder variable.
    //
    // An Offset MAY be used to indicate the difference between the Initial Date and
    // the Activation Date of the replacement key pair. If no Offset is specified,
    // the Activation Date and Deactivation Date values are copied from the existing
    // key pair. If Offset is set and dates exist for the existing key pair, then
    // the dates of the replacement key pair SHALL be set based on the dates of the
    // existing key pair as follows
    pub(crate) async fn rekey_keypair(
        &self,
        request: ReKeyKeyPair,
        user: &UserId,
    ) -> KResult<ReKeyKeyPairResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "rekey_keypair");

        let replaces = request
            .private_key_unique_identifier
            .as_ref()
            .map(ToString::to_string);
        let response = Box::pin(operations::rekey_keypair(self, request, user))
            .instrument(span)
            .await?;
        Box::pin(self.publish_keypair_rotated(&response, replaces.as_deref(), user, &[])).await;
        Ok(response)
    }

    /// This request is used to generate a replacement key for an existing symmetric key. It is analogous to the Create operation, except that attributes of the replacement key are copied from the existing key, with the exception of the attributes listed in Re-key Attribute Requirements.
    ///
    /// As the replacement key takes over the name attribute of the existing key, Re-key SHOULD only be performed once on a given key.
    ///
    /// The server SHALL copy the Unique Identifier of the replacement key returned by this operation into the ID Placeholder variable.
    ///
    /// For the existing key, the server SHALL create a Link attribute of Link Type Replacement Object pointing to the replacement key. For the replacement key, the server SHALL create a Link attribute of Link Type Replaced Key pointing to the existing key.
    ///
    /// An Offset MAY be used to indicate the difference between the Initial Date and the Activation Date of the replacement key. If no Offset is specified, the Activation Date, Process Start Date, Protect Stop Date and Deactivation Date values are copied from the existing key.
    pub(crate) async fn rekey(&self, request: ReKey, user: &UserId) -> KResult<ReKeyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "rekey");

        let replaces = request.unique_identifier.clone();
        let response = Box::pin(operations::rekey(self, request, user))
            .instrument(span)
            .await?;
        let details: Vec<_> = replaces
            .into_iter()
            .map(|u| ("replaces", u.to_string()))
            .collect();
        self.publish_event(
            EventType::Rotated,
            &response.unique_identifier,
            user,
            &details,
        )
        .await;
        Ok(response)
    }

    /// `ReCertify` — certificate rotation with a new UID.
    ///
    /// Creates a fresh certificate for the same subject/issuer and links old → new
    /// via `ReplacementObjectLink`. Keys referencing the old certificate are updated
    /// to point to the new one.
    pub(crate) async fn recertify(
        &self,
        request: ReCertify,
        user: &UserId,
    ) -> KResult<ReCertifyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "recertify");

        let replaces = request.unique_identifier.clone();
        let response = Box::pin(operations::recertify(self, request, user))
            .instrument(span)
            .await?;
        let details: Vec<_> = replaces
            .into_iter()
            .map(|u| ("replaces", u.to_string()))
            .collect();
        self.publish_event(
            EventType::Rotated,
            &response.unique_identifier,
            user,
            &details,
        )
        .await;
        Ok(response)
    }

    /// This operation requests the server to modify a single attribute on an existing Managed Object.
    /// Per KMIP spec §3.22, modifying `ActivationDate` on a Pre-Active object to a date in the past
    /// or the present triggers an automatic transition to the Active state.
    pub(crate) async fn modify_attribute(
        &self,
        request: ModifyAttribute,
        user: &UserId,
    ) -> KResult<ModifyAttributeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "modify_attribute");

        Box::pin(operations::modify_attribute(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to either add or modify an attribute. The request contains the Unique Identifier of the Managed Object to which the attribute pertains, along with the attribute and value. If the object did not have any instances of the attribute, one is created. If the object had exactly one instance, then it is modified. If it has more than one instance an error is raised. Read-Only attributes SHALL NOT be added or modified using this operation.
    pub(crate) async fn set_attribute(
        &self,
        request: SetAttribute,
        user: &UserId,
    ) -> KResult<SetAttributeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "set_attribute");

        Box::pin(operations::set_attribute(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to perform a signature operation on the provided data
    /// using a Managed Object specified by its Unique Identifier. The signature is returned to the client.
    pub(crate) async fn sign(&self, request: Sign, user: &UserId) -> KResult<SignResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "sign");

        Box::pin(operations::sign(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to perform a signature verify operation on the provided data using a Managed Cryptographic Object as the key for the signature verification operation.
    ///
    /// The request contains information about the cryptographic parameters (digital signature algorithm or cryptographic algorithm and hash algorithm) and the signature to be verified and MAY contain the data that was passed to the signing operation (for those algorithms which need the original data to verify a signature).
    ///
    /// The cryptographic parameters MAY be omitted from the request as they can be specified as associated attributes of the Managed Cryptographic Object.
    ///
    /// The response contains the Unique Identifier of the Managed Cryptographic Object used as the key and the OPTIONAL data recovered from the signature (for those signature algorithms where data recovery from the signature is supported). The validity of the signature is indicated by the Validity Indicator field.
    ///
    /// The response message SHALL include the Validity Indicator for single-part Signature Verify operations and for the final part of a multi-part Signature Verify operation. Non-Final parts of multi-part Signature Verify operations SHALL NOT include the Validity Indicator.
    ///
    /// The success or failure of the operation is indicated by the Result Status (and if failure the Result Reason) in the response header.
    pub(crate) async fn signature_verify(
        &self,
        request: SignatureVerify,
        user: &UserId,
    ) -> KResult<SignatureVerifyResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "signature_verify");

        Box::pin(operations::signature_verify(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to validate a certificate chain and return information on its validity. Only a single certificate chain SHALL be included in each request.
    ///
    /// The request MAY contain a list of certificate objects, and/or a list of Unique Identifiers that identify Managed Certificate objects. Together, the two lists compose a certificate chain to be validated. The request MAY also contain a date for which all certificates in the certificate chain are REQUIRED to be valid.
    ///
    /// The method or policy by which validation is conducted is a decision of the server and is outside of the scope of this protocol. Likewise, the order in which the supplied certificate chain is validated and the specification of trust anchors used to terminate validation are also controlled by the server.
    pub(crate) async fn validate(
        &self,
        request: Validate,
        user: &UserId,
    ) -> KResult<ValidateResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "validate");

        Box::pin(operations::validate_operation(self, request, user))
            .instrument(span)
            .await
    }

    /// This operation requests the server to revoke a Managed Cryptographic
    /// Object or an Opaque Object. The request contains a reason for the
    /// revocation (e.g., "key compromise", "cessation of operation", etc.). The
    /// operation has one of two effects. If the revocation reason is "key
    /// compromise" or "CA compromise", then the object is placed into the
    /// "compromised" state; the Date is set to the current date and time; and
    /// the Compromise Occurrence Date is set to the value (if provided) in the
    /// Revoke request and if a value is not provided in the Revoke request then
    /// Compromise Occurrence Date SHOULD be set to the Initial Date for the
    /// object. If the revocation reason is neither "key compromise" nor "CA
    /// compromise", the object is placed into the "deactivated" state, and the
    /// Deactivation Date is set to the current date and time.
    pub(crate) async fn revoke(&self, request: Revoke, user: &UserId) -> KResult<RevokeResponse> {
        let span = tracing::span!(tracing::Level::ERROR, "revoke");

        let reason = format!("{:?}", request.revocation_reason.revocation_reason_code);
        let response = Box::pin(operations::revoke_operation(self, request, user))
            .instrument(span)
            .await?;
        self.publish_event(
            EventType::Revoked,
            &response.unique_identifier,
            user,
            &[("reason_code", reason)],
        )
        .await;
        Ok(response)
    }
}
