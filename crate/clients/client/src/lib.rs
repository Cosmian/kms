pub use config::{GmailApiConf, KmsClientConfig};
pub use cosmian_kms_client_utils::reexport::cosmian_kmip::{
    self, kmip_0, kmip_1_4, kmip_2_1, pad_be_bytes,
};
pub use error::{KmsClientError, result::KmsClientResult};
pub use export_utils::{
    ExportObjectParams, batch_export_objects, export_object, get_unrevoked_object,
};
pub use file_utils::{
    create_private_file, read_bytes_from_file, read_bytes_from_files_to_bulk, read_from_json_file,
    read_object_from_json_ttlv_bytes, read_object_from_json_ttlv_file, restrict_to_owner,
    write_bulk_decrypted_data, write_bulk_encrypted_data, write_bytes_to_file,
    write_json_object_to_file, write_kmip_object_to_file, write_private_bytes_to_file,
    write_single_decrypted_data, write_single_encrypted_data,
};
pub use kms_rest_client::{CbomRequest, KmsClient};

mod batch_utils;
mod config;
mod error;
mod export_utils;
mod file_utils;
pub mod http_client;
pub mod jose;
mod kms_rest_client;

pub mod reexport {
    pub use cosmian_kms_client_utils::{
        self,
        reexport::{cosmian_config_utils, cosmian_kmip, cosmian_kms_access},
    };

    pub use crate::http_client as cosmian_http_client;
}
