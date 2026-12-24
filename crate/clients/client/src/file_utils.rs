use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use cosmian_kms_client_utils::export_utils::tag_from_object;
use cosmian_logger::info;
use serde::{Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{
    cosmian_kmip::{
        kmip_2_1::{extra::BulkData, kmip_objects::Object},
        ttlv::{TTLV, from_ttlv, to_ttlv},
    },
    error::{KmsClientError, result::KmsClientResultHelper},
};

/// Read all bytes from a file
/// # Errors
/// If the file cannot be opened or read, an error is returned.
pub fn read_bytes_from_file(file: &impl AsRef<Path>) -> Result<Vec<u8>, KmsClientError> {
    fs::read(file).with_context(|| format!("could not read the file {}", file.as_ref().display()))
}

/// Read an object T from a JSON file
/// # Errors
/// If the file cannot be opened or read, an error is returned.
pub fn read_from_json_file<T>(file: &impl AsRef<Path>) -> Result<T, KmsClientError>
where
    T: DeserializeOwned,
{
    let buffer = read_bytes_from_file(file)?;
    serde_json::from_slice::<T>(&buffer).context("failed parsing the object from the json file")
}

/// Read an object from KMIP JSON TTLV bytes slice
/// # Errors
/// If the file cannot be opened or read, an error is returned.
pub fn read_object_from_json_ttlv_bytes(bytes: &[u8]) -> Result<Object, KmsClientError> {
    // Read the object from the file
    let ttlv = serde_json::from_slice::<TTLV>(bytes)
        .context("failed parsing the object from the bytes")?;
    // Deserialize the object
    let object: Object = from_ttlv(&ttlv)?;
    Ok(object)
}

/// Read an  object from a KMIP JSON TTLV file
/// # Errors
/// If the file cannot be opened or read, an error is returned.
pub fn read_object_from_json_ttlv_file(object_file: &PathBuf) -> Result<Object, KmsClientError> {
    let bytes = read_bytes_from_file(object_file)?;
    read_object_from_json_ttlv_bytes(&bytes)
}

/// A command output written atomically: the bytes go to a temporary file (`.ckms-XXXXXX.tmp`) in
/// the destination directory, which [`OutputFile::commit`] flushes to disk and renames over the
/// destination.
///
/// Until `commit`, the destination keeps its previous content (or stays absent); dropping an
/// uncommitted `OutputFile` (a failed command) deletes the temporary file, but a killed process
/// leaves it behind. The rename replaces the destination name only: a hard-linked destination
/// leaves its other names untouched.
///
/// - A destination that is a symbolic link (`/dev/stdout` included) is refused: the link is never
///   written through. So is a directory or a read-only file.
/// - A character device (`/dev/null`) is written in place, without a temporary file and without
///   touching its permissions; so is a FIFO, for public outputs only, since a FIFO planted by
///   another user must never receive a secret. Other special files are refused.
/// - The output file belongs to the running user. A private output is readable by its owner only
///   (0600 on Unix); a public one keeps the permission bits of the file it replaces, or gets the
///   default `umask` mode when new.
pub struct OutputFile {
    path: PathBuf,
    target: OutputTarget,
}

enum OutputTarget {
    /// Renamed over `destination` (the output path, verbatim on Windows) on commit.
    Temporary {
        temp: NamedTempFile,
        destination: PathBuf,
    },
    /// Character device or FIFO: replacing it atomically is meaningless.
    InPlace(File),
}

impl OutputFile {
    /// Start writing the public output `path` (see [`OutputFile`]).
    /// # Errors
    /// If `path` is a symbolic link, a directory, a read-only file or an unsupported special
    /// file, or the temporary file cannot be created.
    pub fn create(path: &impl AsRef<Path>) -> Result<Self, KmsClientError> {
        Self::open(path.as_ref(), false)
    }

    /// Start writing the output `path`, readable by its owner only (see [`OutputFile`]).
    /// # Errors
    /// If `path` is a symbolic link, a directory, a read-only file or a special file other than
    /// a character device, or the temporary file cannot be created.
    pub fn create_private(path: &impl AsRef<Path>) -> Result<Self, KmsClientError> {
        Self::open(path.as_ref(), true)
    }

    fn open(path: &Path, private: bool) -> Result<Self, KmsClientError> {
        let refuse = |reason: &str| {
            Err(KmsClientError::Default(format!(
                "refusing to write {}: {reason}",
                path.display()
            )))
        };
        let existing = match fs::symlink_metadata(path) {
            Ok(metadata) => Some(metadata),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(e).with_context(|| format!("could not inspect {}", path.display()));
            }
        };
        let target = match existing {
            None => temporary_file(path, None, private)?,
            Some(metadata) => {
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    return refuse("it is a symbolic link; pass the path of its target");
                }
                if file_type.is_dir() {
                    return refuse("it is a directory");
                }
                if metadata.permissions().readonly() {
                    return refuse("it is read-only");
                }
                if metadata.is_file() {
                    temporary_file(path, Some(&metadata), private)?
                } else if writable_in_place(file_type, private) {
                    OutputTarget::InPlace(open_in_place(path, private)?)
                } else {
                    return refuse(
                        "only regular files, character devices and, for non-secret outputs, \
                         FIFOs can be written",
                    );
                }
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            target,
        })
    }

    /// Flush the output to disk and rename it over the destination.
    /// # Errors
    /// If the data cannot be synced or the destination cannot be replaced; the destination is
    /// then left as it was.
    pub fn commit(self) -> Result<(), KmsClientError> {
        let Self { path, target } = self;
        match target {
            OutputTarget::InPlace(_) => Ok(()),
            OutputTarget::Temporary { temp, destination } => {
                temp.as_file().sync_all().with_context(|| {
                    format!("could not flush the output for {}", path.display())
                })?;
                temp.persist(&destination)
                    .map_err(|e| e.error)
                    .with_context(|| format!("could not replace {}", path.display()))?;
                Ok(())
            }
        }
    }

    fn file(&mut self) -> &mut File {
        match &mut self.target {
            OutputTarget::Temporary { temp, .. } => temp.as_file_mut(),
            OutputTarget::InPlace(file) => file,
        }
    }

    fn write_all_and_commit(mut self, bytes: &[u8]) -> Result<(), KmsClientError> {
        self.write_all(bytes).with_context(|| {
            format!(
                "failed writing {} bytes to {}",
                bytes.len(),
                self.path.display()
            )
        })?;
        self.commit()
    }
}

impl Write for OutputFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file().flush()
    }
}

/// Same creation mode as `fs::write` (0666, the kernel applies the `umask`) instead of
/// tempfile's owner-only default.
#[cfg(unix)]
fn default_public_mode(builder: &mut tempfile::Builder<'_, '_>) {
    use std::os::unix::fs::PermissionsExt;
    builder.permissions(fs::Permissions::from_mode(0o666));
}

/// Same creation mode as `fs::write`: the platform default.
#[cfg(not(unix))]
fn default_public_mode(_builder: &mut tempfile::Builder<'_, '_>) {}

/// The path the temporary file of `path` is renamed to: `path` in its absolute directory.
fn rename_destination(path: &Path) -> Result<PathBuf, KmsClientError> {
    let name = path.file_name().ok_or_else(|| {
        KmsClientError::Default(format!(
            "refusing to write {}: it has no file name",
            path.display()
        ))
    })?;
    let dir = absolute_dir(parent_dir(path))
        .with_context(|| format!("could not create a temporary file for {}", path.display()))?;
    Ok(dir.join(name))
}

#[cfg(not(windows))]
fn absolute_dir(dir: &Path) -> io::Result<PathBuf> {
    std::path::absolute(dir)
}

/// Verbatim (`\\?\`) path from `canonicalize`: tempfile passes the paths as given to
/// `MoveFileExW`, which fails beyond `MAX_PATH` (260 characters) otherwise.
#[cfg(windows)]
fn absolute_dir(dir: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(dir)
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Create the temporary file of `path` in its directory, with the permissions described in
/// [`OutputFile`]; `existing` is the regular file it will replace.
fn temporary_file(
    path: &Path,
    existing: Option<&fs::Metadata>,
    private: bool,
) -> Result<OutputTarget, KmsClientError> {
    let destination = rename_destination(path)?;
    let dir = parent_dir(&destination);
    let mut builder = tempfile::Builder::new();
    // A fixed short prefix: deriving it from the file name would fail on names near NAME_MAX.
    builder.prefix(".ckms-").suffix(".tmp");
    if !private && existing.is_none() {
        default_public_mode(&mut builder);
    }
    // tempfile creates the file with `O_EXCL`, owner-only (0600 on Unix) by default.
    let temp = builder
        .tempfile_in(dir)
        .with_context(|| format!("could not create a temporary file for {}", path.display()))?;
    if let (false, Some(metadata)) = (private, existing) {
        temp.as_file()
            .set_permissions(metadata.permissions())
            .with_context(|| format!("could not copy the permissions of {}", path.display()))?;
    }
    Ok(OutputTarget::Temporary { temp, destination })
}

/// Open the special file `path` for writing, refusing it when the opened file is no longer one
/// that may receive the output (for example a symbolic link to a regular file swapped in after
/// the check): nothing is ever written in place into a regular file.
fn open_in_place(path: &Path, private: bool) -> Result<File, KmsClientError> {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("could not open {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("could not inspect {}", path.display()))?;
    if opened.is_file() || !writable_in_place(opened.file_type(), private) {
        return Err(KmsClientError::Default(format!(
            "refusing to write {}: it was replaced while being opened",
            path.display()
        )));
    }
    Ok(file)
}

/// Character devices cannot be created by unprivileged users; a FIFO can, so it only receives
/// public outputs.
#[cfg(unix)]
fn writable_in_place(file_type: fs::FileType, private: bool) -> bool {
    use std::os::unix::fs::FileTypeExt;
    file_type.is_char_device() || (!private && file_type.is_fifo())
}

/// On Windows, special files (`NUL`) keep the in-place write of earlier releases.
#[cfg(not(unix))]
fn writable_in_place(_file_type: fs::FileType, _private: bool) -> bool {
    true
}

/// Write all bytes to a file, atomically (see [`OutputFile`]).
/// # Errors
/// If the file cannot be created, written or renamed, an error is returned.
pub fn write_bytes_to_file(bytes: &[u8], file: &impl AsRef<Path>) -> Result<(), KmsClientError> {
    OutputFile::create(file)?.write_all_and_commit(bytes)
}

/// On Unix, make `options` create the file readable and writable by its owner only (0600) when
/// `private`; no-op on other platforms.
#[cfg(unix)]
pub fn restrict_to_owner(options: &mut fs::OpenOptions, private: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    if private {
        options.mode(0o600);
    }
}

/// On Unix, make `options` create the file readable and writable by its owner only (0600) when
/// `private`; no-op on other platforms.
#[cfg(not(unix))]
pub fn restrict_to_owner(_options: &mut fs::OpenOptions, _private: bool) {}

/// Write `bytes` to `file` atomically, readable by its owner only, an existing file included
/// (see [`OutputFile::create_private`]).
/// # Errors
/// If the file cannot be created, written or renamed, an error is returned.
pub fn write_private_bytes_to_file(
    bytes: &[u8],
    file: &impl AsRef<Path>,
) -> Result<(), KmsClientError> {
    OutputFile::create_private(file)?.write_all_and_commit(bytes)
}

/// Write a JSON object to a file
/// # Errors
/// If the file cannot be opened or written, an error is returned.
pub fn write_json_object_to_file<T>(
    json_object: &T,
    file: &impl AsRef<Path>,
) -> Result<(), KmsClientError>
where
    T: Serialize,
{
    let bytes = serde_json::to_vec::<T>(json_object)
        .context("failed writing the object from the json object")?;
    write_bytes_to_file(&bytes, file)
}

/// Writes a KMIP Object to a JSON TTLV in a file.
/// # Errors
/// If the file cannot be opened or written, an error is returned.
pub fn write_kmip_object_to_file(
    kmip_object: &Object,
    object_file: &impl AsRef<Path>,
) -> Result<(), KmsClientError> {
    let mut ttlv = to_ttlv(kmip_object)?;
    ttlv.tag = tag_from_object(kmip_object).into();
    // The object can be a private key.
    let bytes =
        serde_json::to_vec(&ttlv).context("failed writing the object from the json object")?;
    write_private_bytes_to_file(&bytes, object_file)
}

/// Write the decrypted data to a file
///
/// If no `output_file` is provided, then
/// it reuses the `input_file` name with the extension `plain`.
/// # Errors
/// If the file cannot be opened or written, an error is returned.
pub fn write_single_decrypted_data(
    plaintext: &[u8],
    input_file: &Path,
    output_file: Option<&PathBuf>,
) -> Result<(), KmsClientError> {
    let output_file = output_file.map_or_else(
        || input_file.with_extension("plain"),
        std::clone::Clone::clone,
    );

    write_private_bytes_to_file(plaintext, &output_file)
        .context("failed to write the decrypted file")?;

    info!("The decrypted file is available at {output_file:?}");
    Ok(())
}

/// Write the encrypted data to a file
///
/// If no `output_file` is provided, then
/// it reuses the `input_file` name with the extension `enc`.
/// # Errors
/// If the file cannot be opened or written, an error is returned.
pub fn write_single_encrypted_data(
    encrypted_data: &[u8],
    input_file: &Path,
    output_file: Option<&PathBuf>,
) -> Result<(), KmsClientError> {
    // Write the encrypted file
    let output_file = output_file.map_or_else(
        || input_file.with_extension("enc"),
        std::clone::Clone::clone,
    );

    write_bytes_to_file(encrypted_data, &output_file)
        .context("failed to write the encrypted file")?;

    info!("The encrypted file is available at {output_file:?}");
    Ok(())
}

/// Read all bytes from multiple files and serialize them
/// into a unique vector as a generic `BulkData` (bulk mode)
/// # Errors
/// If the file cannot be opened or read, an error is returned.
pub fn read_bytes_from_files_to_bulk(input_files: &[PathBuf]) -> Result<Vec<u8>, KmsClientError> {
    let contents = input_files
        .iter()
        .map(|input_file| read_bytes_from_file(input_file).map(Zeroizing::new))
        .collect::<Result<Vec<_>, _>>()?;
    let mut serialized = BulkData::new(contents).serialize()?;
    Ok(std::mem::take(&mut *serialized))
}

/// Write bulk decrypted data
///
/// Bulk data is compound of multiple chunks of data.
/// Sizes are written using LEB-128 serialization.
///
/// Each chunk of plaintext data is written to its own file.
/// # Errors
/// If decryption fails
pub fn write_bulk_decrypted_data(
    plaintext: &[u8],
    input_files: &[PathBuf],
    output_file: Option<&PathBuf>,
) -> Result<(), KmsClientError> {
    let bulk = BulkData::deserialize(plaintext)?;
    let nb_chunks = bulk.len();

    bulk.iter().enumerate().try_for_each(|(idx, chunk_data)| {
        // Write plaintext data to its own file
        // Reuse input file names if there are multiple inputs (and ignore `output_file`)
        let input_file = input_files.get(idx).ok_or_else(|| {
            KmsClientError::Conversion(format!("missing input file for chunk {idx}"))
        })?;
        let output_file = match output_file {
            Some(output_file) if nb_chunks > 1 => {
                let file_name = input_file.file_name().ok_or_else(|| {
                    KmsClientError::Conversion(format!(
                        "cannot get file name from input file {}",
                        input_file.display()
                    ))
                })?;
                output_file.join(PathBuf::from(file_name).with_extension("plain"))
            }
            _ => output_file.map_or_else(
                || input_file.with_extension("plain"),
                std::clone::Clone::clone,
            ),
        };

        write_private_bytes_to_file(chunk_data, &output_file)?;

        info!("The decrypted file is available at {output_file:?}");
        Ok(())
    })
}

/// Write bulk encrypted data
///
/// Bulk data is compound of multiple chunks of data.
/// Sizes are written using LEB-128 serialization.
///
/// Each chunk of data:
/// - is compound of encrypted header + encrypted data
/// - is written to its own file.
/// # Errors:
/// If encryption fails
/// # Errors
/// If encryption fails
pub fn write_bulk_encrypted_data(
    plaintext: &[u8],
    input_files: &[PathBuf],
    output_file: Option<&PathBuf>,
) -> Result<(), KmsClientError> {
    let bulk = BulkData::deserialize(plaintext)?;
    let nb_chunks = bulk.len();

    bulk.iter().enumerate().try_for_each(|(idx, chunk_data)| {
        // Write encrypted data to its own file
        // Reuse input file names if there are multiple inputs (and ignore `output_file`)
        let input_file = input_files.get(idx).ok_or_else(|| {
            KmsClientError::Conversion(format!("missing input file for chunk {idx}"))
        })?;
        let output_file = match output_file {
            Some(output_file) if nb_chunks > 1 => {
                let file_name = input_file.file_name().ok_or_else(|| {
                    KmsClientError::Conversion(format!(
                        "cannot get file name from input file {}",
                        input_file.display()
                    ))
                })?;
                output_file.join(PathBuf::from(file_name).with_extension("enc"))
            }
            _ => output_file.map_or_else(
                || input_file.with_extension("enc"),
                std::clone::Clone::clone,
            ),
        };

        write_bytes_to_file(chunk_data, &output_file)?;

        info!("The encrypted file is available at {output_file:?}");
        Ok(())
    })
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests for the bulk read/write helpers of `file_utils`.

    use std::path::PathBuf;

    use super::{
        OutputFile, read_bytes_from_file, write_bulk_decrypted_data, write_bulk_encrypted_data,
        write_bytes_to_file, write_private_bytes_to_file,
    };
    use crate::cosmian_kmip::kmip_2_1::extra::BulkData;

    fn bulk(chunks: &[&[u8]]) -> Vec<u8> {
        BulkData::from(chunks.iter().map(|c| c.to_vec()).collect::<Vec<_>>())
            .serialize()
            .unwrap()
            .to_vec()
    }

    /// A fresh, empty, uniquely named scratch directory removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "kms_client_characterization_{name}_{}",
                std::process::id()
            ));
            std::fs::remove_dir_all(&dir).ok();
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, file: &str) -> PathBuf {
            self.0.join(file)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_multiple_inputs_into_output_dir() {
        let scratch = Scratch::new("enc_multi_dir");
        let out_dir = scratch.path("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let inputs = [
            scratch.path("a.txt"),
            scratch.path("b.bin"),
            scratch.path("c"),
        ];
        let data = bulk(&[b"first", b"", b"third-chunk"]);
        write_bulk_encrypted_data(&data, &inputs, Some(&out_dir)).unwrap();
        assert_eq!(std::fs::read(out_dir.join("a.enc")).unwrap(), b"first");
        assert_eq!(std::fs::read(out_dir.join("b.enc")).unwrap(), b"");
        assert_eq!(
            std::fs::read(out_dir.join("c.enc")).unwrap(),
            b"third-chunk"
        );
        assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 3);
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_multiple_inputs_without_output() {
        let scratch = Scratch::new("enc_multi_none");
        let inputs = [scratch.path("a.txt"), scratch.path("b.bin")];
        let data = bulk(&[b"alpha", b"beta"]);
        write_bulk_encrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(std::fs::read(scratch.path("a.enc")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(scratch.path("b.enc")).unwrap(), b"beta");
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_single_chunk_uses_output_file_as_is() {
        let scratch = Scratch::new("enc_single_out");
        let inputs = [scratch.path("a.txt")];
        let output = scratch.path("explicit.out");
        let data = bulk(&[b"only"]);
        write_bulk_encrypted_data(&data, &inputs, Some(&output)).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"only");
        assert!(!scratch.path("a.enc").exists());
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_single_chunk_without_output() {
        let scratch = Scratch::new("enc_single_none");
        let inputs = [scratch.path("data.tar.gz")];
        let data = bulk(&[b"only"]);
        write_bulk_encrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(
            std::fs::read(scratch.path("data.tar.enc")).unwrap(),
            b"only"
        );
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_extra_inputs_are_ignored() {
        let scratch = Scratch::new("enc_extra");
        let inputs = [
            scratch.path("a.txt"),
            scratch.path("b.txt"),
            scratch.path("c.txt"),
        ];
        let data = bulk(&[b"one", b"two"]);
        write_bulk_encrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(std::fs::read(scratch.path("a.enc")).unwrap(), b"one");
        assert_eq!(std::fs::read(scratch.path("b.enc")).unwrap(), b"two");
        assert!(!scratch.path("c.enc").exists());
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_zero_chunks_writes_nothing() {
        let scratch = Scratch::new("enc_zero");
        write_bulk_encrypted_data(&bulk(&[]), &[scratch.path("a.txt")], None).unwrap();
        assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 0);
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_input_without_file_name() {
        let scratch = Scratch::new("enc_no_name");
        let out_dir = scratch.path("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let inputs = [scratch.path("a.txt"), PathBuf::from("..")];
        let data = bulk(&[b"one", b"two"]);
        let err = write_bulk_encrypted_data(&data, &inputs, Some(&out_dir)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid conversion: cannot get file name from input file .."
        );
        assert_eq!(std::fs::read(out_dir.join("a.enc")).unwrap(), b"one");
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_multiple_inputs_into_output_dir() {
        let scratch = Scratch::new("dec_multi_dir");
        let out_dir = scratch.path("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let inputs = [
            scratch.path("a.txt.enc"),
            scratch.path("b.enc"),
            scratch.path("c"),
        ];
        let data = bulk(&[b"first", b"second", b""]);
        write_bulk_decrypted_data(&data, &inputs, Some(&out_dir)).unwrap();
        assert_eq!(
            std::fs::read(out_dir.join("a.txt.plain")).unwrap(),
            b"first"
        );
        assert_eq!(std::fs::read(out_dir.join("b.plain")).unwrap(), b"second");
        assert_eq!(std::fs::read(out_dir.join("c.plain")).unwrap(), b"");
        assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 3);
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_multiple_inputs_without_output() {
        let scratch = Scratch::new("dec_multi_none");
        let inputs = [scratch.path("a.enc"), scratch.path("b.enc")];
        let data = bulk(&[b"alpha", b"beta"]);
        write_bulk_decrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(std::fs::read(scratch.path("a.plain")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(scratch.path("b.plain")).unwrap(), b"beta");
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_single_chunk_uses_output_file_as_is() {
        let scratch = Scratch::new("dec_single_out");
        let inputs = [scratch.path("a.enc")];
        let output = scratch.path("explicit.out");
        let data = bulk(&[b"only"]);
        write_bulk_decrypted_data(&data, &inputs, Some(&output)).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"only");
        assert!(!scratch.path("a.plain").exists());
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_single_chunk_without_output() {
        let scratch = Scratch::new("dec_single_none");
        let inputs = [scratch.path("a.enc")];
        let data = bulk(&[b"only"]);
        write_bulk_decrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(std::fs::read(scratch.path("a.plain")).unwrap(), b"only");
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_extra_inputs_are_ignored() {
        let scratch = Scratch::new("dec_extra");
        let inputs = [
            scratch.path("a.enc"),
            scratch.path("b.enc"),
            scratch.path("c.enc"),
        ];
        let data = bulk(&[b"one", b"two"]);
        write_bulk_decrypted_data(&data, &inputs, None).unwrap();
        assert_eq!(std::fs::read(scratch.path("a.plain")).unwrap(), b"one");
        assert_eq!(std::fs::read(scratch.path("b.plain")).unwrap(), b"two");
        assert!(!scratch.path("c.plain").exists());
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_zero_chunks_writes_nothing() {
        let scratch = Scratch::new("dec_zero");
        write_bulk_decrypted_data(&bulk(&[]), &[scratch.path("a.enc")], None).unwrap();
        assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 0);
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_input_without_file_name() {
        let scratch = Scratch::new("dec_no_name");
        let out_dir = scratch.path("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let inputs = [scratch.path("a.enc"), PathBuf::from("..")];
        let data = bulk(&[b"one", b"two"]);
        let err = write_bulk_decrypted_data(&data, &inputs, Some(&out_dir)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid conversion: cannot get file name from input file .."
        );
        assert_eq!(std::fs::read(out_dir.join("a.plain")).unwrap(), b"one");
    }

    #[test]
    fn characterization_write_bulk_encrypted_data_fewer_inputs_than_chunks() {
        let scratch = Scratch::new("enc_few_inputs");
        let data = bulk(&[b"one", b"two"]);
        let err = write_bulk_encrypted_data(&data, &[scratch.path("a.txt")], None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid conversion: missing input file for chunk 1"
        );
        assert_eq!(std::fs::read(scratch.path("a.enc")).unwrap(), b"one");
    }

    #[test]
    fn characterization_write_bulk_decrypted_data_fewer_inputs_than_chunks() {
        let scratch = Scratch::new("dec_few_inputs");
        let data = bulk(&[b"one", b"two"]);
        let err = write_bulk_decrypted_data(&data, &[scratch.path("a.enc")], None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid conversion: missing input file for chunk 1"
        );
        assert_eq!(std::fs::read(scratch.path("a.plain")).unwrap(), b"one");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_bytes_to_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("private_write");
        let new = scratch.path("new");
        write_private_bytes_to_file(b"new", &new).unwrap();
        let existing = scratch.path("existing");
        std::fs::write(&existing, b"old content").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_bytes_to_file(b"x", &existing).unwrap();
        assert_eq!(entries(&scratch.0), ["existing", "new"]);
        for (path, content) in [(&new, &b"new"[..]), (&existing, &b"x"[..])] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            assert_eq!(std::fs::read(path).unwrap(), content);
        }
    }

    /// Names in `dir`, sorted: proves no temporary file is left behind.
    fn entries(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn write_bytes_to_file_creates_and_replaces_without_leftovers() {
        let scratch = Scratch::new("atomic_write");
        let out = scratch.path("out");
        write_bytes_to_file(b"first", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"first");
        write_private_bytes_to_file(b"second", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"second");
        write_bytes_to_file(b"", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"");
        assert_eq!(entries(&scratch.0), ["out"]);
    }

    #[test]
    fn uncommitted_output_leaves_the_destination_as_it_was() {
        use std::io::Write;

        let scratch = Scratch::new("uncommitted");
        let existing = scratch.path("existing");
        std::fs::write(&existing, b"previous").unwrap();
        let mut output = OutputFile::create_private(&existing).unwrap();
        output.write_all(b"partial").unwrap();
        drop(output);
        assert_eq!(std::fs::read(&existing).unwrap(), b"previous");

        let absent = scratch.path("absent");
        let mut output = OutputFile::create(&absent).unwrap();
        output.write_all(b"partial").unwrap();
        drop(output);
        assert!(!absent.exists());
        assert_eq!(entries(&scratch.0), ["existing"]);
    }

    #[test]
    fn hard_linked_output_keeps_the_other_name_intact() {
        let scratch = Scratch::new("hard_link");
        let input = scratch.path("input");
        let out = scratch.path("out");
        std::fs::write(&input, b"input data").unwrap();
        std::fs::hard_link(&input, &out).unwrap();
        write_private_bytes_to_file(b"output", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"output");
        assert_eq!(std::fs::read(&input).unwrap(), b"input data");
    }

    #[test]
    fn directory_or_missing_parent_is_refused() {
        let scratch = Scratch::new("bad_destination");
        let dir = scratch.path("dir");
        std::fs::create_dir(&dir).unwrap();
        let err = write_bytes_to_file(b"x", &dir).unwrap_err().to_string();
        assert!(err.contains("it is a directory"), "{err}");
        assert!(dir.is_dir());
        assert_eq!(entries(&dir), Vec::<String>::new());

        let orphan = scratch.path("missing/out");
        let err = write_bytes_to_file(b"x", &orphan).unwrap_err().to_string();
        assert!(err.contains("could not create a temporary file"), "{err}");
        assert_eq!(entries(&scratch.0), ["dir"]);
    }

    #[cfg(unix)]
    #[test]
    fn path_without_file_name_is_refused() {
        let scratch = Scratch::new("no_file_name");
        let err = write_bytes_to_file(b"x", &scratch.path("missing/.."))
            .unwrap_err()
            .to_string();
        assert!(err.contains("it has no file name"), "{err}");
        assert_eq!(entries(&scratch.0), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_output_is_refused_and_left_untouched() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("symlink");
        let target = scratch.path("target");
        std::fs::write(&target, b"target data").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = scratch.path("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for result in [
            write_private_bytes_to_file(b"x", &link),
            write_bytes_to_file(b"x", &link),
        ] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("it is a symbolic link"), "{err}");
        }
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"target data");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        let dangling = scratch.path("dangling");
        let missing = scratch.path("missing");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        let err = write_private_bytes_to_file(b"x", &dangling)
            .unwrap_err()
            .to_string();
        assert!(err.contains("it is a symbolic link"), "{err}");
        assert!(!missing.exists());
        assert_eq!(entries(&scratch.0), ["dangling", "link", "target"]);
    }

    #[cfg(unix)]
    #[test]
    fn public_output_keeps_or_defaults_its_mode() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("public_mode");
        let existing = scratch.path("existing");
        std::fs::write(&existing, b"old").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_bytes_to_file(b"new", &existing).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&existing), 0o640);

        let reference = scratch.path("reference");
        std::fs::write(&reference, b"").unwrap();
        let new = scratch.path("new");
        write_bytes_to_file(b"new", &new).unwrap();
        assert_eq!(mode(&new), mode(&reference));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_receives_public_outputs_only() {
        use std::io::Read;

        let scratch = Scratch::new("fifo");
        let fifo = scratch.path("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let err = write_private_bytes_to_file(b"secret", &fifo)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("only regular files, character devices"),
            "{err}"
        );

        let reader_path = fifo.clone();
        let reader = std::thread::spawn(move || {
            let mut received = Vec::new();
            std::fs::File::open(reader_path)
                .unwrap()
                .read_to_end(&mut received)
                .unwrap();
            received
        });
        write_bytes_to_file(b"public", &fifo).unwrap();
        assert_eq!(reader.join().unwrap(), b"public");
        assert_eq!(entries(&scratch.0), ["fifo"]);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_destination_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("read_only");
        let existing = scratch.path("existing");
        std::fs::write(&existing, b"protected").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o444)).unwrap();
        for result in [
            write_bytes_to_file(b"x", &existing),
            write_private_bytes_to_file(b"x", &existing),
        ] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("it is read-only"), "{err}");
        }
        assert_eq!(std::fs::read(&existing).unwrap(), b"protected");
        assert_eq!(entries(&scratch.0), ["existing"]);
    }

    #[test]
    fn name_at_the_length_limit_is_written() {
        let scratch = Scratch::new("long_name");
        let name = "n".repeat(255);
        write_bytes_to_file(b"x", &scratch.path(&name)).unwrap();
        assert_eq!(entries(&scratch.0), [name]);
    }

    #[cfg(unix)]
    #[test]
    fn device_output_is_written_in_place() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let dev_null = std::path::Path::new("/dev/null");
        let before = std::fs::metadata(dev_null).unwrap().permissions().mode();
        write_private_bytes_to_file(b"discarded", &dev_null).unwrap();
        let after = std::fs::metadata(dev_null).unwrap();
        assert!(after.file_type().is_char_device());
        assert_eq!(after.permissions().mode(), before);
    }

    #[test]
    fn read_bytes_from_file_returns_the_content_or_names_the_path() {
        let scratch = Scratch::new("read_bytes");
        let file = scratch.path("data.bin");
        std::fs::write(&file, [1_u8, 2, 3]).unwrap();
        assert_eq!(read_bytes_from_file(&file).unwrap(), vec![1, 2, 3]);

        let missing = scratch.path("missing.bin");
        let err = read_bytes_from_file(&missing).unwrap_err().to_string();
        assert!(
            err.contains(&format!("could not read the file {}", missing.display())),
            "{err}"
        );
    }
}
