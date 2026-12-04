use super::Pkcs11Error;

pub(crate) type Pkcs11Result<R> = Result<R, Pkcs11Error>;
