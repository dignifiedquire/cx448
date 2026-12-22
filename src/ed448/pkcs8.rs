//! The PKCS#8 and SPKI encodings of Ed448 keys, as in RFC 8410.

use pkcs8::{AlgorithmIdentifierRef, Error, KeyError, ObjectIdentifier, PrivateKeyInfoRef, spki};
#[cfg(feature = "alloc")]
use pkcs8::{
    EncodePrivateKey,
    der::{
        Document, SecretDocument,
        asn1::{BitStringRef, OctetStringRef},
    },
    spki::EncodePublicKey,
};

use super::{PointBytes, SecretKey, SigningKey, VerifyingKey};

/// Algorithm [`ObjectIdentifier`] for the Ed448 digital signature algorithm (`id-Ed448`), as
/// defined in [RFC8410 §3].
///
/// [RFC8410 §3]: https://www.rfc-editor.org/rfc/rfc8410#section-3
pub const ED448_ALGORITHM_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");

/// Ed448 Algorithm Identifier.
pub const ED448_ALGORITHM_ID: AlgorithmIdentifierRef<'static> = AlgorithmIdentifierRef {
    oid: ED448_ALGORITHM_OID,
    parameters: None,
};

/// The header of the `CurvePrivateKey` of RFC 8410, section 7, an octet string of 57 bytes.
const CURVE_PRIVATE_KEY_HEADER: [u8; 2] = [0x04, 0x39];

impl TryFrom<PrivateKeyInfoRef<'_>> for SigningKey {
    type Error = Error;

    /// Returns the key of a `PrivateKeyInfo` or a `OneAsymmetricKey`.
    ///
    /// A public key in the structure must belong to the private key.
    fn try_from(info: PrivateKeyInfoRef<'_>) -> Result<Self, Error> {
        info.algorithm.assert_algorithm_oid(ED448_ALGORITHM_OID)?;
        if info.algorithm.parameters.is_some() {
            return Err(Error::ParametersMalformed);
        }

        let secret = info
            .private_key
            .as_bytes()
            .strip_prefix(&CURVE_PRIVATE_KEY_HEADER)
            .and_then(|secret| <&SecretKey>::try_from(secret).ok())
            .ok_or(KeyError::Invalid)?;
        let key = Self::from(secret);

        if let Some(public) = info.public_key {
            let public = public.as_bytes().ok_or(KeyError::Invalid)?;
            if public != key.verifying_key().as_bytes() {
                return Err(KeyError::Invalid.into());
            }
        }
        Ok(key)
    }
}

#[cfg(feature = "alloc")]
impl EncodePrivateKey for SigningKey {
    /// Returns the key as a `PrivateKeyInfo` without its public key, the form OpenSSL writes.
    fn to_pkcs8_der(&self) -> pkcs8::Result<SecretDocument> {
        let mut private_key = [0; 59];
        let (header, secret) = private_key.split_at_mut(CURVE_PRIVATE_KEY_HEADER.len());
        header.copy_from_slice(&CURVE_PRIVATE_KEY_HEADER);
        secret.copy_from_slice(self.as_bytes());

        let info = PrivateKeyInfoRef {
            algorithm: ED448_ALGORITHM_ID,
            private_key: OctetStringRef::new(&private_key)?,
            public_key: None,
        };
        let document = SecretDocument::encode_msg(&info);

        #[cfg(feature = "zeroize")]
        zeroize::Zeroize::zeroize(&mut private_key);
        Ok(document?)
    }
}

impl TryFrom<spki::SubjectPublicKeyInfoRef<'_>> for VerifyingKey {
    type Error = spki::Error;

    fn try_from(info: spki::SubjectPublicKeyInfoRef<'_>) -> spki::Result<Self> {
        info.algorithm.assert_algorithm_oid(ED448_ALGORITHM_OID)?;
        if info.algorithm.parameters.is_some() {
            return Err(spki::Error::KeyMalformed);
        }

        let bytes = info
            .subject_public_key
            .as_bytes()
            .and_then(|bytes| <&PointBytes>::try_from(bytes).ok())
            .ok_or(spki::Error::KeyMalformed)?;
        Self::from_bytes(bytes).map_err(|_| spki::Error::KeyMalformed)
    }
}

#[cfg(feature = "alloc")]
impl EncodePublicKey for VerifyingKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        spki::SubjectPublicKeyInfoRef {
            algorithm: ED448_ALGORITHM_ID,
            subject_public_key: BitStringRef::new(0, self.as_bytes())?,
        }
        .try_into()
    }
}
