use core::cmp::Ordering;
use core::fmt::Debug;
use core::iter;

use pki_types::{SignatureVerificationAlgorithm, UnixTime};

use crate::error::Error;
use crate::verify_cert::{Budget, PathNode, Role};
use crate::{DerTypeId, der, public_values_eq};

mod types;
pub use types::{
    BorrowedCertRevocationList, BorrowedRevokedCert, CertRevocationList, RevocationReason,
};
#[cfg(feature = "alloc")]
pub use types::{OwnedCertRevocationList, OwnedRevokedCert};

/// Builds a RevocationOptions instance to control how revocation checking is performed.
#[derive(Debug, Copy, Clone)]
pub struct RevocationOptionsBuilder<'a> {
    crls: &'a [&'a CertRevocationList<'a>],

    depth: RevocationCheckDepth,

    status_policy: UnknownStatusPolicy,

    expiration_policy: ExpirationPolicy,
}

impl<'a> RevocationOptionsBuilder<'a> {
    /// Create a builder that will perform revocation checking using the provided certificate
    /// revocation lists (CRLs). At least one CRL must be provided.
    ///
    /// Use [RevocationOptionsBuilder::build] to create a [RevocationOptions] instance.
    ///
    /// By default revocation checking will be performed on both the end-entity (leaf) certificate
    /// and intermediate certificates. This can be customized using the
    /// [RevocationOptionsBuilder::with_depth] method.
    ///
    /// By default revocation checking will fail if the revocation status of a certificate cannot
    /// be determined. This can be customized using the
    /// [RevocationOptionsBuilder::with_status_policy] method.
    ///
    /// By default revocation checking will *not* fail if the verification time is beyond the time
    /// in the CRL nextUpdate field. This can be customized using the
    /// [RevocationOptionsBuilder::with_expiration_policy] method.
    ///
    /// Within each applicable scope (same DER-encoded issuer and issuing distribution point),
    /// the highest CRL number verified with the path issuer's key takes precedence. If a usable
    /// CRL at that number lists the certificate, a clean CRL in another scope cannot override it.
    pub fn new(crls: &'a [&'a CertRevocationList<'a>]) -> Result<Self, CrlsRequired> {
        if crls.is_empty() {
            return Err(CrlsRequired(()));
        }

        Ok(Self {
            crls,
            depth: RevocationCheckDepth::Chain,
            status_policy: UnknownStatusPolicy::Deny,
            expiration_policy: ExpirationPolicy::Ignore,
        })
    }

    /// Customize the depth at which revocation checking will be performed, controlling
    /// whether only the end-entity (leaf) certificate in the chain to a trust anchor will
    /// have its revocation status checked, or whether the intermediate certificates will as well.
    pub fn with_depth(mut self, depth: RevocationCheckDepth) -> Self {
        self.depth = depth;
        self
    }

    /// Customize whether unknown revocation status is an error, or permitted.
    pub fn with_status_policy(mut self, policy: UnknownStatusPolicy) -> Self {
        self.status_policy = policy;
        self
    }

    /// Customize whether the CRL nextUpdate field (i.e. expiration) is enforced.
    pub fn with_expiration_policy(mut self, policy: ExpirationPolicy) -> Self {
        self.expiration_policy = policy;
        self
    }

    /// Construct a [RevocationOptions] instance based on the builder's configuration.
    pub fn build(self) -> RevocationOptions<'a> {
        RevocationOptions {
            crls: self.crls,
            depth: self.depth,
            status_policy: self.status_policy,
            expiration_policy: self.expiration_policy,
        }
    }
}

/// Describes how revocation checking is performed, if at all. Can be constructed with a
/// [RevocationOptionsBuilder] instance.
#[derive(Debug, Copy, Clone)]
pub struct RevocationOptions<'a> {
    pub(crate) crls: &'a [&'a CertRevocationList<'a>],
    pub(crate) depth: RevocationCheckDepth,
    pub(crate) status_policy: UnknownStatusPolicy,
    pub(crate) expiration_policy: ExpirationPolicy,
}

impl RevocationOptions<'_> {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn check(
        &self,
        path: &PathNode<'_>,
        issuer_subject: untrusted::Input<'_>,
        issuer_spki: untrusted::Input<'_>,
        issuer_ku: Option<untrusted::Input<'_>>,
        supported_sig_algs: &[&dyn SignatureVerificationAlgorithm],
        budget: &mut Budget,
        time: UnixTime,
    ) -> Result<Option<CertNotRevoked>, Error> {
        assert!(public_values_eq(path.cert.issuer, issuer_subject));

        // If the policy only specifies checking EndEntity revocation state and we're looking at an
        // issuer certificate, return early without considering the certificate's revocation state.
        if let (RevocationCheckDepth::EndEntity, Role::Issuer) = (self.depth, path.role()) {
            return Ok(None);
        }

        let serial = path.cert.serial();
        let mut error: Option<Error> = None;
        let mut not_revoked = false;
        for (i, first) in self.crls.iter().copied().enumerate() {
            // Visit each applicable scope once. Only the caller supplies CRLs, so its
            // slice bounds the number of issuer and distribution point comparisons.
            if !first.authoritative(path)
                || self.crls[..i].iter().any(|crl| {
                    crl.issuer() == first.issuer()
                        && crl.issuing_distribution_point() == first.issuing_distribution_point()
                })
            {
                continue;
            }

            let scope = crls_in_scope(first, &self.crls[i + 1..]);
            // Both full and partitioned CRLs can name a distribution point. If the certificate
            // names none, the CRL's name alone cannot tell us whether it covers the certificate.
            let revocations_only = path.cert.crl_distribution_points.is_none()
                && first.issuing_distribution_point().is_some();
            // Skip signature checks if no CRL in this named scope lists the serial. If any
            // copy lists it, check the highest authenticated number below to see whether the
            // issuer signed the listing or superseded it with a newer CRL.
            if revocations_only
                && !scope
                    .clone()
                    .any(|crl| matches!(crl.find_serial(serial), Ok(Some(_))))
            {
                continue;
            }

            match self.scope_lists_serial(scope, serial, issuer_ku, time, |crl| {
                crl.verify_signature(supported_sig_algs, issuer_spki, budget)
            }) {
                Ok(true) => return Err(Error::CertRevoked),
                // A verified omission settles this scope, including any failed signatures within
                // it. A named CRL cannot clear a certificate without distribution points.
                Ok(false) if revocations_only => continue,
                Ok(false) => not_revoked = true,
                Err(err) if err.is_fatal() => return Err(err),
                Err(err) => {
                    error = Some(match error {
                        Some(previous) => previous.most_specific(err),
                        None => err,
                    });
                }
            }
        }

        match (not_revoked, error, self.status_policy) {
            (true, _, _) => Ok(Some(CertNotRevoked::assertion())),
            (_, Some(err), _) => Err(err),
            (_, None, UnknownStatusPolicy::Allow) => Ok(None),
            (_, None, UnknownStatusPolicy::Deny) => Err(Error::UnknownRevocationStatus),
        }
    }

    fn scope_lists_serial<'a>(
        &self,
        scope: impl Iterator<Item = &'a CertRevocationList<'a>> + Clone,
        serial: &[u8],
        issuer_ku: Option<untrusted::Input<'_>>,
        time: UnixTime,
        mut verify_signature: impl FnMut(&CertRevocationList<'_>) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        // Rescanning the caller's CRLs in descending number order avoids allocating a sorted
        // list. Each number tried costs at least one signature check from the path builder's
        // shared budget. The caller controls how many CRLs each scan visits.
        let mut next = scope.clone().map(CertRevocationList::crl_number).max();
        let mut error: Option<Error> = None;
        while let Some(current) = next {
            let mut next_lower = None;
            let mut authenticated = false;
            let mut not_revoked = false;
            let mut lists_serial = |crl: &CertRevocationList<'_>| -> Result<bool, Error> {
                verify_signature(crl)?;
                authenticated = true;
                KeyUsageMode::CrlSign.check(issuer_ku)?;
                if self.expiration_policy == ExpirationPolicy::Enforce {
                    crl.check_this_update(time)?;
                }
                if crl.find_serial(serial)?.is_some() {
                    return Ok(true);
                }
                if self.expiration_policy == ExpirationPolicy::Enforce {
                    crl.check_expiration(time)?;
                }
                Ok(false)
            };

            // Check every CRL tied at this number. Remember the largest lower number in
            // case none of the signatures at the current number verifies.
            for crl in scope.clone() {
                let number = crl.crl_number();
                match number.cmp(&current) {
                    Ordering::Greater => continue,
                    Ordering::Equal => (),
                    Ordering::Less => {
                        next_lower = next_lower.max(Some(number));
                        continue;
                    }
                }
                match lists_serial(crl) {
                    Ok(true) => return Ok(true),
                    Ok(false) => not_revoked = true,
                    Err(err) if err.is_fatal() => return Err(err),
                    Err(err) => {
                        error = Some(match error {
                            Some(previous) => previous.most_specific(err),
                            None => err,
                        });
                    }
                }
            }

            if not_revoked {
                return Ok(false);
            }
            // A signed CRL that fails the time or entry checks still establishes
            // the issuer's number. An older clean CRL cannot override that failure.
            if authenticated {
                break;
            }
            next = next_lower;
        }
        Err(error.unwrap_or(Error::UnknownRevocationStatus))
    }
}

/// Yields `first` and each remaining CRL with the same DER-encoded issuer and issuing
/// distribution point. CRL numbers can be compared within this scope.
fn crls_in_scope<'a>(
    first: &'a CertRevocationList<'a>,
    remaining: &'a [&CertRevocationList<'a>],
) -> impl Iterator<Item = &'a CertRevocationList<'a>> + Clone {
    let issuer = first.issuer();
    let idp = first.issuing_distribution_point();
    iter::once(first).chain(
        remaining
            .iter()
            .copied()
            .filter(move |crl| crl.issuer() == issuer && crl.issuing_distribution_point() == idp),
    )
}

// https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
#[repr(u8)]
#[derive(Clone, Copy)]
enum KeyUsageMode {
    // DigitalSignature = 0,
    // ContentCommitment = 1,
    // KeyEncipherment = 2,
    // DataEncipherment = 3,
    // KeyAgreement = 4,
    // CertSign = 5,
    CrlSign = 6,
    // EncipherOnly = 7,
    // DecipherOnly = 8,
}

impl KeyUsageMode {
    // https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
    fn check(self, input: Option<untrusted::Input<'_>>) -> Result<(), Error> {
        untrusted::read_all_optional(
            input,
            Error::TrailingData(DerTypeId::KeyUsageExtension),
            |reader| {
                let Some(reader) = reader else {
                    // While RFC 5280 requires KeyUsage be present, historically the absence of a KeyUsage
                    // has been treated as "Any Usage". We follow that convention here and assume the absence
                    // of KeyUsage implies the required_ku_bit_if_present we're checking for.
                    return Ok(());
                };

                let bit_string = der::expect_tag(reader, der::Tag::BitString)?;
                let flags = der::bit_string_flags(bit_string)?;
                #[expect(clippy::as_conversions)] // u8 always fits in usize.
                match flags.bit_set(self as usize) {
                    true => Ok(()),
                    false => Err(Error::IssuerNotCrlSigner),
                }
            },
        )
    }
}

// When verifying CRL signed data we want to disambiguate the context of possible errors by mapping
// them to CRL specific variants that a consumer can use to tell the issue was with the CRL's
// signature, not a certificate.
fn crl_signature_err(err: Error) -> Error {
    match err {
        Error::UnsupportedSignatureAlgorithm(cx) => Error::UnsupportedCrlSignatureAlgorithm(cx),
        Error::UnsupportedSignatureAlgorithmForPublicKey(cx) => {
            Error::UnsupportedCrlSignatureAlgorithmForPublicKey(cx)
        }
        Error::InvalidSignatureForPublicKey => Error::InvalidCrlSignatureForPublicKey,
        _ => err,
    }
}

/// Describes how much of a certificate chain is checked for revocation status.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum RevocationCheckDepth {
    /// Only check the end entity (leaf) certificate's revocation status.
    EndEntity,
    /// Check the revocation status of the end entity (leaf) and all intermediates.
    Chain,
}

/// Describes how to handle the case where a certificate's revocation status is unknown.
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum UnknownStatusPolicy {
    /// Treat unknown revocation status permissively, acting as if the certificate were
    /// not revoked.
    Allow,
    /// Treat unknown revocation status as an error condition, yielding
    /// [Error::UnknownRevocationStatus].
    Deny,
}

/// Describes how to handle the validity period of a CRL (`thisUpdate` and `nextUpdate`)
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum ExpirationPolicy {
    /// Require a current CRL to establish that a certificate is not revoked.
    ///
    /// Before `thisUpdate`, the CRL yields [`Error::CrlNotValidYet`].
    /// At or after `nextUpdate`, it still establishes revocation for a serial it lists.
    /// If it omits the serial, it yields [`Error::CrlExpired`].
    Enforce,
    /// Ignore the CRL `thisUpdate` and `nextUpdate` fields.
    Ignore,
}

// Zero-sized marker type representing positive assertion that revocation status was checked
// for a certificate and the result was that the certificate is not revoked.
pub(crate) struct CertNotRevoked(());

impl CertNotRevoked {
    // Construct a CertNotRevoked marker.
    fn assertion() -> Self {
        Self(())
    }
}

#[derive(Debug, Copy, Clone)]
/// An opaque error indicating the caller must provide at least one CRL when building a
/// [RevocationOptions] instance.
pub struct CrlsRequired(pub(crate) ());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_revocation_opts_builder() {
        // Trying to build a RevocationOptionsBuilder w/o CRLs should err.
        let result = RevocationOptionsBuilder::new(&[]);
        assert!(matches!(result, Err(CrlsRequired(_))));

        // The CrlsRequired error should be debug and clone.
        let err = result.unwrap_err();
        std::println!("{:?}", err.clone());

        // It should be possible to build a revocation options builder with defaults.
        let crl = include_bytes!("../../tests/crls/crl.valid.der");
        let crl = BorrowedCertRevocationList::from_der(&crl[..])
            .unwrap()
            .into();
        let crls = [&crl];
        let builder = RevocationOptionsBuilder::new(&crls).unwrap();
        #[allow(clippy::clone_on_copy)]
        {
            // The builder should be debug, and clone
            std::println!("{builder:?}");
            _ = builder.clone();
        }

        let opts = builder.build();
        assert_eq!(opts.depth, RevocationCheckDepth::Chain);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Deny);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Ignore);
        assert_eq!(opts.crls.len(), 1);

        // It should be possible to build a revocation options builder with custom depth.
        let opts = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_depth(RevocationCheckDepth::EndEntity)
            .build();
        assert_eq!(opts.depth, RevocationCheckDepth::EndEntity);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Deny);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Ignore);
        assert_eq!(opts.crls.len(), 1);

        // It should be possible to build a revocation options builder that allows unknown
        // revocation status.
        let opts = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_status_policy(UnknownStatusPolicy::Allow)
            .build();
        assert_eq!(opts.depth, RevocationCheckDepth::Chain);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Allow);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Ignore);
        assert_eq!(opts.crls.len(), 1);

        // It should be possible to specify both depth and unknown status policy together.
        let opts = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_status_policy(UnknownStatusPolicy::Allow)
            .with_depth(RevocationCheckDepth::EndEntity)
            .build();
        assert_eq!(opts.depth, RevocationCheckDepth::EndEntity);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Allow);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Ignore);
        assert_eq!(opts.crls.len(), 1);

        // The same should be true for explicitly forbidding unknown status.
        let opts = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_status_policy(UnknownStatusPolicy::Deny)
            .with_depth(RevocationCheckDepth::EndEntity)
            .build();
        assert_eq!(opts.depth, RevocationCheckDepth::EndEntity);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Deny);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Ignore);
        assert_eq!(opts.crls.len(), 1);

        // It should be possible to build a revocation options builder that allows unknown
        // revocation status.
        let opts = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_expiration_policy(ExpirationPolicy::Enforce)
            .build();
        assert_eq!(opts.depth, RevocationCheckDepth::Chain);
        assert_eq!(opts.status_policy, UnknownStatusPolicy::Deny);
        assert_eq!(opts.expiration_policy, ExpirationPolicy::Enforce);
        assert_eq!(opts.crls.len(), 1);

        // Built revocation options should be debug and clone.
        std::println!("{:?}", opts.clone());
    }
}
