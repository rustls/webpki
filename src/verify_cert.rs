#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;
use core::time::Duration;

#[cfg(feature = "alloc")]
use pki_types::SubjectPublicKeyInfoDer;
use pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};

use crate::cert::Cert;
use crate::crl::RevocationOptions;
use crate::der::{self, FromDer};
use crate::end_entity::EndEntityCert;
use crate::error::Error;
#[cfg(feature = "alloc")]
use crate::spki_for_anchor;
use crate::{DerTypeId, public_values_eq, subject_name};

/// Build a [`VerifiedPath`] for an end-entity certificate from the given trust anchors.
// Use `'a` for lifetimes that we don't care about, `'p` for lifetimes that become a part of
// the `VerifiedPath`.
pub struct PathBuilder<'a, 'p> {
    pub(crate) eku: &'a dyn ExtendedKeyUsageValidator,
    pub(crate) supported_sig_algs: &'a [&'a dyn SignatureVerificationAlgorithm],
    pub(crate) trust_anchors: &'p [TrustAnchor<'p>],
    pub(crate) intermediate_certs: &'a [&'p [CertificateDer<'p>]],
    pub(crate) revocation: Option<RevocationOptions<'a>>,
    #[expect(clippy::type_complexity)]
    pub(crate) verify_path: Option<&'a dyn Fn(&VerifiedPath<'_>) -> Result<(), Error>>,
    distrusted_spkis: &'a [&'a [u8]],
}

impl<'a, 'p: 'a> PathBuilder<'a, 'p> {
    /// Build a new [`PathBuilder`] with the given parameters.
    ///
    /// * `intermediate_certs` is a list of lists of intermediate certificates to use for path
    ///   building. These are typically sent by the peer, and may be supplemented by other
    ///   sources. They are not trusted, but can be used to build a path to a trusted root.
    /// * `revocation` provides the revocation options to use for path building. If `None`, no
    ///   revocation checks will be performed.
    /// * `eku` is the intended usage of the certificate, indicating what kind
    ///   of usage we're verifying the certificate for. The default [`ExtendedKeyUsageValidator`]
    ///   implementation is [`ExtendedKeyUsage`].
    /// * `supported_sig_algs` is the list of signature algorithms that are
    ///   trusted for use in certificate signatures; the end-entity certificate's
    ///   public key is not validated against this list.
    /// * `trust_anchors` is the list of root CAs to trust in the built path.
    pub fn new(
        intermediate_certs: &'a [&'p [CertificateDer<'p>]],
        revocation: Option<RevocationOptions<'a>>,
        eku: &'p dyn ExtendedKeyUsageValidator,
        supported_sig_algs: &'a [&'a dyn SignatureVerificationAlgorithm],
        trust_anchors: &'p [TrustAnchor<'p>],
    ) -> Self {
        Self {
            eku,
            supported_sig_algs,
            trust_anchors,
            intermediate_certs,
            revocation,
            verify_path: None,
            distrusted_spkis: DISTRUSTED_SPKIS,
        }
    }

    /// Set a path verification function to use for path building.
    ///
    /// `verify()` will only be called for potentially verified paths, that is, paths that
    /// have been verified up to the trust anchor. As such, `verify()` cannot be used to
    /// verify a path that doesn't satisfy the constraints listed above; it can only be used to
    /// reject a path that does satisfy the aforementioned constraints. If `verify()` returns
    /// an error, path building will continue in order to try other options.
    ///
    /// By default, no additional path verification is done.
    pub fn with_path_verification(
        mut self,
        verify: &'a dyn Fn(&VerifiedPath<'_>) -> Result<(), Error>,
    ) -> Self {
        self.verify_path = Some(verify);
        self
    }

    /// Build a [`VerifiedPath`] for `end_entity` at the given `time`.
    ///
    /// If successful, yields a `VerifiedPath` type that can be used to inspect a verified chain
    /// of certificates that leads from the `end_entity` to one of the `self.trust_anchors`.
    pub fn build(
        &self,
        end_entity: &'p EndEntityCert<'p>,
        time: UnixTime,
    ) -> Result<VerifiedPath<'p>, Error> {
        let mut path = PartialPath::new(end_entity);
        match self.build_chain_inner(&mut path, time, 0, &mut Budget::default()) {
            Ok(anchor) => Ok(VerifiedPath::new(end_entity, anchor, path)),
            Err(ControlFlow::Break(err)) | Err(ControlFlow::Continue(err)) => Err(err),
        }
    }

    fn build_chain_inner(
        &self,
        path: &mut PartialPath<'p>,
        time: UnixTime,
        sub_ca_count: usize,
        budget: &mut Budget,
    ) -> Result<&'p TrustAnchor<'p>, ControlFlow<Error, Error>> {
        if self
            .distrusted_spkis
            .contains(&path.head().spki.as_slice_less_safe())
        {
            return Err(Error::CertDistrusted.into());
        }

        let role = path.node().role();

        check_issuer_independent_properties(path.head(), time, role, sub_ca_count, self.eku)?;

        // TODO: HPKP checks.

        let result =
            loop_while_non_fatal_error(Error::UnknownIssuer, self.trust_anchors, |trust_anchor| {
                let trust_anchor_subject = untrusted::Input::from(trust_anchor.subject.as_ref());
                if !public_values_eq(path.head().issuer, trust_anchor_subject) {
                    return Err(Error::UnknownIssuer.into());
                }

                if self
                    .distrusted_spkis
                    .contains(&trust_anchor.subject_public_key_info.as_ref())
                {
                    return Err(Error::CertDistrusted.into());
                }

                let node = path.node();
                self.check_signed_chain(&node, time, trust_anchor, budget)?;
                check_signed_chain_name_constraints(&node, trust_anchor, budget)?;

                let Some(verify) = self.verify_path else {
                    return Ok(trust_anchor);
                };

                let candidate = VerifiedPath {
                    end_entity: path.end_entity,
                    intermediates: Intermediates::Borrowed(&path.intermediates[..path.used]),
                    anchor: trust_anchor,
                };

                match verify(&candidate) {
                    Ok(()) => Ok(trust_anchor),
                    Err(err) => Err(ControlFlow::Continue(err)),
                }
            });

        let err = match result {
            Ok(anchor) => return Ok(anchor),
            // Fatal errors should halt further path building.
            res @ Err(ControlFlow::Break(_)) => return res,
            // Non-fatal errors should be carried forward as the default_error for subsequent
            // loop_while_non_fatal_error processing and only returned once all other path-building
            // options have been exhausted.
            Err(ControlFlow::Continue(err)) => err,
        };

        let candidates = self.intermediate_certs.iter().copied().flatten();
        loop_while_non_fatal_error(err, candidates, |cert_der| {
            budget.consume_intermediate_examination()?;
            let potential_issuer =
                Cert::from_der_for_subject(untrusted::Input::from(cert_der), path.head().issuer)?;

            // Prevent loops; see RFC 4158 section 5.2.
            if path.node().iter().any(|prev| {
                public_values_eq(potential_issuer.spki, prev.cert.spki)
                    && public_values_eq(potential_issuer.subject, prev.cert.subject)
            }) {
                return Err(Error::UnknownIssuer.into());
            }

            let next_sub_ca_count = match role {
                Role::EndEntity => sub_ca_count,
                Role::Issuer => sub_ca_count + 1,
            };

            budget.consume_build_chain_call()?;
            path.push(potential_issuer)?;
            let result = self.build_chain_inner(path, time, next_sub_ca_count, budget);
            if result.is_err() {
                path.pop();
            }

            result
        })
    }

    fn check_signed_chain(
        &self,
        path: &PathNode<'_>,
        time: UnixTime,
        trust_anchor: &TrustAnchor<'_>,
        budget: &mut Budget,
    ) -> Result<(), ControlFlow<Error, Error>> {
        let mut spki_value = untrusted::Input::from(trust_anchor.subject_public_key_info.as_ref());
        let mut issuer_subject = untrusted::Input::from(trust_anchor.subject.as_ref());
        let mut issuer_key_usage = None; // TODO(XXX): Consider whether to track TrustAnchor KU.
        for path in path.iter() {
            path.cert
                .signed_data
                .verify(self.supported_sig_algs, spki_value, budget)?;

            if let Some(revocation_opts) = &self.revocation {
                revocation_opts.check(
                    &path,
                    issuer_subject,
                    spki_value,
                    issuer_key_usage,
                    self.supported_sig_algs,
                    budget,
                    time,
                )?;
            }

            spki_value = path.cert.spki;
            issuer_subject = path.cert.subject;
            issuer_key_usage = path.cert.key_usage;
        }

        Ok(())
    }
}

/// Path from end-entity certificate to trust anchor that's been verified by a [`PathBuilder`].
pub struct VerifiedPath<'p> {
    end_entity: &'p EndEntityCert<'p>,
    intermediates: Intermediates<'p>,
    anchor: &'p TrustAnchor<'p>,
}

impl<'p> VerifiedPath<'p> {
    fn new(
        end_entity: &'p EndEntityCert<'p>,
        anchor: &'p TrustAnchor<'p>,
        partial: PartialPath<'p>,
    ) -> Self {
        Self {
            end_entity,
            intermediates: Intermediates::Owned {
                certs: partial.intermediates,
                used: partial.used,
            },
            anchor,
        }
    }

    /// Yields the last moment at which this path is valid.
    ///
    /// This is the earliest `notAfter` of the end-entity and intermediate certificates in
    /// the path: the path is valid up to and including this time, and invalid afterwards.
    /// Trust anchors carry no validity period, so do not contribute.
    ///
    /// There is no guarantee that the same verification after this time will fail, as
    /// there may be other valid paths that could be found instead.
    ///
    /// This only considers certificate validity periods: it does not account for the
    /// freshness of any revocation information that was used during verification.
    pub fn not_after(&self) -> UnixTime {
        let mut earliest = cert_not_after(self.end_entity);
        for cert in self.intermediate_certificates() {
            earliest = earliest.min(cert_not_after(cert));
        }
        earliest
    }

    /// Yields a (double-ended) iterator over the intermediate certificates in this path.
    pub fn intermediate_certificates(&'p self) -> IntermediateIterator<'p> {
        IntermediateIterator {
            intermediates: self.intermediates.as_ref(),
        }
    }

    /// Yields the end-entity certificate for this path.
    pub fn end_entity(&self) -> &'p EndEntityCert<'p> {
        self.end_entity
    }

    /// Yields the trust anchor for this path.
    pub fn anchor(&self) -> &'p TrustAnchor<'p> {
        self.anchor
    }

    /// Get the `SubjectPublicKeyInfo` of the issuer of the end-entity certificate.
    #[cfg(feature = "alloc")]
    pub fn issuer_spki(&self) -> SubjectPublicKeyInfoDer<'p> {
        match self.intermediate_certificates().next() {
            Some(issuer) => issuer.subject_public_key_info(),
            None => spki_for_anchor(self.anchor),
        }
    }
}

/// Returns the `notAfter` of `cert`.
///
/// The validity of every certificate in a [`VerifiedPath`] has already been checked
/// by [`check_validity()`], so parsing cannot fail here; if it somehow did, we
/// conservatively treat the certificate as already expired.
fn cert_not_after(cert: &Cert<'_>) -> UnixTime {
    cert.validity
        .read_all(Error::BadDer, |input| {
            let _not_before = UnixTime::from_der(input)?;
            UnixTime::from_der(input)
        })
        .unwrap_or(UnixTime::since_unix_epoch(Duration::ZERO))
}

/// Iterator over a path's intermediate certificates.
///
/// Implements [`DoubleEndedIterator`] so it can be traversed in both directions.
pub struct IntermediateIterator<'a> {
    /// Invariant: all of these `Option`s are `Some`.
    intermediates: &'a [Option<Cert<'a>>],
}

impl<'a> Iterator for IntermediateIterator<'a> {
    type Item = &'a Cert<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.intermediates.split_first() {
            Some((head, tail)) => {
                self.intermediates = tail;
                Some(head.as_ref().unwrap())
            }
            None => None,
        }
    }
}

impl DoubleEndedIterator for IntermediateIterator<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self.intermediates.split_last() {
            Some((head, tail)) => {
                self.intermediates = tail;
                Some(head.as_ref().unwrap())
            }
            None => None,
        }
    }
}

#[expect(clippy::large_enum_variant)]
enum Intermediates<'a> {
    Owned {
        certs: [Option<Cert<'a>>; MAX_SUB_CA_COUNT],
        used: usize,
    },
    Borrowed(&'a [Option<Cert<'a>>]),
}

impl<'a> AsRef<[Option<Cert<'a>>]> for Intermediates<'a> {
    fn as_ref(&self) -> &[Option<Cert<'a>>] {
        match self {
            Intermediates::Owned { certs, used } => &certs[..*used],
            Intermediates::Borrowed(certs) => certs,
        }
    }
}

fn check_signed_chain_name_constraints(
    path: &PathNode<'_>,
    trust_anchor: &TrustAnchor<'_>,
    budget: &mut Budget,
) -> Result<(), ControlFlow<Error, Error>> {
    let mut name_constraints = trust_anchor
        .name_constraints
        .as_ref()
        .map(|der| untrusted::Input::from(der.as_ref()));

    for path in path.iter() {
        untrusted::read_all_optional(name_constraints, Error::BadDer, |value| {
            subject_name::check_name_constraints(value, &path, budget)
        })?;

        name_constraints = path.cert.name_constraints;
    }

    Ok(())
}

pub(crate) struct Budget {
    signatures: usize,
    build_chain_calls: usize,
    name_constraint_comparisons: usize,
    intermediates: usize,
}

impl Budget {
    #[inline]
    pub(crate) fn consume_signature(&mut self) -> Result<(), Error> {
        self.signatures = self
            .signatures
            .checked_sub(1)
            .ok_or(Error::MaximumSignatureChecksExceeded)?;
        Ok(())
    }

    #[inline]
    fn consume_build_chain_call(&mut self) -> Result<(), Error> {
        self.build_chain_calls = self
            .build_chain_calls
            .checked_sub(1)
            .ok_or(Error::MaximumPathBuildCallsExceeded)?;
        Ok(())
    }

    #[inline]
    fn consume_intermediate_examination(&mut self) -> Result<(), Error> {
        self.intermediates = self
            .intermediates
            .checked_sub(1)
            .ok_or(Error::MaximumIntermediatesExamined)?;
        Ok(())
    }

    #[inline]
    pub(crate) fn consume_name_constraint_comparison(&mut self) -> Result<(), Error> {
        self.name_constraint_comparisons = self
            .name_constraint_comparisons
            .checked_sub(1)
            .ok_or(Error::MaximumNameConstraintComparisonsExceeded)?;
        Ok(())
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            // This limit is taken from the remediation for golang CVE-2018-16875.  However,
            // note that golang subsequently implemented AKID matching due to this limit
            // being hit in real applications (see <https://github.com/spiffe/spire/issues/1004>).
            // So this may actually be too aggressive.
            signatures: 100,

            // This limit is taken from mozilla::pkix, see:
            // <https://github.com/nss-dev/nss/blob/bb4a1d38dd9e92923525ac6b5ed0288479f3f3fc/lib/mozpkix/lib/pkixbuild.cpp#L381-L393>
            build_chain_calls: 200_000,

            // This limit is taken from golang crypto/x509's default, see:
            // <https://github.com/golang/go/blob/ac17bb6f13979f2ab9fcd45f0758b43ed72d0973/src/crypto/x509/verify.go#L588-L592>
            name_constraint_comparisons: 250_000,

            // This bounds the total number of intermediates examined (and at least partly
            // parsed) across the whole search.  Without it, the cost of a search is up to
            // `build_chain_calls * (number of intermediates)`, and the intermediates may be
            // attacker-supplied padding that matches nothing.
            //
            // A search that finds a path without backtracking scans the list at most once per
            // issuer it adds, so examines at most `MAX_SUB_CA_COUNT * (number of intermediates)`.
            // This limit therefore allows a direct path through about 80,000 intermediates, or
            // through 10,000 intermediates while abandoning about 40 dead-end branches.
            //
            // An examination costs roughly 60ns (subject mismatch) to 160ns (full parse) on a
            // 2023 laptop CPU, so exhausting this budget takes under 100ms.
            intermediates: 500_000,
        }
    }
}

fn check_issuer_independent_properties(
    cert: &Cert<'_>,
    time: UnixTime,
    role: Role,
    sub_ca_count: usize,
    eku: &dyn ExtendedKeyUsageValidator,
) -> Result<(), Error> {
    // TODO: check_distrust(trust_anchor_subject, trust_anchor_spki)?;
    // TODO: Check signature algorithm like mozilla::pkix.
    // TODO: Check SPKI like mozilla::pkix.
    // TODO: check for active distrust like mozilla::pkix.

    // For cert validation, we ignore the KeyUsage extension. For CA
    // certificates, BasicConstraints.cA makes KeyUsage redundant. Firefox
    // and other common browsers do not check KeyUsage for end-entities,
    // though it would be kind of nice to ensure that a KeyUsage without
    // the keyEncipherment bit could not be used for RSA key exchange.

    // RFC 5280 section 4.1.2.4: "The issuer field MUST contain a non-empty distinguished name (DN)."
    if cert.issuer.is_empty() {
        return Err(Error::BadDer);
    }

    // RFC 5280 section 4.1.2.6: "If the subject is a CA (e.g., the basic constraints extension,
    // as discussed in Section 4.2.1.9, is present and the value of cA is TRUE), then the subject
    // field MUST be populated with a non-empty distinguished name..."
    if role == Role::Issuer && cert.subject.is_empty() {
        return Err(Error::BadDer);
    }

    cert.validity
        .read_all(Error::BadDer, |value| check_validity(value, time))?;
    untrusted::read_all_optional(cert.basic_constraints, Error::BadDer, |value| {
        check_basic_constraints(value, role, sub_ca_count)
    })?;
    untrusted::read_all_optional(cert.eku, Error::BadDer, |input| check_eku(input, eku))?;

    if let Some(key_usage) = cert.key_usage {
        // RFC 5280 requires the KeyUsage extension be present in CA certificates, but historically
        // its absence has been tolerated and treated as if all usages were asserted. We follow that
        // convention here and only enforce keyCertSign when a KeyUsage extension is present.
        check_key_usage_cert_sign(key_usage, role)?;
    }

    Ok(())
}

/// Check that issuer certificate have the keyCertSign bit set in their KeyUsage extension.
///
/// <https://www.rfc-editor.org/info/rfc5280/#section-4.2.1.3>
/// <https://www.rfc-editor.org/info/rfc5280/#section-6.1.4> step (n)
fn check_key_usage_cert_sign(key_usage: untrusted::Input<'_>, role: Role) -> Result<(), Error> {
    // The KeyUsage extension is a BIT STRING; keyCertSign is bit 5.
    const KEY_CERT_SIGN: usize = 5;

    key_usage.read_all(
        Error::TrailingData(DerTypeId::KeyUsageExtension),
        |reader| {
            let bit_string = der::expect_tag(reader, der::Tag::BitString)?;
            match (
                role,
                der::bit_string_flags(bit_string)?.bit_set(KEY_CERT_SIGN),
            ) {
                (Role::Issuer, true) | (Role::EndEntity, false) => Ok(()),
                (Role::Issuer, false) => Err(Error::IssuerNotCertSigner),
                // Disallowed per https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.9
                (Role::EndEntity, true) => Err(Error::EndEntityCertHasCertSignKeyUsage),
            }
        },
    )
}

fn check_eku(
    input: Option<&mut untrusted::Reader<'_>>,
    eku: &dyn ExtendedKeyUsageValidator,
) -> Result<(), Error> {
    match input {
        Some(input) if input.at_end() => Err(Error::EmptyEkuExtension),
        Some(input) => eku.validate(KeyPurposeIdIter { input }),
        None => eku.validate(KeyPurposeIdIter {
            input: &mut untrusted::Reader::new(untrusted::Input::from(&[])),
        }),
    }
}

// https://www.rfc-editor.org/info/rfc5280/#section-4.1.2.5
fn check_validity(input: &mut untrusted::Reader<'_>, time: UnixTime) -> Result<(), Error> {
    let not_before = UnixTime::from_der(input)?;
    let not_after = UnixTime::from_der(input)?;

    if not_before > not_after {
        return Err(Error::InvalidCertValidity);
    }
    if time < not_before {
        return Err(Error::CertNotValidYet { time, not_before });
    }
    if time > not_after {
        return Err(Error::CertExpired { time, not_after });
    }

    // TODO: mozilla::pkix allows the TrustDomain to check not_before and
    // not_after, to enforce things like a maximum validity period. We should
    // do something similar.

    Ok(())
}

// https://www.rfc-editor.org/info/rfc5280/#section-4.2.1.9
fn check_basic_constraints(
    input: Option<&mut untrusted::Reader<'_>>,
    role: Role,
    sub_ca_count: usize,
) -> Result<(), Error> {
    let (is_ca, path_len_constraint) = match input {
        Some(input) => {
            let is_ca = bool::from_der(input)?;

            // https://bugzilla.mozilla.org/show_bug.cgi?id=985025: RFC 5280
            // says that a certificate must not have pathLenConstraint unless
            // it is a CA certificate, but some real-world end-entity
            // certificates have pathLenConstraint.
            let path_len_constraint = if !input.at_end() {
                Some(usize::from(u8::from_der(input)?))
            } else {
                None
            };

            (is_ca, path_len_constraint)
        }
        None => (false, None),
    };

    match (role, is_ca, path_len_constraint) {
        (Role::EndEntity, true, _) => Err(Error::CaUsedAsEndEntity),
        (Role::Issuer, false, _) => Err(Error::EndEntityUsedAsCa),
        (Role::Issuer, true, Some(len)) if sub_ca_count > len => {
            Err(Error::PathLenConstraintViolated)
        }
        _ => Ok(()),
    }
}

/// Additional context for the [`Error::RequiredEkuNotFound`] error variant.
///
/// The contents of this type depend on whether the `alloc` feature is enabled.
#[derive(Clone, PartialEq, Eq)]
pub struct RequiredEkuNotFoundContext {
    /// The required ExtendedKeyUsage.
    #[cfg(feature = "alloc")]
    pub required: ExtendedKeyUsage,
    /// The ExtendedKeyUsage OIDs present in the certificate.
    #[cfg(feature = "alloc")]
    pub present: Vec<Vec<usize>>,
}

impl fmt::Debug for RequiredEkuNotFoundContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("RequiredEkuNotFoundContext");
        #[cfg(feature = "alloc")]
        builder.field(
            "required",
            match &self.required.inner {
                EkuValidationMode::Required(inner) => inner,
                EkuValidationMode::RequiredIfPresent(inner) => inner,
            },
        );
        #[cfg(feature = "alloc")]
        builder.field("present", &EkuListDebug(&self.present));
        builder.finish()
    }
}

#[cfg(feature = "alloc")]
struct EkuListDebug<'a>(&'a [Vec<usize>]);

#[cfg(feature = "alloc")]
impl fmt::Debug for EkuListDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[")?;
        for (i, part) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }

            write!(f, "KeyPurposeId(")?;
            for (j, part) in part.iter().enumerate() {
                if j > 0 {
                    write!(f, ".")?;
                }
                write!(f, "{part}")?;
            }
            write!(f, ")")?;
        }
        write!(f, "]")
    }
}

/// The expected key usage of a certificate.
///
/// This type represents the expected key usage of an end entity certificate. Although for most
/// kinds of certificates the extended key usage extension is optional (and so certificates
/// not carrying a particular value in the EKU extension are acceptable). If the extension
/// is present, the certificate MUST only be used for one of the purposes indicated.
///
/// <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtendedKeyUsage {
    inner: EkuValidationMode,
}

impl ExtendedKeyUsage {
    /// Construct a new [`ExtendedKeyUsage`] requiring a certificate to support the specified OID.
    pub const fn required(oid: &'static [u8]) -> Self {
        Self {
            inner: EkuValidationMode::Required(KeyPurposeId::new(oid)),
        }
    }

    /// Construct a new [`ExtendedKeyUsage`] requiring a certificate to support the specified OID, if the certificate has EKUs.
    pub const fn required_if_present(oid: &'static [u8]) -> Self {
        Self {
            inner: EkuValidationMode::RequiredIfPresent(KeyPurposeId::new(oid)),
        }
    }

    /// Yield the OID values of the required extended key usage.
    pub fn oid_values(&self) -> impl Iterator<Item = usize> + '_ {
        OidDecoder::new(
            match &self.inner {
                EkuValidationMode::Required(eku) => eku,
                EkuValidationMode::RequiredIfPresent(eku) => eku,
            }
            .oid_value
            .as_slice_less_safe(),
        )
    }

    /// An [`ExtendedKeyUsage`] for server certificate authentication.
    ///
    /// As specified in <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>, this does not
    /// require the certificate to specify the eKU extension.
    pub const SERVER_AUTH: Self = Self::required_if_present(EKU_SERVER_AUTH);

    /// An [`ExtendedKeyUsage`] as appropriate for client certificate authentication.
    ///
    /// As specified in <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>, this does not require the certificate to specify the eKU extension.
    pub const CLIENT_AUTH: Self = Self::required_if_present(EKU_CLIENT_AUTH);

    /// Human-readable representation of the server authentication OID.
    pub const SERVER_AUTH_REPR: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
    /// Human-readable representation of the client authentication OID.
    pub const CLIENT_AUTH_REPR: &[usize] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];
}

impl ExtendedKeyUsageValidator for ExtendedKeyUsage {
    // https://www.rfc-editor.org/info/rfc5280/#section-4.2.1.12
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), Error> {
        let mut empty = true;
        #[cfg(feature = "alloc")]
        let mut present = Vec::new();

        for id in iter {
            empty = false;
            let id = id?;
            if self.inner.id() == id {
                return Ok(());
            }

            #[cfg(feature = "alloc")]
            present.push(id.to_decoded_oid());
        }

        match (empty, self.inner) {
            (true, EkuValidationMode::RequiredIfPresent(_)) => Ok(()),
            _ => Err(Error::RequiredEkuNotFound(RequiredEkuNotFoundContext {
                #[cfg(feature = "alloc")]
                required: Self { inner: self.inner },
                #[cfg(feature = "alloc")]
                present,
            })),
        }
    }
}

/// A trait for validating the Extended Key Usage (EKU) extensions of a certificate.
pub trait ExtendedKeyUsageValidator {
    /// Validate the EKU values in a certificate.
    ///
    /// `iter` yields the EKU OIDs in the certificate, or an error if the EKU extension
    /// is malformed. `validate()` should yield `Ok(())` if the EKU values match the
    /// required policy, or an `Error` if they do not. Ideally the `Error` should be
    /// `Error::RequiredEkuNotFound` if the policy is not met.
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), Error>;
}

/// Extended Key Usage (EKU) of a certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EkuValidationMode {
    /// The certificate must contain the specified [`KeyPurposeId`] as EKU.
    Required(KeyPurposeId<'static>),

    /// If the certificate has EKUs, then the specified [`KeyPurposeId`] must be included.
    RequiredIfPresent(KeyPurposeId<'static>),
}

impl EkuValidationMode {
    fn id(&self) -> KeyPurposeId<'static> {
        match self {
            Self::Required(id) => *id,
            Self::RequiredIfPresent(id) => *id,
        }
    }
}

/// Iterator over [`KeyPurposeId`]s, for use in [`ExtendedKeyUsageValidator`].
pub struct KeyPurposeIdIter<'a, 'r> {
    input: &'r mut untrusted::Reader<'a>,
}

impl<'a, 'r> Iterator for KeyPurposeIdIter<'a, 'r> {
    type Item = Result<KeyPurposeId<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.input.at_end() {
            return None;
        }

        Some(der::expect_tag(self.input, der::Tag::OID).map(|oid_value| KeyPurposeId { oid_value }))
    }
}

impl Drop for KeyPurposeIdIter<'_, '_> {
    fn drop(&mut self) {
        self.input.skip_to_end();
    }
}

/// An OID value indicating an Extended Key Usage (EKU) key purpose.
#[derive(Clone, Copy)]
pub struct KeyPurposeId<'a> {
    oid_value: untrusted::Input<'a>,
}

impl<'a> KeyPurposeId<'a> {
    /// Construct a new [`KeyPurposeId`].
    ///
    /// `oid` is the OBJECT IDENTIFIER in bytes.
    pub const fn new(oid: &'a [u8]) -> Self {
        Self {
            oid_value: untrusted::Input::from(oid),
        }
    }

    /// Yield the OID value as a sequence of `usize` components.
    #[cfg(feature = "alloc")]
    pub fn to_decoded_oid(&self) -> Vec<usize> {
        OidDecoder::new(self.oid_value.as_slice_less_safe()).collect()
    }
}

impl fmt::Debug for KeyPurposeId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPurposeId(")?;
        let decoder = OidDecoder::new(self.oid_value.as_slice_less_safe());
        for (i, part) in decoder.enumerate() {
            if i > 0 {
                write!(f, ".")?;
            }
            write!(f, "{part}")?;
        }
        write!(f, ")")
    }
}

impl PartialEq<Self> for KeyPurposeId<'_> {
    fn eq(&self, other: &Self) -> bool {
        public_values_eq(self.oid_value, other.oid_value)
    }
}

impl Eq for KeyPurposeId<'_> {}

// id-pkix            OBJECT IDENTIFIER ::= { 1 3 6 1 5 5 7 }
// id-kp              OBJECT IDENTIFIER ::= { id-pkix 3 }

// id-kp-serverAuth   OBJECT IDENTIFIER ::= { id-kp 1 }
const EKU_SERVER_AUTH: &[u8] = &oid!(1, 3, 6, 1, 5, 5, 7, 3, 1);

// id-kp-clientAuth   OBJECT IDENTIFIER ::= { id-kp 2 }
const EKU_CLIENT_AUTH: &[u8] = &oid!(1, 3, 6, 1, 5, 5, 7, 3, 2);

pub(crate) struct OidDecoder<'a> {
    encoded: &'a [u8],
    left: Option<usize>,
    first: bool,
}

impl<'a> OidDecoder<'a> {
    pub(crate) fn new(encoded: &'a [u8]) -> Self {
        Self {
            encoded,
            left: None,
            first: true,
        }
    }
}

impl Iterator for OidDecoder<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(next) = self.left.take() {
            return Some(next);
        }

        let mut cur = 0_usize;
        for (i, &byte) in self.encoded.iter().enumerate() {
            cur = cur
                .saturating_mul(128)
                .saturating_add(usize::from(byte & 0x7f));
            if byte & 0x80 > 0 {
                continue;
            }

            if !self.first {
                self.encoded = &self.encoded[i + 1..];
                return Some(cur);
            }

            let (cur, next) = match cur {
                ..=39 => (0, cur),
                40..=79 => (1, cur - 40),
                _ => (2, cur - 80),
            };

            self.encoded = &self.encoded[i + 1..];
            self.first = false;
            self.left = Some(next);
            return Some(cur);
        }

        None
    }
}

fn loop_while_non_fatal_error<'a, V: IntoIterator>(
    default_error: Error,
    values: V,
    mut f: impl FnMut(V::Item) -> Result<&'a TrustAnchor<'a>, ControlFlow<Error, Error>>,
) -> Result<&'a TrustAnchor<'a>, ControlFlow<Error, Error>> {
    let mut error = default_error;
    for v in values {
        match f(v) {
            Ok(anchor) => return Ok(anchor),
            // Fatal errors should halt further looping.
            res @ Err(ControlFlow::Break(_)) => return res,
            // Non-fatal errors should be ranked by specificity and only returned
            // once all other path-building options have been exhausted.
            Err(ControlFlow::Continue(new_error)) => error = error.most_specific(new_error),
        }
    }
    Err(error.into())
}

/// A path for consideration in path building.
///
/// This represents a partial path because it does not yet contain the trust anchor. It stores
/// the end-entity certificates, and an array of intermediate certificates.
pub(crate) struct PartialPath<'a> {
    end_entity: &'a EndEntityCert<'a>,
    /// Intermediate certificates, in order from end-entity to trust anchor.
    ///
    /// Invariant: all values below `used` are `Some`.
    intermediates: [Option<Cert<'a>>; MAX_SUB_CA_COUNT],
    /// The number of `Some` values in `intermediates`.
    ///
    /// The next `Cert` passed to `push()` will be placed at `intermediates[used]`.
    /// If this value is 0, the path contains only the end-entity certificate.
    used: usize,
}

impl<'a> PartialPath<'a> {
    pub(crate) fn new(end_entity: &'a EndEntityCert<'a>) -> Self {
        Self {
            end_entity,
            intermediates: Default::default(),
            used: 0,
        }
    }

    pub(crate) fn push(&mut self, cert: Cert<'a>) -> Result<(), ControlFlow<Error, Error>> {
        if self.used >= MAX_SUB_CA_COUNT {
            return Err(Error::MaximumPathDepthExceeded.into());
        }

        self.intermediates[self.used] = Some(cert);
        self.used += 1;
        Ok(())
    }

    fn pop(&mut self) {
        debug_assert!(self.used > 0);
        if self.used == 0 {
            return;
        }

        self.used -= 1;
        self.intermediates[self.used] = None;
    }

    pub(crate) fn node(&self) -> PathNode<'_> {
        PathNode {
            path: self,
            index: self.used,
            cert: self.head(),
        }
    }

    /// Current head of the path.
    pub(crate) fn head(&self) -> &Cert<'a> {
        self.get(self.used)
    }

    /// Get the certificate at index `idx` in the path.
    ///
    // `idx` must be in the range `0..=self.used`; `idx` 0 thus yields the `end_entity`,
    // while subsequent indexes yield the intermediate at `self.intermediates[idx - 1]`.
    fn get(&self, idx: usize) -> &Cert<'a> {
        match idx {
            0 => self.end_entity,
            _ => self.intermediates[idx - 1].as_ref().unwrap(),
        }
    }
}

const MAX_SUB_CA_COUNT: usize = 6;

pub(crate) struct PathNode<'a> {
    /// The path we're iterating.
    path: &'a PartialPath<'a>,
    /// The index of the current node in the path (input for `path.get()`).
    index: usize,
    /// The [`Cert`] at `index`.
    pub(crate) cert: &'a Cert<'a>,
}

impl<'a> PathNode<'a> {
    pub(crate) fn iter(&self) -> PathIter<'a> {
        PathIter {
            path: self.path,
            next: Some(self.index),
        }
    }

    pub(crate) fn role(&self) -> Role {
        match self.index {
            0 => Role::EndEntity,
            _ => Role::Issuer,
        }
    }
}

pub(crate) struct PathIter<'a> {
    path: &'a PartialPath<'a>,
    next: Option<usize>,
}

impl<'a> Iterator for PathIter<'a> {
    type Item = PathNode<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.next?;
        self.next = match next {
            0 => None,
            _ => Some(next - 1),
        };

        Some(PathNode {
            path: self.path,
            index: next,
            cert: self.path.get(next),
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Role {
    Issuer,
    EndEntity,
}

// SPKI SEQUENCE contents (without tag/length) that should invalidate any path containing them.
const DISTRUSTED_SPKIS: &[&[u8]] = &[
    include_bytes!("data/distrusted/EMDVTLSCAG3B.spki.der"),
    include_bytes!("data/distrusted/EMDVTLSCAG3C.spki.der"),
    include_bytes!("data/distrusted/EMEVTLSCAG3B.spki.der"),
    include_bytes!("data/distrusted/EMEVTLSCAG3C.spki.der"),
    include_bytes!("data/distrusted/EMOVTLSCAG3B.spki.der"),
    include_bytes!("data/distrusted/EMOVTLSCAG3C.spki.der"),
    include_bytes!("data/distrusted/EMOVCSCAG3B.spki.der"),
    include_bytes!("data/distrusted/EMOVCSCAG3C.spki.der"),
];

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::string::{String, ToString};
    use std::{dbg, slice};

    use rcgen::{CertifiedIssuer, Issuer, KeyPair, SigningKey};

    use super::*;
    use crate::test_utils;
    use crate::test_utils::{issuer_params, make_end_entity, make_issuer};
    use crate::trust_anchor::anchor_from_trusted_cert;

    #[test]
    fn roundtrip() {
        // 2.39.3 -> [0x77, 0x3]
        const ENCODED: &[u8] = &[0x77, 0x3];
        let decoded = OidDecoder::new(ENCODED);
        assert_eq!(decoded.collect::<Vec<_>>(), [2, 39, 3]);

        // 1.2.840.113549.1.1.11 -> [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        // (checks OID paths needing more than one byte per element)
        const ENCODED_LARGE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let decoded = OidDecoder::new(ENCODED_LARGE);
        assert_eq!(decoded.collect::<Vec<_>>(), [1, 2, 840, 113549, 1, 1, 11]);
    }

    #[test]
    fn oid_decoding() {
        assert_eq!(
            ExtendedKeyUsage::SERVER_AUTH
                .oid_values()
                .collect::<Vec<_>>(),
            ExtendedKeyUsage::SERVER_AUTH_REPR
        );
        assert_eq!(
            ExtendedKeyUsage::CLIENT_AUTH
                .oid_values()
                .collect::<Vec<_>>(),
            ExtendedKeyUsage::CLIENT_AUTH_REPR
        );
    }

    #[test]
    fn eku_fail_empty() {
        let err = ExtendedKeyUsage::required(EKU_SERVER_AUTH)
            .validate(KeyPurposeIdIter {
                input: &mut untrusted::Reader::new(untrusted::Input::from(&[])),
            })
            .unwrap_err();
        assert_eq!(
            err,
            Error::RequiredEkuNotFound(RequiredEkuNotFoundContext {
                required: dbg!(ExtendedKeyUsage::required(EKU_SERVER_AUTH)), // Cover Debug impl
                present: Vec::new(),
            })
        );
    }

    #[test]
    fn eku_fail_empty_with_optional() {
        let mut empty_eku = untrusted::Reader::new(untrusted::Input::from(&[]));
        let validator = ExtendedKeyUsage::required_if_present(EKU_SERVER_AUTH);
        assert_eq!(
            check_eku(Some(&mut empty_eku), &validator).unwrap_err(),
            Error::EmptyEkuExtension,
        );
    }

    #[test]
    fn eku_key_purpose_id() {
        assert!(
            EkuValidationMode::RequiredIfPresent(KeyPurposeId::new(EKU_SERVER_AUTH)).id()
                == KeyPurposeId::new(EKU_SERVER_AUTH)
        )
    }

    #[test]
    fn test_too_many_signatures() {
        assert!(matches!(
            build_and_verify_degenerate_chain(5, ChainTrustAnchor::NotInChain, None),
            ControlFlow::Break(Error::MaximumSignatureChecksExceeded)
        ));
    }

    #[test]
    fn test_too_many_path_calls() {
        assert!(matches!(
            dbg!(build_and_verify_degenerate_chain(
                10,
                ChainTrustAnchor::InChain,
                // Isolate the build chain call budget from the memory bandwidth budget.
                Some(Budget {
                    intermediates: usize::MAX,
                    ..Budget::default()
                }),
            )),
            ControlFlow::Break(Error::MaximumPathBuildCallsExceeded)
        ));
    }

    #[test]
    fn test_too_many_intermediates_examined() {
        assert!(matches!(
            build_and_verify_degenerate_chain(10, ChainTrustAnchor::InChain, None),
            ControlFlow::Break(Error::MaximumIntermediatesExamined)
        ));
    }

    #[test]
    fn longest_allowed_path() {
        assert!(build_and_verify_linear_chain(1).is_ok());
        assert!(build_and_verify_linear_chain(2).is_ok());
        assert!(build_and_verify_linear_chain(3).is_ok());
        assert!(build_and_verify_linear_chain(4).is_ok());
        assert!(build_and_verify_linear_chain(5).is_ok());
        assert!(build_and_verify_linear_chain(6).is_ok());
    }

    #[test]
    fn path_too_long() {
        assert!(matches!(
            build_and_verify_linear_chain(7),
            Err(ControlFlow::Continue(Error::MaximumPathDepthExceeded))
        ));
    }

    #[test]
    fn name_constraint_budget() {
        // Issue a trust anchor that imposes name constraints. The constraint should match
        // the end entity certificate SAN.
        let mut ca_cert_params = issuer_params("Constrained Root");
        ca_cert_params.name_constraints = Some(rcgen::NameConstraints {
            permitted_subtrees: vec![rcgen::GeneralSubtree::DnsName(".com".into())],
            excluded_subtrees: vec![],
        });
        let ca_key_pair = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let ca = CertifiedIssuer::self_signed(ca_cert_params, ca_key_pair).unwrap();

        // Create a series of intermediate issuers. We'll only use one in the actual built path,
        // helping demonstrate that the name constraint budget is not expended checking certificates
        // that are not part of the path we compute.
        let mut intermediates = Vec::with_capacity(5);
        for i in 0..5 {
            let intermediate = issuer_params(format!("Intermediate {i}"));
            let intermediate_key_pair =
                KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
            // Each intermediate should be issued by the trust anchor.
            intermediates.push(
                CertifiedIssuer::signed_by(intermediate, intermediate_key_pair, &ca).unwrap(),
            );
        }

        // Create an end-entity cert that is issued by the last of the intermediates.
        let ee_cert = make_end_entity(intermediates.last().unwrap());
        let ee_cert = EndEntityCert::try_from(ee_cert.cert.der()).unwrap();

        // We use a custom budget to make it easier to write a test, otherwise it is tricky to
        // stuff enough names/constraints into the potential chains while staying within the path
        // depth limit and the build chain call limit.
        let passing_budget = Budget {
            // One comparison against the intermediate's distinguished name.
            // One comparison against the EE's distinguished name.
            // One comparison against the EE's SAN.
            //  = 3 total comparisons.
            name_constraint_comparisons: 3,
            ..Budget::default()
        };

        let anchors = &[anchor_from_trusted_cert(ca.der()).unwrap()];
        let intermediates_der = intermediates
            .iter()
            .map(|issuer| issuer.der().clone())
            .collect::<Vec<_>>();

        // Validation should succeed with the name constraint comparison budget allocated above.
        // This shows that we're not consuming budget on unused intermediates: we didn't budget
        // enough comparisons for that to pass the overall chain building.
        let path = verify_chain(
            anchors,
            &intermediates_der,
            &ee_cert,
            None,
            Some(passing_budget),
        )
        .unwrap();
        assert_eq!(path.anchor().subject, anchors.first().unwrap().subject);

        let failing_budget = Budget {
            // See passing_budget: 2 comparisons is not sufficient.
            name_constraint_comparisons: 2,
            ..Budget::default()
        };
        // Validation should fail when the budget is smaller than the number of comparisons performed
        // on the validated path. This demonstrates we properly fail path building when too many
        // name constraint comparisons occur.
        let result = verify_chain(
            anchors,
            &intermediates_der,
            &ee_cert,
            None,
            Some(failing_budget),
        );

        assert!(matches!(
            result,
            Err(ControlFlow::Break(
                Error::MaximumNameConstraintComparisonsExceeded
            ))
        ));
    }

    /// This test builds a PKI like the following diagram depicts. We first verify
    /// that we can build a path EE -> B -> A -> TA. Next we supply a custom path verification
    /// function that rejects the B->A path, and verify that we build a path EE -> B -> C -> TA.
    ///
    ///        ┌───────────┐
    ///        │           │
    ///        │     TA    │
    ///        │           │
    ///        └───┬───┬───┘
    ///            │   │
    ///            │   │
    /// ┌────────┐◄┘   └──►┌────────┐
    /// │        │         │        │
    /// │   A    │         │   C    │
    /// │        │         │        │
    /// └────┬───┘         └───┬────┘
    ///      │                 │
    ///      │                 │
    ///      │   ┌─────────┐   │
    ///      └──►│         │◄──┘
    ///          │    B    │
    ///          │         │
    ///          └────┬────┘
    ///               │
    ///               │
    ///               │
    ///          ┌────▼────┐
    ///          │         │
    ///          │    EE   │
    ///          │         │
    ///          └─────────┘
    #[test]
    fn test_reject_candidate_path() {
        // Create a trust anchor, and use it to issue two distinct intermediate certificates, each
        // with a unique subject and keypair.
        let trust_anchor = make_issuer("Trust Anchor");
        let trust_anchor_cert = Cert::from_der(untrusted::Input::from(trust_anchor.der())).unwrap();
        let trust_anchors = &[anchor_from_trusted_cert(trust_anchor.der()).unwrap()];

        let intermediate_a = make_intermediate("Intermediate A", &trust_anchor);
        let intermediate_c = make_intermediate("Intermediate C", &trust_anchor);

        // Next, create an intermediate that is issued by both of the intermediates above.
        // Both should share the same subject, and key pair, but will differ in the issuer.
        let (intermediate_b, intermediate_b_a_cert, intermediate_b_c_cert) = {
            let key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
            let params = issuer_params("Intermediate");
            let intermediate_b_a_cert = params.signed_by(&key, &intermediate_a).unwrap();
            let intermediate_b_c_cert = params.signed_by(&key, &intermediate_c).unwrap();
            let issuer = Issuer::new(params, key);
            (issuer, intermediate_b_a_cert, intermediate_b_c_cert)
        };

        let intermediates = &[
            intermediate_a.der().clone(),
            intermediate_c.der().clone(),
            intermediate_b_a_cert.der().clone(),
            intermediate_b_c_cert.der().clone(),
        ];

        // Create an end entity certificate signed by the keypair of the intermediates created above.
        let ee = make_end_entity(&intermediate_b);
        let ee_cert = &EndEntityCert::try_from(ee.cert.der()).unwrap();

        // We should be able to create a valid path from EE to trust anchor.
        let path = verify_chain(trust_anchors, intermediates, ee_cert, None, None).unwrap();
        let path_intermediates = path.intermediate_certificates().collect::<Vec<_>>();

        // We expect that without applying any additional constraints, that the path will be
        // EE -> intermediate_b_a -> intermediate_a -> trust_anchor.
        let intermediate_a_cert =
            Cert::from_der(untrusted::Input::from(intermediate_a.der())).unwrap();
        assert_eq!(path_intermediates.len(), 2);
        assert_eq!(
            path_intermediates[0].issuer(),
            intermediate_a_cert.subject()
        );
        assert_eq!(path_intermediates[1].issuer(), trust_anchor_cert.subject());

        // Now, we'll create a function that will reject the intermediate_b_a path.
        let expected_chain = |path: &VerifiedPath<'_>| {
            for intermediate in path.intermediate_certificates() {
                // Reject any intermediates issued by intermediate A.
                if intermediate.issuer() == intermediate_a_cert.subject() {
                    return Err(Error::UnknownIssuer);
                }
            }

            Ok(())
        };

        // We should still be able to build a valid path.
        let path = verify_chain(
            trust_anchors,
            intermediates,
            ee_cert,
            Some(&expected_chain),
            None,
        )
        .unwrap();
        let path_intermediates = path.intermediate_certificates().collect::<Vec<_>>();

        // We expect that the path will now be
        // EE -> intermediate_b_c -> intermediate_c -> trust_anchor.
        let intermediate_c_cert =
            Cert::from_der(untrusted::Input::from(intermediate_c.der())).unwrap();
        assert_eq!(path_intermediates.len(), 2);
        assert_eq!(
            path_intermediates[0].issuer(),
            intermediate_c_cert.subject()
        );
        assert_eq!(path_intermediates[1].issuer(), trust_anchor_cert.subject());
    }

    #[test]
    fn intermediates_from_multiple_lists() {
        let root = make_issuer("Root");
        let trust_anchors = &[anchor_from_trusted_cert(root.der()).unwrap()];
        let upper = make_intermediate("Upper", &root);
        let lower = make_intermediate("Lower", &upper);
        let ee = make_end_entity(&lower);
        let ee_cert = EndEntityCert::try_from(ee.cert.der()).unwrap();

        // The path needs one certificate from each list, and lists may be empty.
        let sources: [&[CertificateDer<'_>]; 3] = [
            slice::from_ref(lower.der()),
            &[],
            slice::from_ref(upper.der()),
        ];
        let path = PathBuilder::new(
            &sources,
            None,
            &ExtendedKeyUsage::SERVER_AUTH,
            rustls_aws_lc_rs::ALL_VERIFICATION_ALGS,
            trust_anchors,
        )
        .build(
            &ee_cert,
            UnixTime::since_unix_epoch(Duration::from_secs(0x1fed_f00d)),
        )
        .unwrap();

        let subjects = path
            .intermediate_certificates()
            .map(|cert| cert.subject().to_vec())
            .collect::<Vec<_>>();
        assert_eq!(
            subjects,
            [lower.der(), upper.der()].map(|der| Cert::from_der(untrusted::Input::from(der))
                .unwrap()
                .subject()
                .to_vec())
        );
    }

    #[test]
    fn distrusted_spki() {
        fn verify(
            ee_cert: &EndEntityCert<'_>,
            intermediates: &[CertificateDer<'_>],
            trust_anchors: &[TrustAnchor<'_>],
            distrusted_spkis: &[&[u8]],
        ) -> Result<usize, Error> {
            let sources = [intermediates];
            let mut builder = PathBuilder::new(
                &sources,
                None,
                &ExtendedKeyUsage::SERVER_AUTH,
                rustls_aws_lc_rs::ALL_VERIFICATION_ALGS,
                trust_anchors,
            );
            builder.distrusted_spkis = distrusted_spkis;
            builder
                .build(
                    ee_cert,
                    UnixTime::since_unix_epoch(Duration::from_secs(0x1fed_f00d)),
                )
                .map(|path| path.intermediate_certificates().count())
        }

        let root = make_issuer("Root");
        let trust_anchors = &[anchor_from_trusted_cert(root.der()).unwrap()];
        let issuing_intermediate = make_intermediate("Issuing Intermediate", &root);
        let unrelated = make_intermediate("Intermediate", &root);

        let params = issuer_params("Intermediate");
        let key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        // Issue the same SPKI under two different issuers to test cross-signing.
        let intermediate = params.signed_by(&key, &issuing_intermediate).unwrap();
        let cross_signed = params.signed_by(&key, &root).unwrap();
        let ee = make_end_entity(&Issuer::new(params, key));
        let ee_cert = EndEntityCert::try_from(ee.cert.der()).unwrap();
        let intermediates = &[
            unrelated.der().clone(),
            intermediate.der().clone(),
            issuing_intermediate.der().clone(),
        ];
        assert_eq!(
            verify(&ee_cert, intermediates, trust_anchors, DISTRUSTED_SPKIS),
            Ok(2)
        );

        // Distrusting any certificate in the path, including the root or leaf, rejects the chain.
        for cert in [
            root.der(),
            issuing_intermediate.der(),
            intermediate.der(),
            ee.cert.der(),
        ] {
            assert_eq!(
                verify(
                    &ee_cert,
                    intermediates,
                    trust_anchors,
                    &[anchor_from_trusted_cert(cert)
                        .unwrap()
                        .subject_public_key_info
                        .as_ref()]
                ),
                Err(Error::CertDistrusted)
            );
        }

        // Distrusting an unused intermediate leaves the valid path usable.
        assert_eq!(
            verify(
                &ee_cert,
                intermediates,
                trust_anchors,
                &[anchor_from_trusted_cert(unrelated.der())
                    .unwrap()
                    .subject_public_key_info
                    .as_ref()]
            ),
            Ok(2)
        );

        // A different cross-sign provides a valid path around the distrusted issuer.
        let intermediates = &[
            intermediate.der().clone(),
            issuing_intermediate.der().clone(),
            cross_signed.der().clone(),
        ];
        let issuer_spki = anchor_from_trusted_cert(issuing_intermediate.der()).unwrap();
        assert_eq!(
            verify(
                &ee_cert,
                intermediates,
                trust_anchors,
                &[issuer_spki.subject_public_key_info.as_ref()]
            ),
            Ok(1)
        );

        // Distrusting the shared SPKI rejects the original certificate and its cross-sign.
        let intermediate_spki = anchor_from_trusted_cert(intermediate.der()).unwrap();
        assert_eq!(
            verify(
                &ee_cert,
                intermediates,
                trust_anchors,
                &[intermediate_spki.subject_public_key_info.as_ref()]
            ),
            Err(Error::CertDistrusted)
        );

        // Reject a distrusted intermediate before searching for its issuer.
        assert_eq!(
            verify(
                &ee_cert,
                &[intermediate.der().clone()],
                &[],
                &[intermediate_spki.subject_public_key_info.as_ref()]
            ),
            Err(Error::CertDistrusted)
        );
    }

    fn make_intermediate(
        org_name: impl Into<String>,
        issuer: &Issuer<'_, impl SigningKey>,
    ) -> CertifiedIssuer<'static, KeyPair> {
        let params = issuer_params(org_name);
        let key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        CertifiedIssuer::signed_by(params, key, issuer).unwrap()
    }

    #[test]
    fn intermediate_without_key_cert_sign_rejected() {
        // An intermediate that carries a KeyUsage extension which does not assert keyCertSign
        // must not be usable as a CA certificate during path building.
        let trust_anchor = make_issuer("Trust Anchor");
        let trust_anchors = &[anchor_from_trusted_cert(trust_anchor.der()).unwrap()];

        let mut params = issuer_params("Intermediate");
        params.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let intermediate = CertifiedIssuer::signed_by(params, key, &trust_anchor).unwrap();
        let intermediates = &[intermediate.der().clone()];

        let ee = make_end_entity(&intermediate);
        let ee_cert = &EndEntityCert::try_from(ee.cert.der()).unwrap();

        assert!(matches!(
            verify_chain(trust_anchors, intermediates, ee_cert, None, None),
            Err(ControlFlow::Continue(Error::IssuerNotCertSigner))
        ));
    }

    #[test]
    fn intermediate_without_key_usage_accepted() {
        // An intermediate without any KeyUsage extension is treated as if all usages are asserted,
        // so it remains usable as a CA certificate.
        let trust_anchor = make_issuer("Trust Anchor");
        let trust_anchors = &[anchor_from_trusted_cert(trust_anchor.der()).unwrap()];

        let mut params = issuer_params("Intermediate");
        params.key_usages = vec![];
        let key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let intermediate = CertifiedIssuer::signed_by(params, key, &trust_anchor).unwrap();
        let intermediates = &[intermediate.der().clone()];

        let ee = make_end_entity(&intermediate);
        let ee_cert = &EndEntityCert::try_from(ee.cert.der()).unwrap();

        assert!(verify_chain(trust_anchors, intermediates, ee_cert, None, None).is_ok());
    }

    #[test]
    fn trust_anchor_without_key_cert_sign_accepted() {
        // The keyCertSign check applies only to intermediate certificates, not trust anchors.
        // A trust anchor whose KeyUsage omits keyCertSign must still be usable.
        let mut ta_params = issuer_params("Trust Anchor");
        ta_params.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let ta_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let trust_anchor = CertifiedIssuer::self_signed(ta_params, ta_key).unwrap();
        let trust_anchors = &[anchor_from_trusted_cert(trust_anchor.der()).unwrap()];

        let intermediate = make_intermediate("Intermediate", &trust_anchor);
        let intermediates = &[intermediate.der().clone()];

        let ee = make_end_entity(&intermediate);
        let ee_cert = &EndEntityCert::try_from(ee.cert.der()).unwrap();

        assert!(verify_chain(trust_anchors, intermediates, ee_cert, None, None).is_ok());
    }

    fn build_and_verify_degenerate_chain(
        intermediate_count: usize,
        trust_anchor: ChainTrustAnchor,
        budget: Option<Budget>,
    ) -> ControlFlow<Error, Error> {
        let ca = make_issuer("Bogus Subject");
        let mut intermediate_chain = IntermediateChain::new(intermediate_count, true, &ca);

        let verify_trust_anchor = match trust_anchor {
            ChainTrustAnchor::InChain => make_issuer("Bogus Trust Anchor"),
            ChainTrustAnchor::NotInChain => ca,
        };

        let ee_cert = make_end_entity(&intermediate_chain.last_issuer);
        let ee_cert = EndEntityCert::try_from(ee_cert.cert.der()).unwrap();
        let webpki_ta = anchor_from_trusted_cert(verify_trust_anchor.der()).unwrap();
        if matches!(trust_anchor, ChainTrustAnchor::InChain) {
            // Note: we clone the trust anchor DER here because we can't move it into the chain
            // as it's loaned to webpki_ta above.
            intermediate_chain
                .chain
                .insert(0, verify_trust_anchor.der().to_owned())
        }

        verify_chain(
            &[webpki_ta],
            &intermediate_chain.chain,
            &ee_cert,
            None,
            budget,
        )
        .map(|_| ())
        .unwrap_err()
    }

    enum ChainTrustAnchor {
        NotInChain,
        InChain,
    }

    fn build_and_verify_linear_chain(chain_length: usize) -> Result<(), ControlFlow<Error, Error>> {
        let ca = make_issuer(format!("Bogus Subject {chain_length}"));
        let intermediate_chain = IntermediateChain::new(chain_length, false, &ca);

        let anchor = anchor_from_trusted_cert(ca.der()).unwrap();
        let anchors = slice::from_ref(&anchor);

        let ee_cert = make_end_entity(&intermediate_chain.last_issuer);
        let ee_cert = EndEntityCert::try_from(ee_cert.cert.der()).unwrap();

        let expected_chain = |path: &VerifiedPath<'_>| {
            assert_eq!(path.anchor().subject, anchor.subject);
            assert!(public_values_eq(path.end_entity().subject, ee_cert.subject));
            assert_eq!(path.intermediate_certificates().count(), chain_length);

            let intermediate_certs = intermediate_chain
                .chain
                .iter()
                .map(|der| Cert::from_der(untrusted::Input::from(der)).unwrap())
                .collect::<Vec<_>>();

            for (cert, expected) in path
                .intermediate_certificates()
                .rev()
                .zip(intermediate_certs.iter())
            {
                assert!(public_values_eq(cert.subject, expected.subject));
                assert_eq!(cert.der(), expected.der());
            }

            for (cert, expected) in path
                .intermediate_certificates()
                .zip(intermediate_certs.iter().rev())
            {
                assert!(public_values_eq(cert.subject, expected.subject));
                assert_eq!(cert.der(), expected.der());
            }

            Ok(())
        };

        verify_chain(
            anchors,
            &intermediate_chain.chain,
            &ee_cert,
            Some(&expected_chain),
            None,
        )
        .map(|_| ())
    }

    struct IntermediateChain {
        last_issuer: Issuer<'static, KeyPair>,
        chain: Vec<CertificateDer<'static>>,
    }

    impl IntermediateChain {
        fn new(chain_length: usize, all_same_subject: bool, ca_cert: &Issuer<'_, KeyPair>) -> Self {
            let mut chain = Vec::with_capacity(chain_length);

            let mut prev = None;
            for i in 0..chain_length {
                let issuer = match &prev {
                    Some(prev) => prev,
                    None => ca_cert,
                };

                let intermediate = issuer_params(match all_same_subject {
                    true => "Bogus Subject".to_string(),
                    false => format!("Bogus Subject {i}"),
                });

                let key_pair = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
                let cert = intermediate.signed_by(&key_pair, issuer).unwrap();

                chain.push(cert.der().clone());
                prev = Some(Issuer::new(intermediate, key_pair));
            }

            Self {
                last_issuer: prev.unwrap(),
                chain,
            }
        }
    }

    #[test]
    fn verified_path_not_after() {
        // 2025-01-01T00:00:00Z
        const NOW: u64 = 1_735_689_600;
        const DAY: u64 = 86_400;
        let time = UnixTime::since_unix_epoch(Duration::from_secs(NOW));

        let check = |intermediate_days: u64, ee_days: u64| -> UnixTime {
            // Trust anchor validity is irrelevant, so use a short one to prove that.
            let mut root_params = issuer_params("Root");
            root_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
            root_params.not_after = rcgen::date_time_ymd(2025, 1, 2);
            let root_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
            let root = CertifiedIssuer::self_signed(root_params, root_key).unwrap();

            let mut int_params = issuer_params("Intermediate");
            int_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
            int_params.not_after =
                rcgen::date_time_ymd(2025, 1, 1) + Duration::from_secs(intermediate_days * DAY);
            let int_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
            let int_cert = int_params.signed_by(&int_key, &root).unwrap();
            let intermediate = Issuer::new(int_params, int_key);

            let mut ee_params = test_utils::end_entity_params(vec!["example.com".into()]);
            ee_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
            ee_params.not_after =
                rcgen::date_time_ymd(2025, 1, 1) + Duration::from_secs(ee_days * DAY);
            let ee_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
            let ee = ee_params.signed_by(&ee_key, &intermediate).unwrap();

            let trust_anchors = &[anchor_from_trusted_cert(root.der()).unwrap()];
            let intermediates = &[&[int_cert.der().clone()][..]];
            let ee_cert = EndEntityCert::try_from(ee.der()).unwrap();
            PathBuilder::new(
                intermediates,
                None,
                &ExtendedKeyUsage::SERVER_AUTH,
                rustls_aws_lc_rs::ALL_VERIFICATION_ALGS,
                trust_anchors,
            )
            .build(&ee_cert, time)
            .unwrap()
            .not_after()
        };
        let days_from_now =
            |days: u64| UnixTime::since_unix_epoch(Duration::from_secs(NOW + days * DAY));

        // End-entity expires first.
        assert_eq!(check(200, 90), days_from_now(90));
        // Intermediate expires first.
        assert_eq!(check(30, 90), days_from_now(30));
        // Expires exactly at the verification time.
        assert_eq!(check(30, 0), days_from_now(0));
    }

    #[test]
    fn empty_issuer_and_ca_subject_rejected() {
        let root_params = issuer_params("Root");
        let root_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let root = CertifiedIssuer::self_signed(root_params, root_key).unwrap();
        let root_anchors = [anchor_from_trusted_cert(root.der()).unwrap()];

        // Intermediate CA with an empty subject DN (SEQUENCE {}) and leaf issued by it
        // (so the leaf has an empty issuer DN).
        let mut empty_subject_int_params = issuer_params("");
        empty_subject_int_params.distinguished_name = rcgen::DistinguishedName::new();
        let empty_subject_int_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let empty_subject_int_cert = empty_subject_int_params
            .signed_by(&empty_subject_int_key, &root)
            .unwrap();
        let parsed_int =
            Cert::from_der(untrusted::Input::from(empty_subject_int_cert.der())).unwrap();
        assert!(parsed_int.subject().is_empty());

        let empty_subject_int = Issuer::new(empty_subject_int_params, empty_subject_int_key);
        let ee_empty_issuer = make_end_entity(&empty_subject_int);
        let ee_empty_issuer_cert = EndEntityCert::try_from(ee_empty_issuer.cert.der()).unwrap();
        assert!(ee_empty_issuer_cert.issuer().is_empty());

        // 1. Leaf with empty issuer DN chaining through intermediate CA with empty subject DN.
        assert_eq!(
            verify_chain(
                &root_anchors,
                &[empty_subject_int_cert.der().clone()],
                &ee_empty_issuer_cert,
                None,
                None,
            )
            .map(|_| ()),
            Err(ControlFlow::Continue(Error::BadDer)),
        );

        // 2. Leaf with empty issuer DN with no intermediates supplied.
        assert_eq!(
            verify_chain(&root_anchors, &[], &ee_empty_issuer_cert, None, None).map(|_| ()),
            Err(ControlFlow::Continue(Error::BadDer)),
        );

        // 3. Trust anchor with empty subject DN signing a leaf with empty issuer DN.
        let mut empty_root_params = issuer_params("");
        empty_root_params.distinguished_name = rcgen::DistinguishedName::new();
        let empty_root_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let empty_root = CertifiedIssuer::self_signed(empty_root_params, empty_root_key).unwrap();
        // `anchor_from_trusted_cert()` rejects an empty subject, so build the trust anchor directly.
        let empty_root_cert = Cert::from_der(untrusted::Input::from(empty_root.der())).unwrap();
        let empty_root_anchors = [TrustAnchor::from(empty_root_cert)];
        let ee_under_empty_root = make_end_entity(&empty_root);
        let ee_under_empty_root_cert =
            EndEntityCert::try_from(ee_under_empty_root.cert.der()).unwrap();
        assert!(ee_under_empty_root_cert.issuer().is_empty());
        assert_eq!(
            verify_chain(
                &empty_root_anchors,
                &[],
                &ee_under_empty_root_cert,
                None,
                None,
            )
            .map(|_| ()),
            Err(ControlFlow::Continue(Error::BadDer)),
        );

        // 4. Intermediate CA with empty issuer DN (under empty-subject trust anchor)
        // issuing a leaf with a valid non-empty issuer DN.
        let int_empty_issuer_params = issuer_params("Intermediate");
        let int_empty_issuer_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let int_empty_issuer_cert = int_empty_issuer_params
            .signed_by(&int_empty_issuer_key, &empty_root)
            .unwrap();
        let int_empty_issuer = Issuer::new(int_empty_issuer_params, int_empty_issuer_key);
        let ee_valid_issuer = make_end_entity(&int_empty_issuer);
        let ee_valid_issuer_cert = EndEntityCert::try_from(ee_valid_issuer.cert.der()).unwrap();
        assert!(!ee_valid_issuer_cert.issuer().is_empty());
        assert_eq!(
            verify_chain(
                &empty_root_anchors,
                &[int_empty_issuer_cert.der().clone()],
                &ee_valid_issuer_cert,
                None,
                None,
            )
            .map(|_| ()),
            Err(ControlFlow::Continue(Error::BadDer)),
        );

        // 5. Intermediate CA with empty subject DN directly fails issuer property checks.
        let time = UnixTime::since_unix_epoch(Duration::from_secs(0x1fed_f00d));
        assert_eq!(
            check_issuer_independent_properties(
                &parsed_int,
                time,
                Role::Issuer,
                0,
                &ExtendedKeyUsage::SERVER_AUTH,
            ),
            Err(Error::BadDer),
        );

        // 6. End-entity certificate with an empty subject DN and non-empty issuer DN is allowed.
        let mut ee_empty_subject_params = test_utils::end_entity_params(vec!["example.com".into()]);
        ee_empty_subject_params.distinguished_name = rcgen::DistinguishedName::new();
        let ee_empty_subject_key = KeyPair::generate_for(test_utils::RCGEN_SIGNATURE_ALG).unwrap();
        let ee_empty_subject = ee_empty_subject_params
            .signed_by(&ee_empty_subject_key, &root)
            .unwrap();
        let ee_empty_subject_cert = EndEntityCert::try_from(ee_empty_subject.der()).unwrap();
        assert!(ee_empty_subject_cert.subject().is_empty());
        assert!(!ee_empty_subject_cert.issuer().is_empty());
        assert!(verify_chain(&root_anchors, &[], &ee_empty_subject_cert, None, None).is_ok());
    }

    #[expect(clippy::type_complexity)]
    fn verify_chain<'a>(
        trust_anchors: &'a [TrustAnchor<'a>],
        intermediate_certs: &'a [CertificateDer<'a>],
        ee_cert: &'a EndEntityCert<'a>,
        verify_path: Option<&dyn Fn(&VerifiedPath<'_>) -> Result<(), Error>>,
        budget: Option<Budget>,
    ) -> Result<VerifiedPath<'a>, ControlFlow<Error, Error>> {
        let time = UnixTime::since_unix_epoch(Duration::from_secs(0x1fed_f00d));
        let mut path = PartialPath::new(ee_cert);

        let sources = [intermediate_certs];
        let builder = PathBuilder::new(
            &sources,
            None,
            &ExtendedKeyUsage::SERVER_AUTH,
            rustls_aws_lc_rs::ALL_VERIFICATION_ALGS,
            trust_anchors,
        );
        let builder = match verify_path {
            Some(verify) => builder.with_path_verification(verify),
            None => builder,
        };

        match builder.build_chain_inner(&mut path, time, 0, &mut budget.unwrap_or_default()) {
            Ok(anchor) => Ok(VerifiedPath::new(ee_cert, anchor, path)),
            Err(err) => Err(err),
        }
    }

    //const EKU_SERVER_AUTH: ExtendedKeyUsage = ExtendedKeyUsage::server_auth();
}
