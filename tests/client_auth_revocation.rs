use core::time::Duration;

use pki_types::{
    CertificateDer, CertificateRevocationListDer, SignatureVerificationAlgorithm, UnixTime,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CertifiedIssuer, CrlDistributionPoint, CrlIssuingDistributionPoint, CustomExtension, DnType,
    IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
    SerialNumber, SignatureAlgorithm, date_time_ymd,
};
#[cfg(feature = "alloc")]
use webpki::OwnedCertRevocationList;
use webpki::{
    BorrowedCertRevocationList, CertRevocationList, ExpirationPolicy, ExtendedKeyUsage,
    PathBuilder, RevocationCheckDepth, RevocationOptions, RevocationOptionsBuilder,
    UnknownStatusPolicy, anchor_from_trusted_cert,
};
use x509_parser::oid_registry;

static ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    rustls_ring::ECDSA_P256_SHA256,
    rustls_aws_lc_rs::ECDSA_P256_SHA256,
];

fn check_cert(
    ee: &[u8],
    intermediates: &[&[u8]],
    ca: &[u8],
    revocation: Option<RevocationOptions<'_>>,
) -> Result<(), webpki::Error> {
    let ca = CertificateDer::from(ca);
    let anchors = &[anchor_from_trusted_cert(&ca).unwrap()];
    let intermediates = intermediates
        .iter()
        .map(|cert| CertificateDer::from(*cert))
        .collect::<Vec<_>>();

    let sources = [&intermediates[..]];
    let builder = PathBuilder::new(
        &sources,
        revocation,
        &ExtendedKeyUsage::CLIENT_AUTH,
        ALGS,
        anchors,
    );

    let ee = CertificateDer::from(ee);
    let cert = webpki::EndEntityCert::try_from(&ee).unwrap();
    let time = UnixTime::since_unix_epoch(Duration::from_secs(0x1fed_f00d));
    builder.build(&cert, time).map(|_| ())
}

#[test]
fn no_crls_test() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            None,
        ),
        Ok(())
    );
}

#[test]
fn no_relevant_crl_ee_depth_allow_unknown() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let other_chain = CertChain::no_key_usages("other_chain");
    let no_match_crl = other_chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&no_match_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn no_relevant_crl_ee_depth_forbid_unknown() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let other_chain = CertChain::no_key_usages("other_chain");
    let no_match_crl = other_chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&no_match_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::UnknownRevocationStatus)
    );
}

#[test]
fn ee_not_revoked_ee_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_not_revoked_crl = chain
        .int_a
        .generate_crl(SerialNumber::from(12345), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_not_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn ee_not_revoked_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_not_revoked_crl = chain
        .int_a
        .generate_crl(SerialNumber::from(12345), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_not_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn ee_revoked_badsig_ee_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_revoked_badsig = chain.int_a.generate_crl_bad_sig(chain.ee_serial.clone());

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_badsig).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::InvalidCrlSignatureForPublicKey)
    );
}

#[test]
fn ee_revoked_wrong_ku_ee_depth() {
    let chain = CertChain::no_crl_key_usage("no_crl_ku_chain");

    let ee_revoked_crl = chain
        .int_a
        .generate_crl_with_crl_sign(chain.ee_serial.clone());

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::IssuerNotCrlSigner)
    );
}

#[test]
fn ee_not_revoked_wrong_ku_ee_depth() {
    let chain = CertChain::no_crl_key_usage("no_crl_ku_chain");

    let ee_not_revoked_crl = chain
        .int_a
        .generate_crl_with_crl_sign(SerialNumber::from(12345));

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_not_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::IssuerNotCrlSigner)
    );
}

#[test]
fn ee_revoked_no_ku_ee_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_revoked_crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[test]
fn ee_revoked_crl_ku_ee_depth() {
    let chain = CertChain::with_crl_key_usage("ku_chain");

    let ee_revoked_crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[test]
fn no_crls_test_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            None,
        ),
        Ok(())
    );
}

#[test]
fn no_relevant_crl_chain_depth_allow_unknown() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let other_chain = CertChain::no_key_usages("other_chain");
    let no_match_crl = other_chain
        .int_b
        .generate_crl(chain.int_a.serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&no_match_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn no_relevant_crl_chain_depth_forbid_unknown() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let other_chain = CertChain::no_key_usages("other_chain");
    let no_match_crl = other_chain
        .int_b
        .generate_crl(chain.int_a.serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&no_match_crl).unwrap(),
    )];
    let revocation = RevocationOptionsBuilder::new(crls).unwrap().build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::UnknownRevocationStatus)
    );
}

#[test]
fn int_not_revoked_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let int_not_revoked_crl = chain
        .int_b
        .generate_crl(SerialNumber::from(12345), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_not_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn int_not_revoked_chain_depth_forbid_unknown() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let int_not_revoked_crl = chain
        .int_b
        .generate_crl(SerialNumber::from(12345), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_not_revoked_crl).unwrap(),
    )];
    let revocation = RevocationOptionsBuilder::new(crls).unwrap().build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::UnknownRevocationStatus)
    );
}

#[test]
fn int_revoked_badsig_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let int_revoked_badsig = chain.int_b.generate_crl_bad_sig(chain.int_a.serial.clone());

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_revoked_badsig).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::InvalidCrlSignatureForPublicKey)
    );
}

#[test]
fn int_revoked_wrong_ku_chain_depth() {
    let chain = CertChain::no_crl_key_usage("no_crl_ku_chain");

    let int_revoked_crl = chain
        .int_b
        .generate_crl_with_crl_sign(chain.int_a.serial.clone());

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::IssuerNotCrlSigner)
    );
}

#[test]
fn ee_revoked_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_revoked_crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[cfg(feature = "alloc")]
#[test]
fn ee_revoked_chain_depth_owned() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_revoked_crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Owned(
        OwnedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[test]
fn int_revoked_no_ku_chain_depth() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let int_revoked_crl = chain
        .int_b
        .generate_crl(chain.int_a.serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// A superseded intermediate must not prevent validation through its replacement.
//
// Issue a second certificate for the same key and revoke only the original serial. Try both
// candidate orders, then check that the original alone fails.
#[test]
fn path_builds_past_revoked_intermediate() {
    let chain = CertChain::with_crl_key_usage("revoked_intermediate");
    let mut params = chain.int_a.params.clone();
    params.serial_number = Some(SerialNumber::from(2));
    let sibling = params
        .signed_by(chain.int_a.issuer.key(), &chain.int_b.issuer)
        .unwrap();

    let leaf_crl = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);
    let mut issuer_crl = crl_params(chain.int_a.serial.clone(), None, None);
    issuer_crl.revoked_certs[0].reason_code = Some(RevocationReason::Superseded);
    let issuer_crl = issuer_crl.signed_by(&chain.int_b.issuer).unwrap();
    let crls = [&leaf_crl, issuer_crl.der()]
        .map(|der| BorrowedCertRevocationList::from_der(der).unwrap().into());
    let crls = crls.each_ref();
    let revoked = chain.int_a.issuer.der().as_ref();
    let sibling = sibling.der().as_ref();

    for policy in [UnknownStatusPolicy::Allow, UnknownStatusPolicy::Deny] {
        let options = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_status_policy(policy)
            .build();
        let check = |intermediates: &[&[u8]]| {
            check_cert(
                chain.ee_cert.der(),
                intermediates,
                chain.int_b.issuer.der(),
                Some(options),
            )
        };
        assert_eq!(check(&[revoked]), Err(webpki::Error::CertRevoked));
        assert_eq!(check(&[revoked, sibling]), Ok(()));
        assert_eq!(check(&[sibling, revoked]), Ok(()));
    }
}

#[test]
fn int_revoked_crl_ku_chain_depth() {
    let chain = CertChain::with_crl_key_usage("ku_chain");

    let int_revoked_crl = chain
        .int_b
        .generate_crl(chain.int_a.serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&int_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[test]
fn ee_revoked_topbit_serial() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let ee_revoked_crl = chain
        .int_a
        .generate_crl(chain.ee_topbit_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_revoked_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert_topbit.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// An issuing distribution point can name more than one URI.
//
// Load a CRL with two URIs in its fullName using both the borrowed and owned parsers.
#[test]
fn parse_idp_uri_full_names() {
    let chain = CertChain::no_key_usages("idp_full_names");
    let crl = chain.int_a.generate_crl(
        chain.ee_serial.clone(),
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: VALID_CRL_DP_URIS.iter().map(|s| s.to_string()).collect(),
            },
            scope: None,
        }),
        None,
    );
    assert!(BorrowedCertRevocationList::from_der(&crl).is_ok());
    #[cfg(feature = "alloc")]
    assert!(OwnedCertRevocationList::from_der(&crl).is_ok());
}

// Loading a CRL must decode every name in its issuing distribution point.
//
// Place truncated and unsupported names before and after a URI. Both parsers must report the
// malformed or unsupported name regardless of its position.
#[test]
fn parse_idp_invalid_full_names() {
    let chain = CertChain::no_key_usages("idp_full_names");
    let uri: &[u8] = &der_tlv(Tag::Uri, b"http://a/crl");
    let dns: &[u8] = &der_tlv(Tag::DnsName, b"example.com");
    let directory: &[u8] = &build_directory_name("example.com");
    // The URI claims more bytes than remain in any of the full names below.
    let truncated: &[u8] = &[Tag::Uri as u8, 127];
    let malformed = Some(webpki::Error::MalformedExtensions);
    let unsupported = Some(webpki::Error::UnsupportedCrlIssuingDistributionPoint);

    for (case, names, expected) in [
        ("truncated then URI", &[truncated, uri][..], &malformed),
        ("URI then truncated", &[uri, truncated], &malformed),
        ("DNS only", &[dns][..], &unsupported),
        ("DNS then URI", &[dns, uri], &unsupported),
        ("URI then DNS", &[uri, dns], &unsupported),
        ("directoryName then URI", &[directory, uri], &unsupported),
        ("URI then directoryName", &[uri, directory], &unsupported),
        ("DNS then truncated", &[dns, truncated], &malformed),
    ] {
        let crl = crl_with_idp_names(&chain, names);
        assert_eq!(
            &BorrowedCertRevocationList::from_der(&crl).err(),
            expected,
            "{case}"
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            &OwnedCertRevocationList::from_der(&crl).err(),
            expected,
            "{case}"
        );
    }
}

fn crl_with_idp_names(chain: &CertChain, names: &[&[u8]]) -> Vec<u8> {
    // rcgen can only encode URI names. Reserve the same number of bytes with one URI
    // and replace its DER for these parsing tests. CRL loading does not verify signatures.
    let names = names.concat();
    let placeholder = "x".repeat(names.len() - 2);
    let encoded_uri = der_tlv(Tag::Uri, placeholder.as_bytes());
    let mut crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), Some(idp(&placeholder)), None)
        .to_vec();
    let offset = crl
        .windows(encoded_uri.len())
        .position(|part| part == encoded_uri)
        .unwrap();
    crl[offset..offset + encoded_uri.len()].copy_from_slice(&names);
    crl
}

// A partition can revoke a leaf that omits CRL distribution points.
//
// Check a listing and an omission from the partition, alone and with a clean issuer-wide CRL. Only
// the issuer-wide CRL can establish a clean status for this leaf.
#[test]
fn ee_no_dp_crl_idp() {
    let chain = CertChain::no_key_usages("no_dp");
    let partition = |serial| chain.int_a.generate_crl(serial, Some(matching_idp()), None);
    let clean = partition(SerialNumber::from(0xFFFF));
    let revoked = partition(chain.ee_serial.clone());
    let issuer_wide = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);
    let policy = ExpirationPolicy::Enforce;

    assert_crls(
        &chain,
        [&clean],
        policy,
        Err(webpki::Error::UnknownRevocationStatus),
    );
    assert_crls(&chain, [&revoked], policy, Err(webpki::Error::CertRevoked));
    assert_crls(&chain, [&issuer_wide, &clean], policy, Ok(()));
    assert_crls(
        &chain,
        [&issuer_wide, &revoked],
        policy,
        Err(webpki::Error::CertRevoked),
    );
}

// A partition can also revoke an intermediate that omits CRL distribution points.
//
// Use a clean issuer-wide CRL for the leaf so either unknown-status policy reaches the
// intermediate. List the intermediate in its issuer's partition.
#[test]
fn int_no_dp_crl_idp() {
    let chain = CertChain::no_key_usages("int_no_dp");
    let ee_clean = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);
    let int_revoked =
        chain
            .int_b
            .generate_crl(chain.int_a.serial.clone(), Some(matching_idp()), None);
    let crls = [&ee_clean, &int_revoked]
        .map(|der| BorrowedCertRevocationList::from_der(der).unwrap().into());
    let crls = crls.each_ref();
    for policy in [UnknownStatusPolicy::Deny, UnknownStatusPolicy::Allow] {
        let revocation = RevocationOptionsBuilder::new(&crls)
            .unwrap()
            .with_status_policy(policy)
            .build();
        assert_eq!(
            check_cert(
                chain.ee_cert.der(),
                &[chain.int_a.issuer.der()],
                chain.int_b.issuer.der(),
                Some(revocation),
            ),
            Err(webpki::Error::CertRevoked),
        );
    }
}

// A newer signed omission supersedes an older listing in the same partition.
//
// For a leaf without distribution points, list the serial at number 10 and omit it at 11. Add a
// wrong-key CRL to check how signature errors are handled inside and outside that scope.
#[test]
fn ee_no_dp_partition_uses_highest_authenticated_number() {
    let chain = CertChain::no_key_usages("no_dp_number");
    let partition = |serial, number| {
        chain.int_a.generate_crl_with_updates_and_number(
            serial,
            Some(matching_idp()),
            NOT_BEFORE_SECS,
            NOT_AFTER_SECS,
            number,
        )
    };
    let listing = partition(chain.ee_serial.clone(), 10);
    let omission = partition(SerialNumber::from(0xFFFF), 11);
    let policy = ExpirationPolicy::Enforce;
    assert_crls(
        &chain,
        [&listing, &omission],
        policy,
        Err(webpki::Error::UnknownRevocationStatus),
    );

    let other = CertChain::no_key_usages("no_dp_number");
    let wrong_key = other
        .int_a
        .generate_crl(chain.ee_serial.clone(), Some(matching_idp()), None);
    // The authenticated omission at 11 supersedes the listing at 10 and disposes of a
    // signature error at 1234 in this partition.
    assert_crls(
        &chain,
        [&listing, &omission, &wrong_key],
        policy,
        Err(webpki::Error::UnknownRevocationStatus),
    );
    // An error from another scope still applies.
    let wrong_issuer_wide = other
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);
    assert_crls(
        &chain,
        [&omission, &listing, &wrong_issuer_wide],
        policy,
        Err(webpki::Error::InvalidCrlSignatureForPublicKey),
    );
}

// A partition listing must verify with the leaf issuer's key.
//
// Sign the listing with a different key under the same issuer name. Check the signature error alone
// and the leaf's status when a clean issuer-wide CRL is also available.
#[test]
fn ee_no_dp_partition_listing_requires_issuer_signature() {
    let chain = CertChain::no_key_usages("no_dp_signature");
    let other = CertChain::no_key_usages("no_dp_signature");
    let wrong_key = other
        .int_a
        .generate_crl(chain.ee_serial.clone(), Some(matching_idp()), None);
    let policy = ExpirationPolicy::Enforce;
    assert_crls(
        &chain,
        [&wrong_key],
        policy,
        Err(webpki::Error::InvalidCrlSignatureForPublicKey),
    );

    let clean = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);
    assert_crls(&chain, [&wrong_key, &clean], policy, Ok(()));
}

// Irrelevant partitions must not exhaust the signature budget.
//
// Supply 150 named partitions that all omit a leaf without distribution points. Check that the
// result follows the unknown-status policy.
#[test]
fn ee_no_dp_many_partitions() {
    let chain = CertChain::no_key_usages("no_dp_many_partitions");
    let partitions: [_; 150] = core::array::from_fn(|i| {
        chain.int_a.generate_crl(
            SerialNumber::from(0xFFFF),
            Some(idp(&format!("http://example.com/{i}.crl"))),
            None,
        )
    });
    assert_crls(
        &chain,
        partitions.each_ref(),
        ExpirationPolicy::Enforce,
        Err(webpki::Error::UnknownRevocationStatus),
    );
}

// Chain with CRL distribution points in certs, CRL has no IDP.
// CRL should be considered relevant because CRL without IDP covers "everything".
#[test]
fn ee_not_revoked_crl_no_idp() {
    let chain = CertChain::with_crl_dps(
        "dp_chain",
        VALID_CERT_CRL_DP_URIS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let ee_crl = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

// Chain with CRL distribution points in certs, CRL has no IDP.
// EE is revoked, so should return CertRevoked.
#[test]
fn ee_revoked_crl_no_idp() {
    let chain = CertChain::with_crl_dps(
        "dp_chain",
        VALID_CERT_CRL_DP_URIS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let ee_crl = chain
        .int_a
        .generate_crl(chain.ee_serial.clone(), None, None);

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// Chain with CRL distribution points in certs, CRL has non-matching IDP.
// CRL should not be considered relevant, so UnknownRevocationStatus.
#[test]
fn ee_crl_mismatched_idp_unknown_status() {
    let chain = CertChain::with_crl_dps(
        "dp_chain",
        VALID_CERT_CRL_DP_URIS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let ee_crl = chain.int_a.generate_crl(
        SerialNumber::from(0xFFFF),
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["http://does.not.match.example.com".to_string()],
            },
            scope: None,
        }),
        None,
    );

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::UnknownRevocationStatus)
    );
}

// Chain with CRL distribution points in certs, CRL has matching IDP.
// CRL should be considered relevant, EE is not revoked, so OK.
#[test]
fn ee_dp_idp_match() {
    let dp_uris = vec!["http://example.com/valid.crl".to_string()];
    let chain = CertChain::with_crl_dps("dp_chain", dp_uris.clone());
    let ee_crl = chain.int_a.generate_crl(
        SerialNumber::from(0xFFFF),
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint { uris: dp_uris },
            scope: None,
        }),
        None,
    );

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

// The certificate names an indirect CRL issuer alongside matching distribution point URIs.
#[test]
fn ee_indirect_dp_unknown_status() {
    assert_unknown_status_for_dp(include_bytes!("client_auth_revocation/indirect_dp.der"));
}

// The certificate limits a matching distribution point to the keyCompromise reason.
#[test]
fn ee_reasons_dp_unknown_status() {
    assert_unknown_status_for_dp(include_bytes!("client_auth_revocation/reasons_dp.der"));
}

// The certificate uses a relative name where the CRL uses a fullName.
#[test]
fn ee_nofullname_dp_unknown_status() {
    assert_unknown_status_for_dp(include_bytes!("client_auth_revocation/nofullname_dp.der"));
}

fn assert_unknown_status_for_dp(cert_dps: &[u8]) {
    let chain = CertChain::no_key_usages("unknown_dp_status");
    let (ee, ee_serial) = chain.generate_ee_with_custom_crl_dps(cert_dps.to_vec());

    // An inapplicable CRL can't establish a clean or revoked status.
    for revoked_serial in [SerialNumber::from(0xFFFF), ee_serial] {
        let idp = CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: VALID_CERT_CRL_DP_URIS
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            },
            scope: None,
        };
        assert_eq!(
            check_ee_revocation(&chain, &ee, revoked_serial, idp),
            Err(webpki::Error::UnknownRevocationStatus)
        );
    }
}

// Use an expired CRL but don't enforce expiration policy (default is to ignore).
// Should be OK because we don't enforce expiration.
#[test]
fn expired_crl_ignore_expiration() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    let expired_next_update = 0x1FED_F00D - 1;
    let ee_crl =
        chain
            .int_a
            .generate_crl(SerialNumber::from(0xFFFF), None, Some(expired_next_update));

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

// A signed listing still establishes revocation after nextUpdate.
//
// Enforce expiration on the only CRL and check that the listed leaf yields CertRevoked.
#[test]
fn ee_revoked_expired_crl() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    assert_eq!(
        check_crl_validity(
            &chain,
            chain.ee_serial.clone(),
            NOT_BEFORE_SECS,
            0x1FED_F00D - 1
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// An expired CRL cannot establish a clean status under Enforce.
//
// Use a CRL that lists a different serial and check that the leaf yields CrlExpired.
#[test]
fn ee_not_revoked_expired_crl() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    assert!(matches!(
        check_crl_validity(
            &chain,
            SerialNumber::from(0xFFFF),
            NOT_BEFORE_SECS,
            0x1FED_F00D - 1
        ),
        Err(webpki::Error::CrlExpired { .. })
    ));
}

#[test]
fn ee_crl_not_valid_yet() {
    let chain = CertChain::no_key_usages("no_ku_chain");
    for serial in [chain.ee_serial.clone(), SerialNumber::from(0xFFFF)] {
        assert!(matches!(
            check_crl_validity(&chain, serial, 0x1FED_F00D + 1, NOT_AFTER_SECS),
            Err(webpki::Error::CrlNotValidYet { .. })
        ));
    }
}

fn check_crl_validity(
    chain: &CertChain,
    serial: SerialNumber,
    this_update: u64,
    next_update: u64,
) -> Result<(), webpki::Error> {
    let crl =
        chain
            .int_a
            .generate_crl_with_updates_and_number(serial, None, this_update, next_update, 1);
    let crls = [&BorrowedCertRevocationList::from_der(&crl).unwrap().into()];
    let revocation = RevocationOptionsBuilder::new(&crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .with_expiration_policy(ExpirationPolicy::Enforce)
        .build();

    check_cert(
        chain.ee_cert.der(),
        &chain.intermediates(),
        chain.root.der(),
        Some(revocation),
    )
}

#[test]
fn expired_crl_does_not_shadow_current_crl_when_enforcing_expiration() {
    let chain = CertChain::no_key_usages("expired_first_enforce");
    let expired_not_revoked = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        0x1FED_F00D - 120,
        0x1FED_F00D - 60,
        1,
    );
    let current_not_revoked = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        0x1FED_F00D - 60,
        0x1FED_F00D + 60,
        2,
    );

    let expired_not_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&expired_not_revoked).unwrap(),
    );
    let current_not_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&current_not_revoked).unwrap(),
    );
    let crls = &[&expired_not_revoked, &current_not_revoked];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .with_expiration_policy(ExpirationPolicy::Enforce)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Ok(())
    );
}

#[test]
fn expired_crl_does_not_shadow_newer_revocation_when_ignoring_expiration() {
    let chain = CertChain::no_key_usages("expired_first_ignore");
    let expired_not_revoked = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        0x1FED_F00D - 120,
        0x1FED_F00D - 60,
        1,
    );
    let current_revoked = chain.int_a.generate_crl_with_updates_and_number(
        chain.ee_serial.clone(),
        None,
        0x1FED_F00D - 60,
        0x1FED_F00D + 60,
        2,
    );

    let expired_not_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&expired_not_revoked).unwrap(),
    );
    let current_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&current_revoked).unwrap(),
    );
    let crls = &[&expired_not_revoked, &current_revoked];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .with_expiration_policy(ExpirationPolicy::Ignore)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// Only a CRL signed by the path issuer can establish the leaf's status.
//
// Give two issuers the same subject and their leaves the same serial. Have one issuer revoke its
// leaf and swap which issuer signs the higher CRL number.
#[test]
fn same_scope_wrong_key_falls_back_to_issuer_signed_crl() {
    let a = CertChain::with_crl_key_usage("same_scope_wrong_key");
    let b = CertChain::with_crl_key_usage("same_scope_wrong_key");
    for (clean_number, revoked_number) in [(10, 11), (11, 10)] {
        let clean = a.int_a.generate_crl_with_updates_and_number(
            SerialNumber::from(0xFFFF),
            None,
            NOT_BEFORE_SECS + clean_number,
            NOT_AFTER_SECS,
            clean_number,
        );
        let revoked = b.int_a.generate_crl_with_updates_and_number(
            b.ee_serial.clone(),
            None,
            NOT_BEFORE_SECS + revoked_number,
            NOT_AFTER_SECS,
            revoked_number,
        );
        let crls = [&clean, &revoked];
        assert_crls(&a, crls, ExpirationPolicy::Enforce, Ok(()));
        assert_crls(
            &b,
            crls,
            ExpirationPolicy::Enforce,
            Err(webpki::Error::CertRevoked),
        );
        assert_crls(
            &a,
            [&revoked],
            ExpirationPolicy::Enforce,
            Err(webpki::Error::InvalidCrlSignatureForPublicKey),
        );
    }
}

// An expired CRL still establishes the issuer's CRL number.
//
// Pair an older clean CRL with an expired higher number that lists or omits the leaf. Check both
// expiration policies and what happens when two CRLs share the higher number.
#[test]
fn same_scope_authenticated_higher_number_is_expired() {
    let chain = CertChain::no_key_usages("same_scope_expired");
    let current = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        10,
    );
    let expired = |serial| {
        chain.int_a.generate_crl_with_updates_and_number(
            serial,
            None,
            NOT_BEFORE_SECS + 1,
            NOT_BEFORE_SECS + 2,
            1234,
        )
    };
    let expired_clean = expired(SerialNumber::from(0xFFFF));
    let expired_revoked = expired(chain.ee_serial.clone());
    let expiration_error = webpki::Error::CrlExpired {
        time: UnixTime::since_unix_epoch(Duration::from_secs(0x1FED_F00D)),
        next_update: UnixTime::since_unix_epoch(Duration::from_secs(NOT_BEFORE_SECS + 2)),
    };
    assert_crls(
        &chain,
        [&current, &expired_clean],
        ExpirationPolicy::Enforce,
        Err(expiration_error.clone()),
    );
    assert_crls(
        &chain,
        [&current, &expired_clean],
        ExpirationPolicy::Ignore,
        Ok(()),
    );

    // Both failures have the same CRL number. The expiration error outranks the signature error.
    let wrong_key = chain.int_a.generate_crl_bad_sig(chain.ee_serial.clone());
    assert_crls(
        &chain,
        [&wrong_key, &expired_clean],
        ExpirationPolicy::Enforce,
        Err(expiration_error),
    );

    // A usable CRL with the same number can still establish the status.
    let current_tie = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), None, None);
    assert_crls(
        &chain,
        [&current_tie, &expired_clean],
        ExpirationPolicy::Enforce,
        Ok(()),
    );
    for policy in [ExpirationPolicy::Ignore, ExpirationPolicy::Enforce] {
        for clean in [&current, &current_tie] {
            assert_crls(
                &chain,
                [clean, &expired_revoked],
                policy,
                Err(webpki::Error::CertRevoked),
            );
        }
    }
}

// An unreadable entry in a signed CRL prevents fallback to an older clean CRL.
//
// Sign a higher-numbered CRL with a revocation date before the Unix epoch. Owned construction and
// borrowed lookup must both report BadDerTime.
#[test]
fn same_scope_authenticated_higher_number_has_unusable_entries() {
    let chain = CertChain::no_key_usages("same_scope_bad_entry");
    let clean = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        10,
    );
    let mut newer = crl_params(chain.ee_serial.clone(), None, None);
    // webpki cannot represent an entry's revocation date before the Unix epoch.
    newer.revoked_certs[0].revocation_time = date_time_ymd(1969, 12, 31);
    let newer = newer.signed_by(&chain.int_a.issuer).unwrap();
    #[cfg(feature = "alloc")]
    assert_eq!(
        OwnedCertRevocationList::from_der(newer.der()).unwrap_err(),
        webpki::Error::BadDerTime
    );

    let borrowed =
        [&clean, newer.der()].map(|der| BorrowedCertRevocationList::from_der(der).unwrap().into());
    assert_parsed_crls(
        &chain,
        borrowed,
        ExpirationPolicy::Ignore,
        Err(webpki::Error::BadDerTime),
    );
}

// Within one scope, the highest authenticated CRL number determines revocation.
//
// Give clean and revoking CRLs the same update times. Vary their numbers, including a tie, and
// check that a higher number signed with the wrong key cannot override them.
#[test]
fn same_scope_newest_authenticated_crl_wins() {
    let chain = CertChain::no_key_usages("same_scope_usable");
    let crl = |serial, number| {
        chain.int_a.generate_crl_with_updates_and_number(
            serial,
            None,
            NOT_BEFORE_SECS,
            NOT_AFTER_SECS,
            number,
        )
    };
    let clean = crl(SerialNumber::from(0xFFFF), 11);
    assert_crls(&chain, [&clean, &clean], ExpirationPolicy::Enforce, Ok(()));
    for (number, expected) in [
        (10, Ok(())),
        (12, Err(webpki::Error::CertRevoked)),
        // The CA misissued two different complete CRLs with the same number and scope.
        (11, Err(webpki::Error::CertRevoked)),
    ] {
        let revoked = crl(chain.ee_serial.clone(), number);
        assert_crls(
            &chain,
            [&clean, &revoked],
            ExpirationPolicy::Enforce,
            expected,
        );
    }
    // After the highest number fails authentication, 12 still supersedes 11.
    let wrong_key = chain.int_a.generate_crl_bad_sig(chain.ee_serial.clone());
    let revoked = crl(chain.ee_serial.clone(), 12);
    assert_crls(
        &chain,
        [&clean, &wrong_key, &revoked],
        ExpirationPolicy::Enforce,
        Err(webpki::Error::CertRevoked),
    );
}

// A revocation in either applicable scope must reject the leaf.
//
// Pair a lower-numbered listing with a higher-numbered clean CRL. Swap which scope lists the leaf
// and vary the other scope's URI, mirrors, or certificate role restriction.
#[test]
fn distinct_scopes_revocation_in_either_scope_wins() {
    let second_uri = "http://example.com/second.crl";
    let chain = CertChain::with_cert_dps(
        "distinct_scopes",
        [MATCHING_URI, second_uri]
            .map(|uri| CrlDistributionPoint {
                uris: vec![uri.into()],
            })
            .into(),
    );
    let mut mirrors = matching_idp();
    mirrors
        .distribution_point
        .uris
        .push("http://mirror.example.com/valid.crl".into());
    let mut leaf_only = matching_idp();
    leaf_only.scope = Some(rcgen::CrlScope::UserCertsOnly);

    for other in [None, Some(idp(second_uri)), Some(mirrors), Some(leaf_only)] {
        for (clean_scope, revoked_scope) in [
            (other.clone(), Some(matching_idp())),
            (Some(matching_idp()), other),
        ] {
            let clean = chain.int_a.generate_crl_with_updates_and_number(
                SerialNumber::from(0xFFFF),
                clean_scope,
                NOT_BEFORE_SECS,
                NOT_AFTER_SECS,
                10,
            );
            let revoked = chain.int_a.generate_crl_with_updates_and_number(
                chain.ee_serial.clone(),
                revoked_scope,
                NOT_BEFORE_SECS,
                NOT_AFTER_SECS,
                1,
            );
            assert_crls(
                &chain,
                [&clean, &revoked],
                ExpirationPolicy::Enforce,
                Err(webpki::Error::CertRevoked),
            );
        }
    }
}

// A current clean partition cannot override an expired issuer-wide listing.
//
// Keep the partition fixed and vary whether the expired CRL lists the leaf. Check both expiration
// policies and both input orders.
#[test]
fn distinct_scopes_expired_issuer_wide_and_current_partition() {
    let chain = CertChain::with_crl_dps("expired_issuer_wide", vec![MATCHING_URI.into()]);
    let clean_partition =
        chain
            .int_a
            .generate_crl(SerialNumber::from(0xFFFF), Some(matching_idp()), None);
    for (serial, expected) in [
        (chain.ee_serial.clone(), Err(webpki::Error::CertRevoked)),
        (SerialNumber::from(0xFFFF), Ok(())),
    ] {
        let expired = chain
            .int_a
            .generate_crl(serial, None, Some(NOT_BEFORE_SECS + 1));
        for policy in [ExpirationPolicy::Enforce, ExpirationPolicy::Ignore] {
            assert_crls(
                &chain,
                [&expired, &clean_partition],
                policy,
                expected.clone(),
            );
        }
    }
}

// A usable scope can establish status when another scope fails.
//
// Pair a wrong-key CRL with a clean partition, then expire the partition. When both scopes fail,
// the expiration error should take precedence over the signature error.
#[test]
fn distinct_scopes_clean_or_most_specific_error() {
    let chain = CertChain::with_crl_dps("clean_or_error", vec![MATCHING_URI.into()]);
    let wrong_key = chain.int_a.generate_crl_bad_sig(chain.ee_serial.clone());
    let clean = chain
        .int_a
        .generate_crl(SerialNumber::from(0xFFFF), Some(matching_idp()), None);
    assert_crls(
        &chain,
        [&wrong_key, &clean],
        ExpirationPolicy::Enforce,
        Ok(()),
    );

    let expired = chain.int_a.generate_crl(
        SerialNumber::from(0xFFFF),
        Some(matching_idp()),
        Some(NOT_BEFORE_SECS + 1),
    );
    assert_crls(
        &chain,
        [&wrong_key, &expired],
        ExpirationPolicy::Enforce,
        Err(webpki::Error::CrlExpired {
            time: UnixTime::since_unix_epoch(Duration::from_secs(0x1FED_F00D)),
            next_update: UnixTime::since_unix_epoch(Duration::from_secs(NOT_BEFORE_SECS + 1)),
        }),
    );
}

fn assert_crls<const N: usize>(
    chain: &CertChain,
    crls: [&CertificateRevocationListDer<'_>; N],
    expiration: ExpirationPolicy,
    expected_under_deny: Result<(), webpki::Error>,
) {
    #[cfg(feature = "alloc")]
    {
        let owned = crls.map(|der| OwnedCertRevocationList::from_der(der).unwrap().into());
        assert_parsed_crls(chain, owned, expiration, expected_under_deny.clone());
    }
    let borrowed = crls.map(|der| BorrowedCertRevocationList::from_der(der).unwrap().into());
    assert_parsed_crls(chain, borrowed, expiration, expected_under_deny);
}

fn assert_parsed_crls<const N: usize>(
    chain: &CertChain,
    crls: [CertRevocationList<'_>; N],
    expiration: ExpirationPolicy,
    expected_under_deny: Result<(), webpki::Error>,
) {
    let mut reversed = crls.each_ref();
    reversed.reverse();
    for crls in [crls.each_ref(), reversed] {
        for policy in [UnknownStatusPolicy::Allow, UnknownStatusPolicy::Deny] {
            let expected = match (&expected_under_deny, policy) {
                (Err(webpki::Error::UnknownRevocationStatus), UnknownStatusPolicy::Allow) => Ok(()),
                _ => expected_under_deny.clone(),
            };
            let options = RevocationOptionsBuilder::new(&crls)
                .unwrap()
                .with_depth(RevocationCheckDepth::EndEntity)
                .with_status_policy(policy)
                .with_expiration_policy(expiration)
                .build();
            assert_eq!(
                check_cert(
                    chain.ee_cert.der(),
                    &chain.intermediates(),
                    chain.root.der(),
                    Some(options)
                ),
                expected,
                "{policy:?}, {expiration:?}"
            );
        }
    }
}

#[test]
fn crl_number_in_other_partition_does_not_shadow_revoked_partition() {
    let chain = CertChain::with_crl_dps("partitioned_crl_order", vec![MATCHING_URI.to_string()]);
    let other_partition_not_revoked = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        Some(idp(NON_MATCHING_URI)),
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        100,
    );
    let revoked_partition = chain.int_a.generate_crl_with_updates_and_number(
        chain.ee_serial.clone(),
        Some(idp(MATCHING_URI)),
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        1,
    );

    let other_partition_not_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&other_partition_not_revoked).unwrap(),
    );
    let revoked_partition = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&revoked_partition).unwrap(),
    );
    let crls = &[&other_partition_not_revoked, &revoked_partition];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

#[test]
fn crl_number_order_uses_integer_value_not_lexicographic_bytes() {
    let chain = CertChain::no_key_usages("crl_number_order");
    let crl_255_not_revoked = chain.int_a.generate_crl_with_updates_and_number(
        SerialNumber::from(0xFFFF),
        None,
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        0xFF,
    );
    let crl_256_revoked = chain.int_a.generate_crl_with_updates_and_number(
        chain.ee_serial.clone(),
        None,
        NOT_BEFORE_SECS,
        NOT_AFTER_SECS,
        0x0100,
    );

    let crl_255_not_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&crl_255_not_revoked).unwrap(),
    );
    let crl_256_revoked = CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&crl_256_revoked).unwrap(),
    );
    let crls = &[&crl_255_not_revoked, &crl_256_revoked];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// Cert has two normal DPs; first doesn't match IDP, second does.
// Proves the outer cert_dp loop continues to the next DP when URIs don't match.
#[test]
fn ee_revoked_multi_dp_second_matches() {
    let chain = CertChain::with_cert_dps(
        "multi_dp_chain",
        vec![
            CrlDistributionPoint {
                uris: vec![NON_MATCHING_URI.to_string()],
            },
            CrlDistributionPoint {
                uris: vec![MATCHING_URI.to_string()],
            },
        ],
    );

    assert_eq!(
        check_ee_revocation(
            &chain,
            &chain.ee_cert,
            chain.ee_serial.clone(),
            matching_idp()
        ),
        Err(webpki::Error::CertRevoked)
    );
}

// First DP has reasons (should be skipped), second is a valid match.
// Proves that a reason-partitioned DP is skipped via continue, not return false.
#[test]
fn ee_revoked_reasons_dp_then_valid_dp() {
    let chain = CertChain::no_key_usages("reasons_then_valid");
    let dp_der = build_crl_dps_extension(&[
        build_reasons_dp(NON_MATCHING_URI),
        build_uri_dp(MATCHING_URI),
    ]);
    let (ee_cert, ee_serial) = chain.generate_ee_with_custom_crl_dps(dp_der);

    assert_eq!(
        check_ee_revocation(&chain, &ee_cert, ee_serial, matching_idp()),
        Err(webpki::Error::CertRevoked)
    );
}

// First DP is indirect (cRLIssuer, should be skipped), second is a valid match.
// Proves that an indirect CRL DP is skipped via continue, not return false.
#[test]
fn ee_revoked_indirect_dp_then_valid_dp() {
    let chain = CertChain::no_key_usages("indirect_then_valid");
    let dp_der = build_crl_dps_extension(&[build_indirect_dp(), build_uri_dp(MATCHING_URI)]);
    let (ee_cert, ee_serial) = chain.generate_ee_with_custom_crl_dps(dp_der);

    assert_eq!(
        check_ee_revocation(&chain, &ee_cert, ee_serial, matching_idp()),
        Err(webpki::Error::CertRevoked)
    );
}

// First DP has a relative name (no fullName, should be skipped), second is a valid match.
// Proves that a DP without fullName is skipped via continue, not return false.
#[test]
fn ee_revoked_nofullname_dp_then_valid_dp() {
    let chain = CertChain::no_key_usages("nofullname_then_valid");
    let dp_der = build_crl_dps_extension(&[build_relative_name_dp(), build_uri_dp(MATCHING_URI)]);
    let (ee_cert, ee_serial) = chain.generate_ee_with_custom_crl_dps(dp_der);

    assert_eq!(
        check_ee_revocation(&chain, &ee_cert, ee_serial, matching_idp()),
        Err(webpki::Error::CertRevoked)
    );
}

// Cert has a present but empty CRL DPs extension. RFC 5280 requires at least one DP, and
// accepting it would skip processing an otherwise authoritative CRL.
#[test]
fn ee_empty_dps_rejected() {
    let chain = CertChain::no_key_usages("empty_dps");
    let (ee_cert, _) = chain.generate_ee_with_custom_crl_dps(build_crl_dps_extension(&[]));

    assert_eq!(
        webpki::EndEntityCert::try_from(ee_cert.der()).err(),
        Some(webpki::Error::MalformedExtensions)
    );
}

// A valid distribution point cannot hide a malformed point later in the certificate.
//
// Follow a valid URI point with an empty point or with empty or truncated names in fullName or
// cRLIssuer. Each certificate must fail to parse.
#[test]
fn ee_malformed_crl_distribution_points_rejected() {
    let chain = CertChain::no_key_usages("malformed_dps");
    let valid_dp = build_uri_dp("http://example.com/valid.crl");
    let mut truncated_names = der_tlv(Tag::Uri, b"http://example.com/other.crl");
    truncated_names.push(Tag::Uri as u8);

    let full_name = |names: &[u8]| {
        let name = der_tlv(Tag::ContextConstructed0, names);
        der_tlv(Tag::ContextConstructed0, &name)
    };
    for point in [
        vec![],
        full_name(&[]),
        full_name(&truncated_names),
        der_tlv(Tag::ContextConstructed2, &[]),
        der_tlv(Tag::ContextConstructed2, &truncated_names),
    ] {
        let dps = build_crl_dps_extension(&[valid_dp.clone(), der_tlv(Tag::Sequence, &point)]);
        let (ee, _) = chain.generate_ee_with_custom_crl_dps(dps);
        assert_eq!(
            webpki::EndEntityCert::try_from(ee.der()).err(),
            Some(webpki::Error::MalformedExtensions)
        );
    }
}

struct CertChain {
    root: CertifiedIssuer<'static, KeyPair>,
    int_b: Intermediate,
    int_a: Intermediate,
    ee_cert: Certificate,
    ee_serial: SerialNumber,
    ee_cert_topbit: Certificate,
    ee_topbit_serial: SerialNumber,
}

impl CertChain {
    fn no_key_usages(chain_name: &str) -> Self {
        Self::generate(chain_name, vec![], vec![])
    }

    fn no_crl_key_usage(chain_name: &str) -> Self {
        Self::generate(
            chain_name,
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
            ],
            vec![],
        )
    }

    fn with_crl_key_usage(chain_name: &str) -> Self {
        Self::generate(
            chain_name,
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
            ],
            vec![],
        )
    }

    fn with_crl_dps(chain_name: &str, crl_dp_uris: Vec<String>) -> Self {
        Self::generate(
            chain_name,
            vec![],
            vec![CrlDistributionPoint { uris: crl_dp_uris }],
        )
    }

    fn with_cert_dps(chain_name: &str, crl_dps: Vec<CrlDistributionPoint>) -> Self {
        Self::generate(chain_name, vec![], crl_dps)
    }

    fn generate(
        chain_name: &str,
        key_usage: Vec<KeyUsagePurpose>,
        crl_dps: Vec<CrlDistributionPoint>,
    ) -> Self {
        let root_key = KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap();
        let mut root_params = CertificateParams::new(vec![format!("ca.{chain_name}")]).unwrap();
        root_params
            .distinguished_name
            .push(DnType::OrganizationName, chain_name);
        root_params
            .distinguished_name
            .push(DnType::CommonName, "issuer.example.com");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = key_usage.clone();
        root_params.crl_distribution_points = crl_dps.clone();
        let root = CertifiedIssuer::self_signed(root_params, root_key).unwrap();

        let int_b = Intermediate::generate(
            &format!("int.b.{chain_name}"),
            &[
                0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E,
                0x2F, 0x30, 0x31, 0x32, 0x33, 0x34,
            ],
            key_usage.clone(),
            crl_dps.clone(),
            &root,
        );

        let int_a = Intermediate::generate(
            &format!("int.a.{chain_name}"),
            &[
                0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
                0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
            ],
            key_usage,
            crl_dps.clone(),
            &int_b.issuer,
        );

        let mut ee_params = CertificateParams::new(vec!["test.example.com".to_string()]).unwrap();
        ee_params
            .distinguished_name
            .push(DnType::OrganizationName, chain_name);
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "test.example.com");
        let ee_serial = SerialNumber::from_slice(&[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
        ]);
        ee_params.serial_number = Some(ee_serial.clone());
        ee_params.crl_distribution_points = crl_dps;
        let ee_cert = ee_params
            .signed_by(
                &KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap(),
                &int_a.issuer,
            )
            .unwrap();

        let mut ee_params_topbit = ee_params.clone();
        let ee_topbit_serial =
            SerialNumber::from_slice(&[0x80, 0xDE, 0xAD, 0xBE, 0xEF, 0xF0, 0x0D]);
        ee_params_topbit.serial_number = Some(ee_topbit_serial.clone());
        let ee_cert_topbit = ee_params_topbit
            .signed_by(
                &KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap(),
                &int_a.issuer,
            )
            .unwrap();

        Self {
            root,
            int_b,
            int_a,
            ee_cert,
            ee_serial,
            ee_cert_topbit,
            ee_topbit_serial,
        }
    }

    fn intermediates(&self) -> [&[u8]; 2] {
        [
            self.int_a.issuer.der().as_ref(),
            self.int_b.issuer.der().as_ref(),
        ]
    }

    fn generate_ee_with_custom_crl_dps(
        &self,
        custom_dp_der: Vec<u8>,
    ) -> (Certificate, SerialNumber) {
        let mut ee_params = CertificateParams::new(vec!["test.example.com".to_string()]).unwrap();
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "test.example.com");
        let serial = SerialNumber::from(0xDEAD_BEEF_u64);
        ee_params.serial_number = Some(serial.clone());
        ee_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS
                    .iter()
                    .unwrap()
                    .collect::<Vec<_>>(),
                custom_dp_der,
            ));
        let cert = ee_params
            .signed_by(
                &KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap(),
                &self.int_a.issuer,
            )
            .unwrap();
        (cert, serial)
    }
}

struct Intermediate {
    params: CertificateParams,
    serial: SerialNumber,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Intermediate {
    fn generate(
        name: &str,
        serial_bytes: &[u8],
        key_usage: Vec<KeyUsagePurpose>,
        crl_dps: Vec<CrlDistributionPoint>,
        parent: &CertifiedIssuer<'_, impl rcgen::SigningKey>,
    ) -> Self {
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::OrganizationName, name);
        params
            .distinguished_name
            .push(DnType::CommonName, "issuer.example.com");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = key_usage;
        let serial = SerialNumber::from_slice(serial_bytes);
        params.serial_number = Some(serial.clone());
        params.crl_distribution_points = crl_dps;

        let key = KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap();
        let issuer = CertifiedIssuer::signed_by(params.clone(), key, parent).unwrap();

        Self {
            params,
            serial,
            issuer,
        }
    }

    fn generate_crl_bad_sig(&self, serial: SerialNumber) -> CertificateRevocationListDer<'static> {
        let bad_key = KeyPair::generate_for(RCGEN_SIGNATURE_ALG).unwrap();
        let mut params_with_crl_sign = self.params.clone();
        if !params_with_crl_sign
            .key_usages
            .contains(&KeyUsagePurpose::CrlSign)
        {
            params_with_crl_sign
                .key_usages
                .push(KeyUsagePurpose::CrlSign);
        }

        let issuer = CertifiedIssuer::self_signed(params_with_crl_sign, bad_key).unwrap();
        crl_params(serial, None, None)
            .signed_by(&issuer)
            .unwrap()
            .into()
    }

    fn generate_crl(
        &self,
        serial: SerialNumber,
        issuing_dp: Option<CrlIssuingDistributionPoint>,
        not_after_secs: Option<u64>,
    ) -> CertificateRevocationListDer<'static> {
        crl_params(serial, issuing_dp, not_after_secs)
            .signed_by(&self.issuer)
            .unwrap()
            .into()
    }

    fn generate_crl_with_updates_and_number(
        &self,
        serial: SerialNumber,
        issuing_dp: Option<CrlIssuingDistributionPoint>,
        this_update_secs: u64,
        next_update_secs: u64,
        crl_number: u64,
    ) -> CertificateRevocationListDer<'static> {
        crl_params_with_updates_and_number(
            serial,
            issuing_dp,
            this_update_secs,
            next_update_secs,
            crl_number,
        )
        .signed_by(&self.issuer)
        .unwrap()
        .into()
    }

    fn generate_crl_with_crl_sign(
        &self,
        serial: SerialNumber,
    ) -> CertificateRevocationListDer<'static> {
        let signer = self.crl_signer();
        crl_params(serial, None, None)
            .signed_by(&signer)
            .unwrap()
            .into()
    }

    fn crl_signer(&self) -> Issuer<'_, &KeyPair> {
        let mut params = self.params.clone();
        if !params.key_usages.contains(&KeyUsagePurpose::CrlSign) {
            params.key_usages.push(KeyUsagePurpose::CrlSign);
        }
        Issuer::new(params, self.issuer.key())
    }
}

fn crl_params(
    serial_number: SerialNumber,
    issuing_distribution_point: Option<CrlIssuingDistributionPoint>,
    not_after_secs: Option<u64>,
) -> CertificateRevocationListParams {
    crl_params_with_updates_and_number(
        serial_number,
        issuing_distribution_point,
        NOT_BEFORE_SECS,
        not_after_secs.unwrap_or(NOT_AFTER_SECS),
        1234,
    )
}

fn crl_params_with_updates_and_number(
    serial_number: SerialNumber,
    issuing_distribution_point: Option<CrlIssuingDistributionPoint>,
    this_update_secs: u64,
    next_update_secs: u64,
    crl_number: u64,
) -> CertificateRevocationListParams {
    CertificateRevocationListParams {
        this_update: date_time_ymd(1970, 1, 1) + Duration::from_secs(this_update_secs),
        next_update: date_time_ymd(1970, 1, 1) + Duration::from_secs(next_update_secs),
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point,
        key_identifier_method: KeyIdMethod::Sha256,
        revoked_certs: vec![RevokedCertParams {
            serial_number,
            revocation_time: date_time_ymd(2024, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
    }
}

// A revoked EE cert must be rejected when the matching DP/IDP URI is not
// the first URI in either sequence. Exercises the iterator exhaustion bug
// in uri_name_in_common(): after checking the first IDP URI against all DP
// URIs, the DP iterator is exhausted and later IDP URIs are never compared
// against the DP names, causing the CRL to be treated as non-authoritative.
#[test]
fn ee_revoked_dp_idp_match_later_uri() {
    let cert_dp_uris = vec![
        "http://example.com/other.crl".to_string(),
        "http://example.com/valid.crl".to_string(),
    ];
    let chain = CertChain::with_crl_dps("dp_later_uri_chain", cert_dp_uris);

    let crl_idp_uris = vec![
        "http://example.com/another.crl".to_string(),
        "http://example.com/valid.crl".to_string(),
    ];
    let ee_crl = chain.int_a.generate_crl(
        chain.ee_serial.clone(),
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint { uris: crl_idp_uris },
            scope: None,
        }),
        None,
    );

    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];

    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .with_status_policy(UnknownStatusPolicy::Allow)
        .build();

    assert_eq!(
        check_cert(
            chain.ee_cert.der(),
            &chain.intermediates(),
            chain.root.der(),
            Some(revocation),
        ),
        Err(webpki::Error::CertRevoked)
    );
}

/// Helper to run a revocation check with a custom EE cert and CRL IDP.
fn check_ee_revocation(
    chain: &CertChain,
    ee_cert: &Certificate,
    revoked_serial: SerialNumber,
    idp: CrlIssuingDistributionPoint,
) -> Result<(), webpki::Error> {
    let ee_crl = chain.int_a.generate_crl(revoked_serial, Some(idp), None);
    let crls = &[&CertRevocationList::Borrowed(
        BorrowedCertRevocationList::from_der(&ee_crl).unwrap(),
    )];
    let revocation = RevocationOptionsBuilder::new(crls)
        .unwrap()
        .with_depth(RevocationCheckDepth::EndEntity)
        .build();
    check_cert(
        ee_cert.der(),
        &chain.intermediates(),
        chain.root.der(),
        Some(revocation),
    )
}

/// Build a DistributionPoint with a fullName containing a single URI general name.
fn build_uri_dp(uri: &str) -> Vec<u8> {
    // uniformResourceIdentifier [6] IMPLICIT IA5String
    let uri_name = der_tlv(Tag::Uri, uri.as_bytes());
    // fullName [0] IMPLICIT GeneralNames
    let mut full_name = Vec::new();
    write_der_tlv(Tag::ContextConstructed0, &uri_name, &mut full_name);
    // distributionPoint [0] CONSTRUCTED
    let mut dist_point = Vec::new();
    write_der_tlv(Tag::ContextConstructed0, &full_name, &mut dist_point);
    let mut result = Vec::new();
    write_der_tlv(Tag::Sequence, &dist_point, &mut result);
    result
}

/// Build a DistributionPoint with a fullName URI and a reasons bit flag.
fn build_reasons_dp(uri: &str) -> Vec<u8> {
    let uri_name = der_tlv(Tag::Uri, uri.as_bytes());
    let mut full_name = Vec::new();
    write_der_tlv(Tag::ContextConstructed0, &uri_name, &mut full_name);
    let mut dp_content = Vec::new();
    // distributionPoint [0] CONSTRUCTED
    write_der_tlv(Tag::ContextConstructed0, &full_name, &mut dp_content);
    // reasons [1] IMPLICIT BIT STRING: keyCompromise (bit 1)
    // BIT STRING content: unused_bits=6, value=0x40
    write_der_tlv(Tag::ContextPrimitive1, &[0x06, 0x40], &mut dp_content);
    let mut result = Vec::new();
    write_der_tlv(Tag::Sequence, &dp_content, &mut result);
    result
}

/// Build a DistributionPoint with only a cRLIssuer (indirect CRL, no distributionPoint name).
fn build_indirect_dp() -> Vec<u8> {
    let directory = build_directory_name("indirect.example.com");
    // cRLIssuer [2] IMPLICIT GeneralNames (replaces SEQUENCE tag)
    let crl_issuer = der_tlv(Tag::ContextConstructed2, &directory);
    der_tlv(Tag::Sequence, &crl_issuer)
}

/// Build a DistributionPoint with nameRelativeToCRLIssuer (no fullName).
fn build_relative_name_dp() -> Vec<u8> {
    // nameRelativeToCRLIssuer [1] IMPLICIT SET (replaces SET tag 0x31 with 0xA1)
    let relative_name = der_tlv(
        Tag::ContextConstructed1,
        &common_name_attribute("example.com"),
    );
    // distributionPoint [0] CONSTRUCTED
    let dist_point = der_tlv(Tag::ContextConstructed0, &relative_name);
    der_tlv(Tag::Sequence, &dist_point)
}

fn build_directory_name(common_name: &str) -> Vec<u8> {
    let rdn = der_tlv(Tag::Set, &common_name_attribute(common_name));
    let name = der_tlv(Tag::Sequence, &rdn);
    der_tlv(Tag::DirectoryName, &name)
}

fn common_name_attribute(value: &str) -> Vec<u8> {
    let mut attribute = der_tlv(Tag::ObjectId, oid_registry::OID_X509_COMMON_NAME.as_bytes());
    write_der_tlv(Tag::Utf8String, value.as_bytes(), &mut attribute);
    der_tlv(Tag::Sequence, &attribute)
}

/// Build a CRLDistributionPoints extension value (SEQUENCE OF DistributionPoint).
fn build_crl_dps_extension(dps: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for dp in dps {
        content.extend_from_slice(dp);
    }
    let mut result = Vec::new();
    write_der_tlv(Tag::Sequence, &content, &mut result);
    result
}

fn matching_idp() -> CrlIssuingDistributionPoint {
    idp(MATCHING_URI)
}

fn idp(uri: &str) -> CrlIssuingDistributionPoint {
    CrlIssuingDistributionPoint {
        distribution_point: CrlDistributionPoint {
            uris: vec![uri.to_string()],
        },
        scope: None,
    }
}

fn der_tlv(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_der_tlv(tag, value, &mut buf);
    buf
}

/// Encode a DER tag-length-value triple into `buf`.
fn write_der_tlv(tag: Tag, value: &[u8], buf: &mut Vec<u8>) {
    buf.push(tag as u8);
    let len = value.len();
    if len < 0x80 {
        buf.push(len as u8);
    } else if len < 0x100 {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    }
    buf.extend_from_slice(value);
}

#[repr(u8)]
enum Tag {
    ObjectId = 0x06,
    Utf8String = 0x0c,
    Sequence = 0x30,
    Set = 0x31,
    ContextPrimitive1 = 0x80 | 1,
    DnsName = 0x80 | 2,
    Uri = 0x80 | 6,
    ContextConstructed0 = 0x80 | 0x20,
    ContextConstructed1 = 0x80 | 0x20 | 1,
    ContextConstructed2 = 0x80 | 0x20 | 2,
    DirectoryName = 0x80 | 0x20 | 4,
}

static RCGEN_SIGNATURE_ALG: &SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;

const NOT_BEFORE_SECS: u64 = 0x1FED_F00D - 30;
const NOT_AFTER_SECS: u64 = 0x1FED_F00D + 30;

// CRL Distribution Point URIs for certificates (must have at least one URI matching VALID_CRL_DP_URIS)
const VALID_CERT_CRL_DP_URIS: &[&str] = &[
    "http://example.com/another.crl",
    "http://example.com/valid.crl",
];

// CRL Issuing Distribution Point URIs (must have at least one URI matching VALID_CERT_CRL_DP_URIS)
const VALID_CRL_DP_URIS: &[&str] = &[
    "http://example.com/yet.another.crl",
    "http://example.com/valid.crl",
];

const MATCHING_URI: &str = "http://example.com/valid.crl";
const NON_MATCHING_URI: &str = "http://example.com/other.crl";
