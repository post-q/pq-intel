use pq_core::x509::{cert_key_name, curve_from_oid, pubkey_alg_from_oid, sig_alg_from_der};

use crate::model::CertEvidence;

use crate::providers::match_vendor;

use x509_parser::oid_registry::OID_X509_COMMON_NAME;

/// ASN1 timestamp seconds → UTC datetime; epoch 0 fallback for
/// unrepresentable years (x509 years can exceed chrono bounds in theory).
fn utc(ts: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(ts, 0).unwrap_or(chrono::DateTime::UNIX_EPOCH)
}

/// First common-name attribute, decoded through the DirectoryString
/// handling of `iter_attributes` — `iter_common_name().attr_value()`
/// accepts only UTF8String and silently drops PrintableString CAs
/// (DigiCert, Sectigo chains).
fn common_name(name: &x509_parser::x509::X509Name) -> Option<String> {
    name.iter_attributes()
        .find(|attr| attr.attr_type() == &OID_X509_COMMON_NAME)
        .and_then(|attr| attr.as_str().ok())
        .map(String::from)
}

/// Vendor match plus the observed name (subject CN, then issuer CN, then
/// SANs; when nothing matches, the first available name is the observation).
/// Every observed name is kept for edge-namespace role checks.
pub(crate) fn parse_cert_evidence(cert_der: &[u8]) -> Option<CertEvidence> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;

    let subject_cn = common_name(cert.subject());
    let issuer_cn = common_name(cert.issuer());

    // Subject organization attribute (OID 2.5.4.10).
    let org = cert
        .subject()
        .iter_attributes()
        .find(|attr| attr.attr_type() == &x509_parser::oid_registry::OID_X509_ORGANIZATION_NAME)
        .and_then(|attr| attr.as_str().ok())
        .map(String::from);

    let mut names: Vec<String> = Vec::new();
    for name in [&subject_cn, &issuer_cn].into_iter().flatten() {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    for ext in cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for gn in &san.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(s) = gn
                    && !names.contains(&s.to_string())
                {
                    names.push(s.to_string());
                }
            }
        }
    }

    let vendor = names.iter().find_map(|name| match_vendor(name));
    let name = names.first().cloned()?;

    // Canonical public-key name: RSA bits from the modulus, EC bits from
    // the point or the curve OID, Ed25519 by type alone.
    let pubkey_alg = pubkey_alg_from_oid(&cert.subject_pki.algorithm.algorithm);
    let pubkey_curve = cert
        .subject_pki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .and_then(|o| curve_from_oid(&o));
    let key_size = match cert.subject_pki.parsed() {
        Ok(pk) if pk.key_size() > 0 => Some(pk.key_size() as i64),
        _ => None,
    };
    let key_name = cert_key_name(Some(&pubkey_alg), key_size, pubkey_curve);
    let curve = pubkey_curve
        .map(|c| match c {
            "P256" => "P-256",
            "P384" => "P-384",
            "P521" => "P-521",
            other => other,
        })
        .map(String::from);

    Some(CertEvidence {
        name,
        vendor,
        names,
        issuer_cn,
        org,
        sig_alg: sig_alg_from_der(cert_der)
            .unwrap_or_else(|| cert.signature_algorithm.algorithm.to_string()),
        key_name,
        curve,
        not_before: utc(cert.validity().not_before.timestamp()),
        not_after: utc(cert.validity().not_after.timestamp()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-built fixture: self-signed cert whose CN is PrintableString
    /// (Tag 19), the encoding DigiCert/Sectigo chains use — the case
    /// `iter_common_name().attr_value().as_str()` silently drops.
    /// Self-signed RSA-2048 cert whose CN is PrintableString (Tag 19), the encoding DigiCert/Sectigo chains use — the case `iter_common_name().attr_value().as_str()` silently drops.
    const RSA_PRINTABLE_CN_CERT_HEX: &str = "3082030e308201f6a0030201020214026afc92a9ce9f24a78863091b5163ced422ebe2300d06092a864886f70d01010b05003041310b300906035504\
061302555331163014060355040a0c0d44696769436572742054657374311a30180603550403131154657374205072696e7461626c65204341301e17\
0d3236303130313030303030305a170d3237303130313030303030305a3041310b300906035504061302555331163014060355040a0c0d4469676943\
6572742054657374311a30180603550403131154657374205072696e7461626c6520434130820122300d06092a864886f70d01010105000382010f00\
3082010a0282010100ad9123e15dc34761b195530867a8c65b9b7c60985f66c30d4094d4556d35e31cef736ee03847afd854fc5fa8e0747d22738ec8\
9fa4b12bdc71ef0bf8869499de29f358fb47f68217e5fe84e4887962876fc326b935a001ab0a1a466c74cb07e823841740298bb0314eacb8e0d3b503\
57dc2b79efe801f4f205b344c0be88553ffff26b64954249f62113c696790495d9fdc75a5b55d8351ac4ea6466d75e10ef3918be06d188c992c198b5\
797ac64f1ad7d64fb8a2cff1da7941fa6cb8f33ce273bad48076bc56dfc613a4aac633dfec571834b45e21b51542b7930371324504013072c2ba0bd1\
f8545b9f3835eca3a3be944e77366bdc1f188b9da49fac83ff0203010001300d06092a864886f70d01010b050003820101000d4b534c2ad4b2bc41f0\
9ff56aec854cea32be3d0baff5330e0a34f1f566acbb07332097b20c41d4796bbcbbe04b07a22a400b7d1ec520a7c8fdaa86fb38e6723731736ba722\
c65376ffb73e32a82d852339614563c170bb828f4591c8c2fb0ff41f8f86176ace867cb2ac641dce05d1557bc2ae6e8beb6e974bb706312e60a9350a\
8ab730e9eaccb9ffd203288e480ab8e43aa9be952640184cfacdb32f1cc12435cd42b93e41ef478714d2b4f57e859c7ea09e7050121b758f609dcffe\
ede7149f0f259f2f57cbab72958a88579b11c95869bd5801fe2ce64f6423f2169ced83ad663dd1ff91c095125f140f2d4e8587b908c13e6d05103128\
44679bdac5cb";

    /// Self-signed EC P-256 cert (CN as UTF8String) for the `EC-256` key-name path.
    const EC_P256_CERT_HEX: &str = "308201423081eaa003020102021447803a1e8431c93d3e6f2f4364256611c1bb9865300a06082a8648ce3d0403023022310b30090603550406130255\
533113301106035504030c0a54657374204543204341301e170d3236303130313030303030305a170d3237303130313030303030305a3022310b3009\
0603550406130255533113301106035504030c0a546573742045432043413059301306072a8648ce3d020106082a8648ce3d0301070342000414840a\
0e8f8fc815dd89175d9eb11d274e6a8adf5c3c9933787a6ef207e991f0241455225d5df23cf0537ad7210d26e82deb5dd3a3406a1a39df6ec441b27c\
b7300a06082a8648ce3d040302034700304402200e819fb57151e3158a1aebe336104712a2bff60d5c10ec2771df688890a562c40220330a0da21536\
0c52dfddbf7e1d7e06951a476cdd579a887d6f48fda5b03bb4bb";

    fn der_from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn common_name_decodes_printable_string() {
        let der = der_from_hex(RSA_PRINTABLE_CN_CERT_HEX);
        let cert = parse_cert_evidence(&der).unwrap();
        assert_eq!(cert.name, "Test Printable CA");
        assert_eq!(cert.issuer_cn.as_deref(), Some("Test Printable CA"));
    }

    #[test]
    fn cert_facts_parse_from_der() {
        let der = der_from_hex(RSA_PRINTABLE_CN_CERT_HEX);
        let cert = parse_cert_evidence(&der).unwrap();
        assert_eq!(cert.sig_alg, "sha256WithRSAEncryption");
        assert_eq!(cert.key_name.as_deref(), Some("RSA-2048"));
        assert_eq!(cert.not_before.to_rfc3339(), "2026-01-01T00:00:00+00:00");
        assert_eq!(cert.not_after.to_rfc3339(), "2027-01-01T00:00:00+00:00");
    }

    #[test]
    fn ec_p256_key_name_from_der() {
        let der = der_from_hex(EC_P256_CERT_HEX);
        let cert = parse_cert_evidence(&der).unwrap();
        assert_eq!(cert.sig_alg, "ecdsa-with-SHA256");
        assert_eq!(cert.key_name.as_deref(), Some("EC-256"));
        assert_eq!(cert.not_after.to_rfc3339(), "2027-01-01T00:00:00+00:00");
    }
}
