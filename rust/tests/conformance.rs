//! The generated types, the loader and the libraries a daemon would use, against `fixtures/` and `vectors/`.

use std::{convert::Infallible, fs, io::Read, path::PathBuf};

use alohomora_protocol::{
    backup_password_bits, canonical_backup_password, is_typable, load, ApprovalRequest, HostMessage, LoadError,
    PairingOffer, PhoneMessage, Registration, MAX_BACKUP_PASSWORD_BYTES, MAX_MESSAGE_BYTES, MIN_BACKUP_PASSWORD_BITS,
};
use flate2::{bufread::DeflateDecoder, write::DeflateEncoder, Compression};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use p256::{
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey, VerifyingKey,
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use prost::{Message, Name};
use prost_reflect::{DescriptorPool, DynamicMessage};
use rand_core::{TryCryptoRng, TryRng};
use rsa::{Oaep, PrivateKey, PublicKey};
use serde::{de::DeserializeOwned, Deserialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

// ---- Reading the files ----

#[derive(Deserialize, Clone, PartialEq, Debug)]
#[serde(try_from = "String")]
struct Hex(Vec<u8>);

impl TryFrom<String> for Hex {
    type Error = hex::FromHexError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        hex::decode(text).map(Hex)
    }
}

impl std::ops::Deref for Hex {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn vectors<T: DeserializeOwned>(name: &str) -> T {
    serde_json::from_slice(&fs::read(root().join("vectors").join(name)).unwrap()).unwrap()
}

#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Kind {
    Release,
    Decision,
    NewPassword,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyPair {
    private_pkcs8: Hex,
    public_spki: Hex,
    pin: Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fingerprint {
    rsa2048: KeyPair,
    rsa3072: KeyPair,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    host: KeyPair,
    transport: KeyPair,
    fingerprint: Fingerprint,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum KeyName {
    Rsa2048,
    Rsa3072,
}

impl Keys {
    fn fingerprint(&self, name: KeyName) -> &KeyPair {
        match name {
            KeyName::Rsa2048 => &self.fingerprint.rsa2048,
            KeyName::Rsa3072 => &self.fingerprint.rsa3072,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Approval {
    name: String,
    kind: Kind,
    fingerprint_key: KeyName,
    host_pin: Hex,
    device_id: Hex,
    request_bytes: Hex,
    compressed_request: Hex,
    request_hash: Hex,
    opened: Hex,
    oaep_seed: Hex,
    opens: Hex,
    signed_text: Hex,
    host_signature: Hex,
    returned: Hex,
    answer: Hex,
    answer_private_key: Hex,
    ephemeral_ikm: Hex,
    sealed_approval: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusedOpened {
    name: String,
    expected_kind: Kind,
    request_hash: Hex,
    opened: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusedOaep {
    name: String,
    fingerprint_key: KeyName,
    opens: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusedSignature {
    name: String,
    request_hash: Hex,
    opens: Hex,
    host_signature: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusedApproval {
    name: String,
    expected_kind: Kind,
    request_hash: Hex,
    answer_private_key: Hex,
    sealed_approval: Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    opened: Vec<RefusedOpened>,
    oaep: Vec<RefusedOaep>,
    signatures: Vec<RefusedSignature>,
    approvals: Vec<RefusedApproval>,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Reason {
    Malformed,
    UnknownField,
    Missing,
    Enum,
    Length,
    OverLimit,
    Duplicate,
    Empty,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedMessage {
    name: String,
    r#type: String,
    compressed: Hex,
    reason: Reason,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedFrame {
    message: Hex,
    frame: Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedFrame {
    name: String,
    frame: Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frames {
    accepted: Vec<AcceptedFrame>,
    refused: Vec<RefusedFrame>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pairing {
    offer: Hex,
    link: String,
    relay: String,
    host_pin: Hex,
    pairing_secret: Hex,
    proof_key: Hex,
    attestation_challenge: Hex,
    pair_token: Hex,
    phone_pin: Hex,
    host_nonce: Hex,
    commitment: Hex,
    registration: Hex,
    phone_nonce: Hex,
    proof: Hex,
    code: String,
}

// ---- What the schema describes in comments ----

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    Sha256::digest(parts.concat()).to_vec()
}

fn hkdf(ikm: &[u8], info: &[u8]) -> Vec<u8> {
    let mut output = vec![0; 32];
    Hkdf::<Sha256>::new(Some(b""), ikm).expand(info, &mut output).unwrap();
    output
}

fn first_byte(kind: Kind) -> u8 {
    match kind {
        Kind::Release => 1,
        Kind::Decision => 2,
        Kind::NewPassword => 3,
    }
}

/// The part of the plaintext after the first byte, if that byte and the length are right.
fn body(kind: Kind, plaintext: &[u8], length: usize) -> Option<&[u8]> {
    let (first, body) = plaintext.split_first()?;
    (*first == first_byte(kind) && body.len() == length).then_some(body)
}

/// What the phone returns of what its fingerprint key opened.
fn returned(kind: Kind, opened: &[u8], request_hash: &[u8]) -> Option<Vec<u8>> {
    match kind {
        Kind::Release | Kind::NewPassword => body(Kind::Release, opened, 60).map(<[u8]>::to_vec),
        Kind::Decision => body(kind, opened, 64)
            .and_then(|body| body.strip_suffix(request_hash))
            .map(<[u8]>::to_vec),
    }
}

fn oaep() -> Oaep<Sha256, Sha1> {
    Oaep::new_with_mgf_hash()
}

fn rsa_open(key: &KeyPair, sealed: &[u8]) -> Option<Vec<u8>> {
    PrivateKey::from_pkcs8_der(&key.private_pkcs8)
        .unwrap()
        .decrypt(oaep(), sealed)
        .ok()
}

fn approval_info(request_hash: &[u8]) -> Vec<u8> {
    [b"alohomora approval", request_hash].concat()
}

/// What the host takes from a sealed approval: the whole plaintext, if it is as it should be.
fn open_approval(kind: Kind, private: &[u8], request_hash: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (enc, ciphertext) = sealed.split_at_checked(32)?;
    let plaintext = hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &<X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(private).unwrap(),
        &<X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).ok()?,
        &approval_info(request_hash),
        ciphertext,
        b"",
    )
    .ok()?;
    let length = match kind {
        Kind::Release => 60,
        Kind::Decision => 32,
        Kind::NewPassword => 60 + 2 + MAX_BACKUP_PASSWORD_BYTES,
    };
    let answer = body(kind, &plaintext, length)?;
    if kind == Kind::NewPassword {
        password(&answer[60..])?;
    }
    Some(plaintext)
}

fn password(field: &[u8]) -> Option<&str> {
    let (length, rest) = field.split_first_chunk()?;
    let (password, filler) = rest.split_at_checked(u16::from_be_bytes(*length).into())?;
    let is_filler = filler.iter().all(|byte| *byte == 0);
    std::str::from_utf8(password).ok().filter(|_| is_filler)
}

fn signed_text(request_hash: &[u8], opens: &[u8]) -> Vec<u8> {
    [b"alohomora request signature", request_hash, &sha256(&[opens])].concat()
}

fn signature_is_valid(keys: &Keys, request_hash: &[u8], opens: &[u8], signature: &[u8]) -> bool {
    Signature::from_slice(signature).is_ok_and(|signature| {
        VerifyingKey::from_public_key_der(&keys.host.public_spki)
            .unwrap()
            .verify(&signed_text(request_hash, opens), &signature)
            .is_ok()
    })
}

fn inflate(compressed: &[u8]) -> Vec<u8> {
    let mut inflated = Vec::new();
    let mut decoder = DeflateDecoder::new(compressed);
    decoder.read_to_end(&mut inflated).unwrap();
    assert_eq!(decoder.total_in(), compressed.len() as u64, "data after the end");
    inflated
}

fn to_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    frame.extend(message);
    frame.resize(frame.len().next_multiple_of(1024), 0);
    frame
}

fn from_frame(frame: &[u8]) -> Option<&[u8]> {
    let (length, rest) = frame.split_first_chunk()?;
    let (message, filler) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
    (frame.len().is_multiple_of(1024) && filler.iter().all(|byte| *byte == 0)).then_some(message)
}

/// Gives the bytes it was made with instead of random ones, so that the output of an encryption can be compared.
struct FixedRng(Vec<u8>);

impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!("only bytes are asked for")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!("only bytes are asked for")
    }
    fn try_fill_bytes(&mut self, target: &mut [u8]) -> Result<(), Infallible> {
        assert_eq!(target.len(), self.0.len());
        target.copy_from_slice(&std::mem::take(&mut self.0));
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

// ---- Messages ----

fn load_named(type_name: &str, bytes: &[u8]) -> Result<Vec<u8>, LoadError> {
    fn reencoded<M: Message + Name + Default>(bytes: &[u8]) -> Result<Vec<u8>, LoadError> {
        load::<M>(bytes).map(|message| message.encode_to_vec())
    }
    match type_name {
        "ApprovalRequest" => reencoded::<ApprovalRequest>(bytes),
        "HostMessage" => reencoded::<HostMessage>(bytes),
        "PairingOffer" => reencoded::<PairingOffer>(bytes),
        "PhoneMessage" => reencoded::<PhoneMessage>(bytes),
        "Registration" => reencoded::<Registration>(bytes),
        other => panic!("no {other} is ever loaded"),
    }
}

#[test]
fn every_fixture_loads_and_encodes_to_the_same_bytes() {
    let pool = DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/descriptors.binpb")).as_slice());
    let pool = pool.unwrap();
    let mut count = 0;
    for directory in fs::read_dir(root().join("fixtures")).unwrap() {
        let directory = directory.unwrap();
        let type_name = directory.file_name().into_string().unwrap();
        for file in fs::read_dir(directory.path()).unwrap() {
            let path = file.unwrap().path();
            if path.extension().unwrap() == "json" {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            assert_eq!(load_named(&type_name, &bytes).unwrap(), bytes, "{}", path.display());

            let json = fs::read_to_string(path.with_extension("json")).unwrap();
            let descriptor = pool.get_message_by_name(&format!("alohomora.{type_name}")).unwrap();
            let from_json = DynamicMessage::deserialize(descriptor, &mut serde_json::Deserializer::from_str(&json));
            assert_eq!(from_json.unwrap().encode_to_vec(), bytes, "{}", path.display());
            count += 1;
        }
    }
    assert!(count > 0);
    println!("{count} fixtures");
}

#[test]
fn every_broken_rule_is_refused_for_its_reason() {
    let refused: Vec<RefusedMessage> = vectors("refused-messages.json");
    assert!(!refused.is_empty());
    for case in &refused {
        let error = load_named(&case.r#type, &inflate(&case.compressed)).expect_err(&case.name);
        let as_expected = matches!(
            (&case.reason, &error),
            (Reason::Malformed, LoadError::Malformed(_))
                | (Reason::UnknownField, LoadError::UnknownField { .. })
                | (Reason::Missing, LoadError::Missing(_))
                | (Reason::Enum, LoadError::Enum { .. })
                | (Reason::Length, LoadError::Length { .. })
                | (Reason::OverLimit, LoadError::OverLimit { .. })
                | (Reason::Duplicate, LoadError::Duplicate(_))
                | (Reason::Empty, LoadError::Empty(_))
        );
        assert!(as_expected, "{}: {error}", case.name);
    }
    println!("{} refused messages", refused.len());
}

#[test]
fn a_message_over_the_limit_is_refused() {
    let hello = |length| {
        let phone_hello = alohomora_protocol::PhoneHello {
            firebase_id: "x".repeat(length),
        };
        let body = Some(alohomora_protocol::phone_message::Body::PhoneHello(phone_hello));
        PhoneMessage { body }.encode_to_vec()
    };
    let overhead = hello(MAX_MESSAGE_BYTES).len() - MAX_MESSAGE_BYTES;
    let largest = hello(MAX_MESSAGE_BYTES - overhead);
    assert_eq!(largest.len(), MAX_MESSAGE_BYTES);
    load::<PhoneMessage>(&largest).unwrap();
    let error = load::<PhoneMessage>(&hello(MAX_MESSAGE_BYTES - overhead + 1)).unwrap_err();
    assert_eq!(error, LoadError::TooLarge(MAX_MESSAGE_BYTES + 1));
}

// ---- One approval ----

#[test]
fn every_step_of_every_approval_matches() {
    let keys: Keys = vectors("keys.json");
    let approvals: Vec<Approval> = vectors("approvals.json");
    assert!(!approvals.is_empty());
    for case in &approvals {
        let name = &case.name;
        let key = keys.fingerprint(case.fingerprint_key);
        assert_eq!(case.device_id, key.pin, "{name}");
        assert_eq!(case.host_pin, keys.host.pin, "{name}");

        assert_eq!(inflate(&case.compressed_request), case.request_bytes.0, "{name}");
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, &case.request_bytes).unwrap();
        assert_eq!(inflate(&encoder.finish().unwrap()), case.request_bytes.0, "{name}");

        let hash = sha256(&[
            b"alohomora request",
            &case.host_pin,
            &case.device_id,
            &case.request_bytes,
        ]);
        assert_eq!(hash, case.request_hash.0, "{name}");

        // The fingerprint key's ciphertext, made by the host and opened by the phone.
        let public = PublicKey::from_public_key_der(&key.public_spki).unwrap();
        let sealed = public.encrypt(&mut FixedRng(case.oaep_seed.0.clone()), oaep(), &case.opened);
        assert_eq!(sealed.unwrap(), case.opens.0, "{name}");
        let opened = rsa_open(key, &case.opens).unwrap();
        assert_eq!(opened, case.opened.0, "{name}");
        assert_eq!(returned(case.kind, &opened, &hash).unwrap(), case.returned.0, "{name}");

        let text = signed_text(&hash, &case.opens);
        assert_eq!(text, case.signed_text.0, "{name}");
        let host = SigningKey::from_pkcs8_der(&keys.host.private_pkcs8).unwrap();
        let signature: Signature = host.sign(&text);
        assert_eq!(signature.to_bytes().as_slice(), &*case.host_signature, "{name}");
        assert!(
            signature_is_valid(&keys, &hash, &case.opens, &case.host_signature),
            "{name}"
        );

        // The answer, sealed by the phone and opened by the host.
        let private = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&case.answer_private_key).unwrap();
        let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &X25519HkdfSha256::sk_to_pk(&private),
            &approval_info(&hash),
            &case.answer,
            b"",
            &mut FixedRng(case.ephemeral_ikm.0.clone()),
        )
        .unwrap();
        assert_eq!(
            [enc.to_bytes().to_vec(), ciphertext].concat(),
            case.sealed_approval.0,
            "{name}"
        );
        let answer = open_approval(case.kind, &case.answer_private_key, &hash, &case.sealed_approval);
        assert_eq!(answer.unwrap(), case.answer.0, "{name}");
        assert!(case.answer[1..].starts_with(&case.returned), "{name}");

        let request: ApprovalRequest = load(&case.request_bytes).unwrap();
        assert_eq!(
            request.answer_key,
            X25519HkdfSha256::sk_to_pk(&private).to_bytes().to_vec()
        );
    }
    println!("{} approvals", approvals.len());
}

#[test]
fn what_must_be_refused_is_refused() {
    let keys: Keys = vectors("keys.json");
    let refused: Refused = vectors("refused.json");
    for case in &refused.opened {
        assert_eq!(
            returned(case.expected_kind, &case.opened, &case.request_hash),
            None,
            "{}",
            case.name
        );
    }
    for case in &refused.oaep {
        assert_eq!(
            rsa_open(keys.fingerprint(case.fingerprint_key), &case.opens),
            None,
            "{}",
            case.name
        );
    }
    for case in &refused.signatures {
        let valid = signature_is_valid(&keys, &case.request_hash, &case.opens, &case.host_signature);
        assert!(!valid, "{}", case.name);
    }
    for case in &refused.approvals {
        let opened = open_approval(
            case.expected_kind,
            &case.answer_private_key,
            &case.request_hash,
            &case.sealed_approval,
        );
        assert_eq!(opened, None, "{}", case.name);
    }
    let counts = [
        refused.opened.len(),
        refused.oaep.len(),
        refused.signatures.len(),
        refused.approvals.len(),
    ];
    assert!(counts.iter().all(|count| *count > 0));
    println!("{counts:?} refused plaintexts, OAEP settings, signatures and approvals");
}

// ---- The backup password ----

#[test]
fn backup_passwords_are_read_and_judged_alike() {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Password {
        typed: String,
        canonical: String,
        #[serde(rename = "isTypable")]
        is_typable: bool,
        bits: u32,
    }
    let cases: Vec<Password> = vectors("backup-password.json");
    assert!(cases.iter().any(|case| case.bits >= MIN_BACKUP_PASSWORD_BITS));
    for case in &cases {
        let Password {
            typed, canonical, bits, ..
        } = case;
        assert_eq!(*canonical_backup_password(typed), *canonical);
        assert_eq!(*canonical_backup_password(canonical), *canonical);
        assert_eq!(is_typable(typed), case.is_typable, "{typed:?}");
        // It never moved, which would have left a copy.
        assert!(canonical.len() <= 4 * typed.len());
        assert_eq!(backup_password_bits(typed), *bits, "{typed:?}");
    }
    println!("{} passwords", cases.len());
}

// ---- Frames and pairing ----

#[test]
fn frames_match() {
    let frames: Frames = vectors("frames.json");
    for case in &frames.accepted {
        assert_eq!(to_frame(&case.message), case.frame.0);
        assert_eq!(from_frame(&case.frame), Some(&*case.message));
    }
    for case in &frames.refused {
        assert_eq!(from_frame(&case.frame), None, "{}", case.name);
    }
}

#[test]
fn pairing_matches() {
    let keys: Keys = vectors("keys.json");
    let case: Pairing = vectors("pairing.json");
    assert_eq!(case.host_pin, keys.host.pin);
    assert_eq!(case.phone_pin, keys.transport.pin);

    // The link itself needs base64url, which is left to the app and the Kotlin test.
    assert!(case.link.starts_with("https://link.example.com/pair#"));
    let offer: PairingOffer = load(&case.offer).unwrap();
    assert_eq!(offer.relay, case.relay);
    assert_eq!(offer.host_pin, case.host_pin.0);
    assert_eq!(offer.pairing_secret, case.pairing_secret.0);

    let derive = |info: &[u8]| hkdf(&case.pairing_secret, info);
    assert_eq!(derive(b"alohomora pairing proof key"), case.proof_key.0);
    assert_eq!(derive(b"alohomora pairing attestation"), case.attestation_challenge.0);
    assert_eq!(derive(b"alohomora pairing relay token")[..16], case.pair_token.0);
    assert_eq!(sha256(&[b"alohomora pair commit", &case.host_nonce]), case.commitment.0);

    load::<Registration>(&case.registration).unwrap();
    let registration_hash = sha256(&[&case.registration]);
    let mut proof = Hmac::<Sha256>::new_from_slice(&case.proof_key).unwrap();
    let proof_parts: [&[u8]; 6] = [
        b"alohomora pair proof",
        &case.host_pin,
        &case.phone_pin,
        &case.commitment,
        &case.phone_nonce,
        &registration_hash,
    ];
    proof.update(&proof_parts.concat());
    assert_eq!(proof.finalize().into_bytes().to_vec(), case.proof.0);

    let code_hash = sha256(&[
        b"alohomora pair code",
        &case.host_pin,
        &case.phone_pin,
        &registration_hash,
        &case.host_nonce,
        &case.phone_nonce,
    ]);
    let code = u64::from_be_bytes(code_hash[..8].try_into().unwrap()) % 1_000_000;
    assert_eq!(format!("{code:06}"), case.code);
}
