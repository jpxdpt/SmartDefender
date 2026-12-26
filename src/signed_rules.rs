//! Optional integrity and authenticity verification of the exact rule-file bytes.
//! Trusted public keys are provisioned separately from rule bundles.
use ed25519_dalek::{Signature, VerifyingKey};

pub const SIGNING_CONTEXT: &[u8] = b"defender-rules-v1\0";

pub fn signature_message(bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_CONTEXT.len() + bytes.len());
    message.extend_from_slice(SIGNING_CONTEXT);
    message.extend_from_slice(bytes);
    message
}

pub(crate) fn decode_hex<const N: usize>(value: &[u8]) -> Result<[u8; N], String> {
    let value = std::str::from_utf8(value)
        .map_err(|_| "chave/assinatura inválida")?
        .trim()
        .as_bytes();
    if value.len() != N * 2 || !value.iter().all(u8::is_ascii_hexdigit) {
        return Err("chave/assinatura tem tamanho ou formato hexadecimal inválido".into());
    }
    let mut decoded = [0; N];
    for (index, pair) in value.as_chunks::<2>().0.iter().enumerate() {
        let digit = |b| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => unreachable!("hex already validated"),
        };
        decoded[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Ok(decoded)
}

pub fn verify_rule_bytes(
    bytes: &[u8],
    public_key_hex: &[u8],
    signature_hex: &[u8],
) -> Result<(), String> {
    let key = VerifyingKey::from_bytes(&decode_hex::<32>(public_key_hex)?)
        .map_err(|_| "chave de verificação Ed25519 inválida")?;
    let signature = Signature::from_bytes(&decode_hex::<64>(signature_hex)?);
    key.verify_strict(&signature_message(bytes), &signature)
        .map_err(|_| "assinatura de regras inválida; carregamento recusado".into())
}
