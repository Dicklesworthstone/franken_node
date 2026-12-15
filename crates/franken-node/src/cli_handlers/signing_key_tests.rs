//! Unit tests for signing key, verifying key, and signature blob parsing
//! extracted from `crates/franken-node/src/main.rs`.

#[cfg(test)]
use crate::{
    decode_signature_blob, parse_signing_key_from_blob, parse_verifying_key_from_blob, supply_chain,
};

#[cfg(test)]
mod signing_key_parsing_tests {
    use super::*;
    use base64::Engine;

    fn key_id_for(signing_key: &ed25519_dalek::SigningKey) -> String {
        supply_chain::artifact_signing::KeyId::from_verifying_key(&signing_key.verifying_key())
            .to_string()
    }

    fn key_id_from_bytes(bytes: &[u8; 32]) -> String {
        key_id_for(&ed25519_dalek::SigningKey::from_bytes(bytes))
    }

    #[test]
    fn parse_signing_key_accepts_raw_bytes() {
        let bytes = [42_u8; 32];
        let parsed = parse_signing_key_from_blob(&bytes).expect("parsed raw bytes");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_raw_keypair_bytes() {
        let seed = [44_u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key().to_bytes();
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&verifying_key);
        let parsed = parse_signing_key_from_blob(&bytes).expect("parsed keypair bytes");
        assert_eq!(key_id_for(&parsed), key_id_for(&signing_key));
    }

    #[test]
    fn parse_signing_key_rejects_mismatched_keypair_bytes() {
        let seed = [45_u8; 32];
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&[9_u8; 32]);
        assert!(parse_signing_key_from_blob(&bytes).is_none());
    }

    #[test]
    fn parse_signing_key_accepts_hex_with_prefix_and_underscores() {
        let bytes = [7_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("_");
        let candidate = format!("0x{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_with_whitespace() {
        let bytes = [61_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let split = hex.len() / 2;
        let candidate = format!("0x{} \n{}", &hex[..split], &hex[split..]);
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_with_colons() {
        let bytes = [90_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let candidate = format!("ed25519:{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_with_hyphens() {
        let bytes = [91_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("-");
        let candidate = format!("ed25519:{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_keypair_bytes() {
        let seed = [92_u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key().to_bytes();
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&verifying_key);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let parsed = parse_signing_key_from_blob(hex.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_for(&signing_key));
    }

    #[test]
    fn parse_signing_key_accepts_base64_urlsafe_no_pad() {
        let bytes = [19_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let parsed = parse_signing_key_from_blob(encoded.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_no_pad() {
        let bytes = [20_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes);
        let parsed = parse_signing_key_from_blob(encoded.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_with_whitespace() {
        let bytes = [33_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let split = encoded.len() / 2;
        let candidate = format!("{} \n{}", &encoded[..split], &encoded[split..]);
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_keypair_bytes() {
        let seed = [93_u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key().to_bytes();
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&verifying_key);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let parsed = parse_signing_key_from_blob(encoded.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_for(&signing_key));
    }

    #[test]
    fn parse_signing_key_accepts_base64_prefix() {
        let bytes = [71_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("base64:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_prefix() {
        let bytes = [72_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("b64:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64url_prefix() {
        let bytes = [73_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }
    #[test]
    fn parse_signing_key_accepts_base64url_no_pad_prefix() {
        let bytes = [78_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url-no-pad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64url_padded_prefix() {
        let bytes = [79_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-padded:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_dash_url_padded_prefix() {
        let bytes = [85_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-padded:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_dash_url_padded_prefix() {
        let bytes = [86_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-padded:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64url_pad_prefix() {
        let bytes = [81_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-pad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64url_pad_prefix() {
        let bytes = [80_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64urlpad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64url_dash_pad_prefix() {
        let bytes = [82_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64url-pad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_dash_url_pad_prefix() {
        let bytes = [83_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-pad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_dash_url_pad_prefix() {
        let bytes = [84_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-pad:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64url_prefix() {
        let bytes = [74_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64url:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_dash_url_prefix() {
        let bytes = [77_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64-url:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_underscore_url_prefix() {
        let bytes = [76_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64_url:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_underscore_url_prefix() {
        let bytes = [78_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64_url:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_dash_url_prefix_chain() {
        let bytes = [79_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64-url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_dash_url_padded_prefix_chain() {
        let bytes = [87_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-padded:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_dash_url_padded_prefix_chain() {
        let bytes = [88_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-padded:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_underscore_url_prefix_chain() {
        let bytes = [80_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64_url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_dash_url_prefix_chain() {
        let bytes = [81_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64-url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64url_prefix_chain() {
        let bytes = [83_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64url_prefix_chain() {
        let bytes = [84_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_b64_underscore_url_prefix_chain() {
        let bytes = [82_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64_url:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_prefix() {
        let bytes = [75_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let candidate = format!("hex:{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_base64_ed25519_prefix_chain() {
        let bytes = [76_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("base64:ed25519:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_ed25519_base64_prefix_chain() {
        let bytes = [78_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("ed25519:base64:{encoded}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_hex_ed25519_prefix_chain() {
        let bytes = [77_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let candidate = format!("hex:ed25519:{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_ed25519_hex_prefix_chain() {
        let bytes = [79_u8; 32];
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let candidate = format!("ed25519:hex:{hex}");
        let parsed = parse_signing_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_wrapped_key() {
        let bytes = [88_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"signing_key":"ED25519:{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_kebabcase_key() {
        let bytes = [43_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"signing-key":"ed25519:{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_string_key() {
        let bytes = [144_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#""ed25519:{encoded}""#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json string");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_array_key() {
        let bytes = [203_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"["", "ed25519:{encoded}"]"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_camelcase_key() {
        let bytes = [11_u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"secretKey":"ed25519:{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_nested_hex_key() {
        let bytes = [210_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"signingKey":{{"hex":"{encoded}"}}}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_array_object_key() {
        let bytes = [211_u8; 32];
        let payload = format!(
            r#"[{{"signingKey":[{}]}}]"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_hex_encoding() {
        let bytes = [212_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_array_hex() {
        let bytes = [222_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":["{encoded}"]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_array_object_hex() {
        let bytes = [223_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64url_encoding() {
        let bytes = [213_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-no-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64url_padded_encoding() {
        let bytes = [215_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_underscore_url_padded_encoding() {
        let bytes = [230_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64_url_padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_underscore_url_padded_encoding() {
        let bytes = [231_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64_url_padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_dash_url_padded_encoding() {
        let bytes = [226_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_dash_url_padded_encoding() {
        let bytes = [227_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64url_pad_encoding() {
        let bytes = [219_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64url_pad_encoding() {
        let bytes = [220_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_dash_url_pad_encoding() {
        let bytes = [221_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_dash_url_pad_encoding() {
        let bytes = [222_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64url_padded_format() {
        let bytes = [216_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_dash_url_padded_format() {
        let bytes = [228_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_dash_url_padded_format() {
        let bytes = [229_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_underscore_url_padded_format() {
        let bytes = [234_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_underscore_url_padded_format() {
        let bytes = [235_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_padded"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }
    #[test]
    fn parse_signing_key_accepts_json_value_base64_underscore_url_pad_format() {
        let bytes = [232_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_underscore_url_pad_format() {
        let bytes = [233_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }
    #[test]
    fn parse_signing_key_accepts_json_value_b64urlpad_format() {
        let bytes = [217_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64urlpad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64url_pad_format() {
        let bytes = [218_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64url_pad_format() {
        let bytes = [223_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_base64_dash_url_pad_format() {
        let bytes = [224_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_value_b64_dash_url_pad_format() {
        let bytes = [225_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-pad"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_data_hex_encoding() {
        let bytes = [214_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_data_array_hex() {
        let bytes = [219_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":["{encoded}"]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_data_array_object_hex() {
        let bytes = [220_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_data_byte_array() {
        let bytes = [217_u8; 32];
        let payload = format!(
            r#"{{"data":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_payload_hex_encoding() {
        let bytes = [215_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_payload_array_hex() {
        let bytes = [218_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":["{encoded}"]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_payload_array_object_hex() {
        let bytes = [221_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64url_field() {
        let bytes = [224_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64url_camel_field() {
        let bytes = [225_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64Url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64url_camel_lower_field() {
        let bytes = [233_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_b64url_camel_field() {
        let bytes = [226_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64Url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_b64url_camel_lower_field() {
        let bytes = [234_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64url_upper_field() {
        let bytes = [231_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64URL":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_b64url_upper_field() {
        let bytes = [232_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64URL":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64_url_field() {
        let bytes = [227_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64_url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_b64_url_field() {
        let bytes = [228_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64_url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_base64_dash_url_field() {
        let bytes = [229_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64-url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_b64_dash_url_field() {
        let bytes = [230_u8; 32];
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64-url":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_seed_hex() {
        let bytes = [216_u8; 32];
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"seed":"{encoded}"}}"#);
        let parsed = parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_byte_array() {
        let bytes = [204_u8; 32];
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_byte_array_string_values() {
        let bytes = [226_u8; 32];
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_byte_array_hex_string_values() {
        let mut bytes = [238_u8; 32];
        bytes[0] = 0x3b;
        bytes[2] = 0x27;
        bytes[8] = 0x62;
        bytes[15] = 0x73;
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_accepts_json_byte_array_hex_prefixed_string_values() {
        let bytes = [238_u8; 32];
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""0x{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_signing_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(key_id_for(&parsed), key_id_from_bytes(&bytes));
    }

    #[test]
    fn parse_signing_key_rejects_invalid_material() {
        assert!(parse_signing_key_from_blob(b"not-a-key").is_none());
    }
}

#[cfg(test)]
mod verifying_key_parsing_tests {
    use super::*;
    use base64::Engine;

    fn verifying_key_bytes(seed: [u8; 32]) -> [u8; 32] {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        signing_key.verifying_key().to_bytes()
    }

    fn seed_with_hex_letters() -> [u8; 32] {
        for value in 0_u8..=255 {
            let candidate = [value; 32];
            let bytes = verifying_key_bytes(candidate);
            let has_hex_letters = bytes
                .iter()
                .any(|byte| (byte >> 4) >= 10 || (byte & 0x0f) >= 10);
            if has_hex_letters {
                return candidate;
            }
        }
        [0xab; 32]
    }

    fn ssh_ed25519_public_key_line(bytes: [u8; 32]) -> String {
        fn push_ssh_string(buf: &mut Vec<u8>, value: &[u8]) {
            let len = u32::try_from(value.len()).unwrap_or(0);
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(value);
        }

        let mut blob = Vec::new();
        push_ssh_string(&mut blob, b"ssh-ed25519");
        push_ssh_string(&mut blob, &bytes);
        let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
        format!("ssh-ed25519 {encoded} local-test")
    }

    #[test]
    fn parse_verifying_key_accepts_raw_bytes() {
        let bytes = verifying_key_bytes([101_u8; 32]);
        let parsed = parse_verifying_key_from_blob(&bytes).expect("parsed raw bytes");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_raw_keypair_bytes() {
        let seed = [102_u8; 32];
        let public = verifying_key_bytes(seed);
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&public);
        let parsed = parse_verifying_key_from_blob(&bytes).expect("parsed keypair bytes");
        assert_eq!(parsed.to_bytes(), public);
    }

    #[test]
    fn parse_verifying_key_rejects_mismatched_keypair_bytes() {
        let seed = [103_u8; 32];
        let mut bytes = [0_u8; 64];
        bytes[..32].copy_from_slice(&seed);
        bytes[32..].copy_from_slice(&[9_u8; 32]);
        assert!(parse_verifying_key_from_blob(&bytes).is_none());
    }

    #[test]
    fn parse_verifying_key_accepts_hex_with_separators() {
        let bytes = verifying_key_bytes([104_u8; 32]);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("_");
        let candidate = format!("ed25519:{hex}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_hex_prefix_chain() {
        let bytes = verifying_key_bytes([108_u8; 32]);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let candidate = format!("hex:ed25519:{hex}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_ed25519_hex_prefix_chain() {
        let bytes = verifying_key_bytes([109_u8; 32]);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let candidate = format!("ed25519:hex:{hex}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_hex_with_whitespace() {
        let bytes = verifying_key_bytes([110_u8; 32]);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let split = hex.len() / 2;
        let candidate = format!("{} \n{}", &hex[..split], &hex[split..]);
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed hex");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_prefix() {
        let bytes = verifying_key_bytes([112_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("base64:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_no_pad() {
        let bytes = verifying_key_bytes([121_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes);
        let parsed = parse_verifying_key_from_blob(encoded.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_prefix() {
        let bytes = verifying_key_bytes([113_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("b64:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64url_prefix() {
        let bytes = verifying_key_bytes([114_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }
    #[test]
    fn parse_verifying_key_accepts_base64url_no_pad_prefix() {
        let bytes = verifying_key_bytes([117_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url-no-pad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64url_padded_prefix() {
        let bytes = verifying_key_bytes([118_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-padded:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_dash_url_padded_prefix() {
        let bytes = verifying_key_bytes([125_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-padded:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_dash_url_padded_prefix() {
        let bytes = verifying_key_bytes([126_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-padded:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64url_pad_prefix() {
        let bytes = verifying_key_bytes([121_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-pad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64url_pad_prefix() {
        let bytes = verifying_key_bytes([120_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64urlpad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64url_dash_pad_prefix() {
        let bytes = verifying_key_bytes([122_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64url-pad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_dash_url_pad_prefix() {
        let bytes = verifying_key_bytes([123_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-pad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_dash_url_pad_prefix() {
        let bytes = verifying_key_bytes([124_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-pad:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_underscore_url_prefix() {
        let bytes = verifying_key_bytes([111_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64_url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_dash_url_prefix() {
        let bytes = verifying_key_bytes([119_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64-url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_underscore_url_prefix_chain() {
        let bytes = verifying_key_bytes([153_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:base64_url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_underscore_url_prefix() {
        let bytes = verifying_key_bytes([120_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64_url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_dash_url_prefix_chain() {
        let bytes = verifying_key_bytes([122_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:base64-url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_dash_url_padded_prefix_chain() {
        let bytes = verifying_key_bytes([127_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("ed25519:base64-url-padded:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_dash_url_padded_prefix_chain() {
        let bytes = verifying_key_bytes([128_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("ed25519:b64-url-padded:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_underscore_url_prefix_chain() {
        let bytes = verifying_key_bytes([123_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:b64_url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64_dash_url_prefix_chain() {
        let bytes = verifying_key_bytes([126_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:b64-url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64_prefix_chain() {
        let bytes = verifying_key_bytes([105_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("base64:ed25519:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_base64url_prefix_chain() {
        let bytes = verifying_key_bytes([116_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:base64url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_b64url_prefix_chain() {
        let bytes = verifying_key_bytes([154_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("ed25519:b64url:{encoded}");
        let parsed = parse_verifying_key_from_blob(candidate.as_bytes()).expect("parsed base64");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_string_key() {
        let bytes = verifying_key_bytes([115_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#""ed25519:{encoded}""#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json string");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_camelcase_key() {
        let bytes = verifying_key_bytes([118_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"verifyingKey":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_snakecase_verifying_key() {
        let bytes = verifying_key_bytes([155_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"verifying_key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_kebabcase_verifying_key() {
        let bytes = verifying_key_bytes([158_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"verifying-key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_snakecase_public_key() {
        let bytes = verifying_key_bytes([156_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"public_key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_key_field() {
        let bytes = verifying_key_bytes([157_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_kebabcase_key() {
        let bytes = verifying_key_bytes([124_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"public-key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_wrapped_key() {
        let bytes = verifying_key_bytes([106_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"publicKey":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_ed25519_public_key_snake() {
        let bytes = verifying_key_bytes([149_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519_public_key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_ed25519_public_key_kebab() {
        let bytes = verifying_key_bytes([150_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519-public-key":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_ed25519_public_key_camel() {
        let bytes = verifying_key_bytes([151_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519PublicKey":"ed25519:{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_nested_hex_key() {
        let bytes = verifying_key_bytes([130_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"publicKey":{{"hex":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }
    #[test]
    fn parse_verifying_key_accepts_json_key_nested_base64() {
        let bytes = verifying_key_bytes([159_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"key":{{"base64":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_wrapped_byte_array() {
        let bytes = verifying_key_bytes([111_u8; 32]);
        let payload = format!(
            r#"{{"publicKey":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_byte_array() {
        let bytes = verifying_key_bytes([126_u8; 32]);
        let payload = format!(
            r#"{{"value":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_hex_encoding() {
        let bytes = verifying_key_bytes([127_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_hex_format() {
        let bytes = verifying_key_bytes([128_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":"{encoded}","format":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_object_hex() {
        let bytes = verifying_key_bytes([151_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":{{"hex":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_object_base64() {
        let bytes = verifying_key_bytes([154_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":{{"base64":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_object_base64url() {
        let bytes = verifying_key_bytes([155_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":{{"base64url":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_array_hex() {
        let bytes = verifying_key_bytes([137_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":["{encoded}"]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_array_object_hex() {
        let bytes = verifying_key_bytes([138_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_encoding() {
        let bytes = verifying_key_bytes([142_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_format() {
        let bytes = verifying_key_bytes([143_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_encoding() {
        let bytes = verifying_key_bytes([128_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-no-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_padded_encoding() {
        let bytes = verifying_key_bytes([160_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_underscore_url_padded_encoding() {
        let bytes = verifying_key_bytes([175_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64_url_padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_underscore_url_padded_encoding() {
        let bytes = verifying_key_bytes([176_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64_url_padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_dash_url_padded_encoding() {
        let bytes = verifying_key_bytes([171_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_dash_url_padded_encoding() {
        let bytes = verifying_key_bytes([172_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_pad_encoding() {
        let bytes = verifying_key_bytes([164_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64url_pad_encoding() {
        let bytes = verifying_key_bytes([165_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_dash_url_pad_encoding() {
        let bytes = verifying_key_bytes([167_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_dash_url_pad_encoding() {
        let bytes = verifying_key_bytes([168_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_padded_format() {
        let bytes = verifying_key_bytes([161_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_dash_url_padded_format() {
        let bytes = verifying_key_bytes([173_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_dash_url_padded_format() {
        let bytes = verifying_key_bytes([174_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_underscore_url_padded_format() {
        let bytes = verifying_key_bytes([175_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_underscore_url_padded_format() {
        let bytes = verifying_key_bytes([176_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_padded"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_underscore_url_pad_format() {
        let bytes = verifying_key_bytes([177_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_underscore_url_pad_format() {
        let bytes = verifying_key_bytes([178_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }
    #[test]
    fn parse_verifying_key_accepts_json_value_b64urlpad_format() {
        let bytes = verifying_key_bytes([162_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64urlpad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_pad_format() {
        let bytes = verifying_key_bytes([163_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64url_pad_format() {
        let bytes = verifying_key_bytes([166_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64_dash_url_pad_format() {
        let bytes = verifying_key_bytes([169_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_b64_dash_url_pad_format() {
        let bytes = verifying_key_bytes([170_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_format() {
        let bytes = verifying_key_bytes([139_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_value_base64url_encoding_alias() {
        let bytes = verifying_key_bytes([158_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_hex_encoding() {
        let bytes = verifying_key_bytes([129_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_hex_format() {
        let bytes = verifying_key_bytes([131_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":"{encoded}","format":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_object_hex() {
        let bytes = verifying_key_bytes([152_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":{{"hex":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_object_base64() {
        let bytes = verifying_key_bytes([156_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"data":{{"base64":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_object_base64url() {
        let bytes = verifying_key_bytes([157_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"data":{{"base64url":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_base64_encoding() {
        let bytes = verifying_key_bytes([144_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"data":"{encoded}","encoding":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_base64_format() {
        let bytes = verifying_key_bytes([145_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"data":"{encoded}","format":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_base64url_encoding() {
        let bytes = verifying_key_bytes([140_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"data":"{encoded}","encoding":"base64-url-no-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_base64url_format() {
        let bytes = verifying_key_bytes([141_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"data":"{encoded}","format":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_base64url_encoding_alias() {
        let bytes = verifying_key_bytes([159_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"data":"{encoded}","encoding":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_array_hex() {
        let bytes = verifying_key_bytes([133_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":["{encoded}"]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_array_object_hex() {
        let bytes = verifying_key_bytes([135_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_data_byte_array() {
        let bytes = verifying_key_bytes([132_u8; 32]);
        let payload = format!(
            r#"{{"data":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_hex_encoding() {
        let bytes = verifying_key_bytes([131_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_hex_format() {
        let bytes = verifying_key_bytes([140_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":"{encoded}","format":"hex"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_object_hex() {
        let bytes = verifying_key_bytes([153_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":{{"hex":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_base64_encoding() {
        let bytes = verifying_key_bytes([146_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_base64_format() {
        let bytes = verifying_key_bytes([147_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"payload":"{encoded}","format":"base64"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_base64url_encoding() {
        let bytes = verifying_key_bytes([148_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"base64-url-no-pad"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_base64url_format() {
        let bytes = verifying_key_bytes([142_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"payload":"{encoded}","format":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_base64url_encoding_alias() {
        let bytes = verifying_key_bytes([160_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"base64url"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_object_base64() {
        let bytes = verifying_key_bytes([149_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"payload":{{"base64":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_object_base64url() {
        let bytes = verifying_key_bytes([150_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"payload":{{"base64url":"{encoded}"}}}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_array_hex() {
        let bytes = verifying_key_bytes([134_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":["{encoded}"]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_payload_array_object_hex() {
        let bytes = verifying_key_bytes([136_u8; 32]);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":[{{"hex":"{encoded}"}}]}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_base64url_field() {
        let bytes = verifying_key_bytes([139_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_b64url_field() {
        let bytes = verifying_key_bytes([152_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_base64url_camel_field() {
        let bytes = verifying_key_bytes([141_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64Url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_b64url_camel_field() {
        let bytes = verifying_key_bytes([142_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64Url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_b64url_upper_field() {
        let bytes = verifying_key_bytes([147_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64URL":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_base64url_upper_field() {
        let bytes = verifying_key_bytes([148_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64URL":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_base64_url_field() {
        let bytes = verifying_key_bytes([143_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64_url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_b64_url_field() {
        let bytes = verifying_key_bytes([144_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64_url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_base64_dash_url_field() {
        let bytes = verifying_key_bytes([145_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64-url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_b64_dash_url_field() {
        let bytes = verifying_key_bytes([146_u8; 32]);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64-url":"{encoded}"}}"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_array_object_key() {
        let bytes = verifying_key_bytes([125_u8; 32]);
        let payload = format!(
            r#"[{{"publicKey":[{}]}}]"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_array_key() {
        let bytes = verifying_key_bytes([117_u8; 32]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"["", "ed25519:{encoded}"]"#);
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_byte_array() {
        let bytes = verifying_key_bytes([107_u8; 32]);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_byte_array_string_values() {
        let bytes = verifying_key_bytes([140_u8; 32]);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_byte_array_hex_string_values() {
        let seed = seed_with_hex_letters();
        let bytes = verifying_key_bytes(seed);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_json_byte_array_hex_prefixed_string_values() {
        let seed = seed_with_hex_letters();
        let bytes = verifying_key_bytes(seed);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""0x{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let parsed =
            parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed json byte array");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_ssh_ed25519_line() {
        let bytes = verifying_key_bytes([119_u8; 32]);
        let line = ssh_ed25519_public_key_line(bytes);
        let parsed = parse_verifying_key_from_blob(line.as_bytes()).expect("parsed ssh key");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_ssh_ed25519_multiline() {
        let bytes = verifying_key_bytes([120_u8; 32]);
        let line = ssh_ed25519_public_key_line(bytes);
        let payload = format!("comment line\n{line}\n");
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed ssh key");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_ssh_ed25519_with_options() {
        let bytes = verifying_key_bytes([122_u8; 32]);
        let line = ssh_ed25519_public_key_line(bytes);
        let payload = format!("command=\"echo hi\" {line}");
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed ssh key");
        assert_eq!(parsed.to_bytes(), bytes);
    }

    #[test]
    fn parse_verifying_key_accepts_ssh_ed25519_with_comment_line() {
        let bytes = verifying_key_bytes([123_u8; 32]);
        let line = ssh_ed25519_public_key_line(bytes);
        let payload = format!("# local comment\n{line}");
        let parsed = parse_verifying_key_from_blob(payload.as_bytes()).expect("parsed ssh key");
        assert_eq!(parsed.to_bytes(), bytes);
    }
}

#[cfg(test)]
mod signature_blob_tests {
    use super::*;
    use base64::Engine;

    fn signature_bytes(seed: u8) -> [u8; 64] {
        [seed; 64]
    }

    #[test]
    fn decode_signature_blob_accepts_hex_prefix_chain() {
        let bytes = signature_bytes(31);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("_");
        let candidate = format!("hex:ed25519:{hex}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_prefix_chain() {
        let bytes = signature_bytes(32);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let candidate = format!("base64:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_no_pad() {
        let bytes = signature_bytes(35);
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes);
        let decoded = decode_signature_blob(encoded.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64url_prefix() {
        let bytes = signature_bytes(33);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64url:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }
    #[test]
    fn decode_signature_blob_accepts_base64url_no_pad_prefix() {
        let bytes = signature_bytes(124);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url-no-pad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64url_padded_prefix() {
        let bytes = signature_bytes(125);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-padded:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_dash_url_padded_prefix() {
        let bytes = signature_bytes(142);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-padded:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_dash_url_padded_prefix() {
        let bytes = signature_bytes(143);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-padded:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64url_pad_prefix() {
        let bytes = signature_bytes(126);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64urlpad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64url_pad_prefix() {
        let bytes = signature_bytes(127);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64url-pad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64url_dash_pad_prefix() {
        let bytes = signature_bytes(128);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64url-pad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_dash_url_pad_prefix() {
        let bytes = signature_bytes(129);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-pad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_dash_url_pad_prefix() {
        let bytes = signature_bytes(130);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-pad:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_underscore_url_prefix() {
        let bytes = signature_bytes(39);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64_url:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_dash_url_prefix() {
        let bytes = signature_bytes(34);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64-url:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_underscore_url_prefix() {
        let bytes = signature_bytes(36);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64_url:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_dash_url_prefix_chain() {
        let bytes = signature_bytes(37);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64-url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_dash_url_padded_prefix_chain() {
        let bytes = signature_bytes(144);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("base64-url-padded:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_dash_url_padded_prefix_chain() {
        let bytes = signature_bytes(145);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let candidate = format!("b64-url-padded:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64url_prefix_chain() {
        let bytes = signature_bytes(122);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64url_prefix_chain() {
        let bytes = signature_bytes(123);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_underscore_url_prefix_chain() {
        let bytes = signature_bytes(121);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("base64_url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_underscore_url_prefix_chain() {
        let bytes = signature_bytes(38);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64_url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_b64_dash_url_prefix_chain() {
        let bytes = signature_bytes(40);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let candidate = format!("b64-url:ed25519:{encoded}");
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_base64_with_whitespace() {
        let bytes = signature_bytes(34);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let split = encoded.len() / 2;
        let candidate = format!("ed25519:{} \n{}", &encoded[..split], &encoded[split..]);
        let decoded = decode_signature_blob(candidate.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_string() {
        let bytes = signature_bytes(36);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#""ed25519:{encoded}""#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_byte_array() {
        let bytes = signature_bytes(37);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_byte_array_string_values() {
        let bytes = signature_bytes(86);
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_byte_array_hex_string_values() {
        let bytes = [238_u8; 64];
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_byte_array_hex_prefixed_string_values() {
        let bytes = [238_u8; 64];
        let payload = format!(
            "[{}]",
            bytes
                .iter()
                .map(|value| format!(r#""0x{value:02x}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_array_object_bytes() {
        let bytes = signature_bytes(75);
        let payload = format!(
            r#"[{{"bytes":[{}]}}]"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_ed25519_signature_field() {
        let bytes = signature_bytes(38);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519Signature":"ed25519:{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_ed25519_signature_snake_field() {
        let bytes = signature_bytes(118);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519_signature":"ed25519:{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_ed25519_signature_kebab_field() {
        let bytes = signature_bytes(119);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"ed25519-signature":"ed25519:{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_nested_ed25519_signature_field() {
        let bytes = signature_bytes(100);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":{{"ed25519_signature":"ed25519:{encoded}"}}}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_bytes_kebab() {
        let bytes = signature_bytes(39);
        let payload = format!(
            r#"{{"signature-bytes":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64() {
        let bytes = signature_bytes(40);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"signatureBase64":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_hex() {
        let bytes = signature_bytes(41);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"signatureHex":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_bytes() {
        let bytes = signature_bytes(42);
        let payload = format!(
            r#"{{"sigBytes":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64() {
        let bytes = signature_bytes(43);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"sigBase64":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64() {
        let bytes = signature_bytes(45);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"signatureB64":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64() {
        let bytes = signature_bytes(46);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"sigB64":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_hex() {
        let bytes = signature_bytes(44);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"sigHex":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_nested_base64() {
        let bytes = signature_bytes(47);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"signature":{{"base64":"{encoded}"}}}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_nested_bytes() {
        let bytes = signature_bytes(48);
        let payload = format!(
            r#"{{"signature":{{"bytes":[{}]}}}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_nested_hex() {
        let bytes = signature_bytes(49);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"signature":{{"hex":"{encoded}"}}}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_top_level_base64() {
        let bytes = signature_bytes(50);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"base64":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_encoding() {
        let bytes = signature_bytes(51);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":"{encoded}","encoding":"hex"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_array_hex() {
        let bytes = signature_bytes(83);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":["{encoded}"]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_array_object_hex() {
        let bytes = signature_bytes(84);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":[{{"hex":"{encoded}"}}]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_data_with_hex_encoding() {
        let bytes = signature_bytes(76);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":"{encoded}","encoding":"hex"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_data_array_hex() {
        let bytes = signature_bytes(80);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":["{encoded}"]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_data_array_object_hex() {
        let bytes = signature_bytes(81);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"data":[{{"hex":"{encoded}"}}]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_data_byte_array() {
        let bytes = signature_bytes(78);
        let payload = format!(
            r#"{{"data":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_payload_with_hex_encoding() {
        let bytes = signature_bytes(77);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":"{encoded}","encoding":"hex"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_payload_array_hex() {
        let bytes = signature_bytes(79);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":["{encoded}"]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_payload_array_object_hex() {
        let bytes = signature_bytes(82);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"payload":[{{"hex":"{encoded}"}}]}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_base64url_field() {
        let bytes = signature_bytes(85);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_base64url_camel_field() {
        let bytes = signature_bytes(86);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_base64url_upper_field() {
        let bytes = signature_bytes(98);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_b64url_camel_field() {
        let bytes = signature_bytes(84);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_b64url_upper_field() {
        let bytes = signature_bytes(99);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_base64_url_field() {
        let bytes = signature_bytes(83);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_b64_url_field() {
        let bytes = signature_bytes(81);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_base64_dash_url_field() {
        let bytes = signature_bytes(80);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"base64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_b64_dash_url_field() {
        let bytes = signature_bytes(78);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"b64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_kebab_field() {
        let bytes = signature_bytes(109);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature-b64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64_url_kebab_field() {
        let bytes = signature_bytes(110);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature-b64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_kebab_field() {
        let bytes = signature_bytes(111);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig-b64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64_url_kebab_field() {
        let bytes = signature_bytes(112);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig-b64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_kebab_field() {
        let bytes = signature_bytes(113);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature-base64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64_url_kebab_field() {
        let bytes = signature_bytes(114);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature-base64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_kebab_field() {
        let bytes = signature_bytes(115);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig-base64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_camel_field() {
        let bytes = signature_bytes(87);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureBase64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_camel_lower_field() {
        let bytes = signature_bytes(105);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureBase64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_camel_field() {
        let bytes = signature_bytes(93);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureB64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_camel_lower_field() {
        let bytes = signature_bytes(106);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureB64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_upper_field() {
        let bytes = signature_bytes(97);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureB64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_upper_field() {
        let bytes = signature_bytes(91);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signatureBase64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_upper_field() {
        let bytes = signature_bytes(94);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigBase64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_camel_field() {
        let bytes = signature_bytes(124);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigBase64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_camel_lower_field() {
        let bytes = signature_bytes(107);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigBase64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_upper_field() {
        let bytes = signature_bytes(92);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigB64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_camel_lower_field() {
        let bytes = signature_bytes(108);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigB64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64_url_field() {
        let bytes = signature_bytes(89);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_base64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_lower_snake_field() {
        let bytes = signature_bytes(116);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_base64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64_url_field() {
        let bytes = signature_bytes(98);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_b64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_lower_field() {
        let bytes = signature_bytes(103);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_b64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_base64url_upper_snake_field() {
        let bytes = signature_bytes(95);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_base64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_signature_b64url_upper_snake_field() {
        let bytes = signature_bytes(101);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"signature_b64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_camel_field() {
        let bytes = signature_bytes(88);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sigB64Url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_upper_snake_field() {
        let bytes = signature_bytes(102);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_b64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64url_lower_field() {
        let bytes = signature_bytes(104);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_b64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_upper_snake_field() {
        let bytes = signature_bytes(96);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_base64URL":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64url_lower_snake_field() {
        let bytes = signature_bytes(117);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_base64url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_b64_url_field() {
        let bytes = signature_bytes(99);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_b64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64_url_field() {
        let bytes = signature_bytes(120);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig_base64_url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_sig_base64_url_kebab_field() {
        let bytes = signature_bytes(90);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"sig-base64-url":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64url_encoding() {
        let bytes = signature_bytes(52);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64url_underscore_encoding() {
        let bytes = signature_bytes(54);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64_url"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64url_no_pad_encoding() {
        let bytes = signature_bytes(56);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-no-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64url_padded_encoding() {
        let bytes = signature_bytes(127);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64_underscore_url_padded_encoding()
    {
        let bytes = signature_bytes(146);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64_url_padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_b64_underscore_url_padded_encoding() {
        let bytes = signature_bytes(147);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64_url_padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64_dash_url_padded_encoding() {
        let bytes = signature_bytes(138);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_b64_dash_url_padded_encoding() {
        let bytes = signature_bytes(139);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64_underscore_url_pad_encoding() {
        let bytes = signature_bytes(148);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64_url_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_b64_underscore_url_pad_encoding() {
        let bytes = signature_bytes(149);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64_url_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64url_pad_encoding() {
        let bytes = signature_bytes(130);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_b64url_pad_encoding() {
        let bytes = signature_bytes(131);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_base64_dash_url_pad_encoding() {
        let bytes = signature_bytes(135);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"base64-url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_b64_dash_url_pad_encoding() {
        let bytes = signature_bytes(136);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","encoding":"b64-url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64url_padded_kebab() {
        let bytes = signature_bytes(128);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_dash_url_padded() {
        let bytes = signature_bytes(140);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_dash_url_padded() {
        let bytes = signature_bytes(141);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_underscore_url_padded() {
        let bytes = signature_bytes(150);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_underscore_url_padded() {
        let bytes = signature_bytes(151);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_padded"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64url_pad() {
        let bytes = signature_bytes(129);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64url_pad() {
        let bytes = signature_bytes(132);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_hex() {
        let bytes = signature_bytes(57);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"value":"{encoded}","format":"hex"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64() {
        let bytes = signature_bytes(58);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64() {
        let bytes = signature_bytes(59);
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64url() {
        let bytes = signature_bytes(60);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64url() {
        let bytes = signature_bytes(61);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64url"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64url_no_pad() {
        let bytes = signature_bytes(63);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64url_no_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64url_no_pad() {
        let bytes = signature_bytes(64);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64url_no_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64url_nopad() {
        let bytes = signature_bytes(65);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64urlnopad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64urlpad() {
        let bytes = signature_bytes(71);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64urlpad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64urlpad() {
        let bytes = signature_bytes(72);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64urlpad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_dash_url_pad() {
        let bytes = signature_bytes(73);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_dash_url_pad() {
        let bytes = signature_bytes(137);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_underscore_url_pad() {
        let bytes = signature_bytes(152);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_underscore_url_pad() {
        let bytes = signature_bytes(153);
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64_url_pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_url_nopad() {
        let bytes = signature_bytes(68);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-nopad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_b64_url_no_pad() {
        let bytes = signature_bytes(69);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"b64-url-no-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_url_no_pad() {
        let bytes = signature_bytes(70);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-no-pad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_url_nopad() {
        let bytes = signature_bytes(66);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64-url-nopad"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_value_with_format_base64_url() {
        let bytes = signature_bytes(62);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let payload = format!(r#"{{"value":"{encoded}","format":"base64_url"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_top_level_bytes() {
        let bytes = signature_bytes(55);
        let payload = format!(
            r#"{{"bytes":[{}]}}"#,
            bytes
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_accepts_json_object_top_level_hex() {
        let bytes = signature_bytes(53);
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let payload = format!(r#"{{"hex":"{encoded}"}}"#);
        let decoded = decode_signature_blob(payload.as_bytes());
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_signature_blob_returns_raw_on_invalid() {
        let raw = b"not-a-signature";
        assert_eq!(decode_signature_blob(raw), raw);
    }
}
