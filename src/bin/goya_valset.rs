use std::path::Path;

use rust_bc::consensus::set_change::{
    JoiningValidator, PossessionProof, ValidatorSetChange, POSSESSION_DOMAIN, QUORUM_DOMAIN,
};
use rust_bc::identity::signing::{MlDsaSigningProvider, SigningProvider, SlhDsaSigningProvider};

const MLDSA_PUBLIC_KEY_BYTES: usize = 1952;

fn read_key_file(data_dir: &str, name: &str, public_key_bytes: usize) -> Result<Vec<u8>, String> {
    let path = Path::new(data_dir).join(name);
    let bytes = std::fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    if bytes.len() <= public_key_bytes {
        return Err(format!(
            "{} is too short to hold a key pair",
            path.display()
        ));
    }
    Ok(bytes)
}

fn vote_key(data_dir: &str) -> Result<MlDsaSigningProvider, String> {
    let bytes = read_key_file(data_dir, "signing_key_mldsa65.bin", MLDSA_PUBLIC_KEY_BYTES)?;
    let (public_key, secret_key) = bytes.split_at(MLDSA_PUBLIC_KEY_BYTES);
    MlDsaSigningProvider::from_keys(public_key, secret_key)
        .map_err(|e| format!("loading the ML-DSA vote key: {e}"))
}

fn attestation_key(data_dir: &str) -> Result<SlhDsaSigningProvider, String> {
    let public_key_bytes = pqc_crypto_module::slhdsa::PK_BYTES;
    let bytes = read_key_file(data_dir, "attestation_key_slhdsa128s.bin", public_key_bytes)?;
    let (public_key, secret_key) = bytes.split_at(public_key_bytes);
    SlhDsaSigningProvider::from_bytes(secret_key, public_key)
        .map_err(|e| format!("loading the SLH-DSA attestation key: {e}"))
}

fn read_change(path: &str) -> Result<ValidatorSetChange, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path} is not a validator set change: {e}"))
}

fn sign(provider: &dyn SigningProvider, message: &[u8], what: &str) -> Result<String, String> {
    provider
        .sign(message)
        .map(hex::encode)
        .map_err(|e| format!("signing {what}: {e}"))
}

fn run(args: &[String]) -> Result<String, String> {
    match args {
        [_, command, data_dir, id] if command == "joining" => {
            let joining = JoiningValidator {
                id: id.clone(),
                vote_key: hex::encode(vote_key(data_dir)?.public_key()),
                attestation_key: hex::encode(attestation_key(data_dir)?.public_key()),
            };
            serde_json::to_string_pretty(&joining).map_err(|e| e.to_string())
        }
        [_, command, data_dir, change_path] if command == "prove" => {
            let message = read_change(change_path)?.signed_bytes(POSSESSION_DOMAIN);
            let proof = PossessionProof {
                vote_signature: sign(&vote_key(data_dir)?, &message, "the possession proof")?,
                attestation_signature: sign(
                    &attestation_key(data_dir)?,
                    &message,
                    "the possession proof",
                )?,
            };
            serde_json::to_string_pretty(&proof).map_err(|e| e.to_string())
        }
        [_, command, data_dir, change_path] if command == "sign" => {
            let message = read_change(change_path)?.signed_bytes(QUORUM_DOMAIN);
            sign(&vote_key(data_dir)?, &message, "the validator set change")
        }
        _ => Err("usage: goya-valset joining <data_dir> <validator_id>\n       goya-valset prove <data_dir> <change.json>\n       goya-valset sign <data_dir> <change.json>".to_string()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(output) => println!("{output}"),
        Err(reason) => {
            eprintln!("goya-valset: {reason}");
            std::process::exit(1);
        }
    }
}
