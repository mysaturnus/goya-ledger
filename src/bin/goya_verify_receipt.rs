use rust_bc::consensus::attestation::attester_keys_from_env_str;
use rust_bc::consensus::bft::validator_registry::ValidatorRegistry;
use rust_bc::consensus::receipt::{verify_receipt, BlockReceipt, TrustAnchors};

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))
}

fn load_receipt(path: &str) -> Result<BlockReceipt, String> {
    let document: serde_json::Value =
        serde_json::from_str(&read(path)?).map_err(|e| format!("{path} is not JSON: {e}"))?;
    let receipt = document.get("data").cloned().unwrap_or(document);
    serde_json::from_value(receipt).map_err(|e| format!("{path} is not a block receipt: {e}"))
}

fn check(args: &[String]) -> Result<String, String> {
    let [_, receipt_path, validator_keys_path, attester_keys_path] = args else {
        return Err(
            "usage: goya-verify-receipt <receipt.json> <validator_keys> <attester_keys>".into(),
        );
    };
    let receipt = load_receipt(receipt_path)?;
    let anchors = TrustAnchors {
        epoch: 0,
        validators: ValidatorRegistry::from_env_str(read(validator_keys_path)?.trim())
            .map_err(|e| format!("{validator_keys_path}: {e}"))?,
        attester_keys: attester_keys_from_env_str(read(attester_keys_path)?.trim())
            .map_err(|e| format!("{attester_keys_path}: {e}"))?,
    };
    verify_receipt(&receipt, &anchors)?;
    Ok(format!(
        "VALID: {} is in block {} (ML-DSA commit QC and SLH-DSA attestations)",
        receipt.transaction.id, receipt.block.height
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match check(&args) {
        Ok(verdict) => println!("{verdict}"),
        Err(reason) => {
            eprintln!("INVALID: {reason}");
            std::process::exit(1);
        }
    }
}
