//! Local helper: verify a manifest file with a given public key hex.
//! Usage: cargo run -p mclash-update-verify --example verify_file -- <manifest.json> <pubkey-hex>
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: verify_file <manifest.json> <pubkey-hex>");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&args[1]).unwrap_or_default();
    println!("{}", mclash_update::verify_json(&bytes, &args[2]));
}
