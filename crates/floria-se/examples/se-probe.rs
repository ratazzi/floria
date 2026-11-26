//! Manual check of the Touch ID path, which automated tests cannot cover.
//!
//!   cargo run -p floria-se --example se-probe -- <dir> create [biometry|none]
//!   cargo run -p floria-se --example se-probe -- <dir> unwrap
//!
//! `create` writes `handle`, `public` and `wrapped` (a random 32-byte secret) into <dir> and
//! prints the secret's first bytes; `unwrap` opens `wrapped` through the enclave and prints them
//! again so the two runs can be compared.

use std::path::Path;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let (dir, command) = match args.as_slice() {
        [_, dir, command, ..] => (Path::new(dir), command.as_str()),
        _ => return Err("usage: se-probe <dir> create [biometry|none] | unwrap".into()),
    };
    println!("secure enclave available: {}", floria_se::is_available());

    match command {
        "create" => {
            let protection = match args.get(3).map(String::as_str) {
                None | Some("biometry") => floria_se::Protection::Biometry,
                Some("none") => floria_se::Protection::None,
                Some(other) => return Err(format!("unknown protection {other:?}").into()),
            };
            let key = floria_se::create(protection)?;
            let mut secret = [0u8; 32];
            getrandom::getrandom(&mut secret)?;
            std::fs::create_dir_all(dir)?;
            std::fs::write(dir.join("handle"), key.handle.as_slice())?;
            std::fs::write(dir.join("public"), key.public_key)?;
            std::fs::write(
                dir.join("wrapped"),
                floria_se::wrap::seal(&key.public_key, &secret)?,
            )?;
            println!(
                "created {protection:?} key; secret prefix {:02x?}",
                &secret[..6]
            );
        }
        "unwrap" => {
            let handle = std::fs::read(dir.join("handle"))?;
            let public: [u8; floria_se::PUBLIC_KEY_LEN] = std::fs::read(dir.join("public"))?
                .try_into()
                .map_err(|_| "public key file has the wrong length")?;
            let wrapped = std::fs::read(dir.join("wrapped"))?;
            let prompt = floria_se::Prompt {
                reason: "unlock the floria-se probe secret",
                reuse: Duration::ZERO,
            };
            let secret = floria_se::unwrap(&wrapped, &handle, &public, &prompt)?;
            println!("unwrapped; secret prefix {:02x?}", &secret[..6]);
        }
        other => return Err(format!("unknown command {other:?}").into()),
    }
    Ok(())
}
