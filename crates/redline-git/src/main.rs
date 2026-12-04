use redline_git::{scan_staged_changes, watch_repository, ChangeStatus, WatchOptions};\nuse std::time::Duration;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(has_new_secret) if has_new_secret => ExitCode::from(1),
        Ok(_) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("REDLINE ERROR: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("check-staged") => {}
        _ => {
            return Err("usage: redline-git check-staged [repository-path]".to_owned());
        }
    }

    let repository = args
        .next()
        .map(PathBuf::from)
        .unwrap_or(env::current_dir().map_err(|e| e.to_string())?);
    if args.next().is_some() {
        return Err("too many arguments".to_owned());
    }

    let key = env::var("REDLINE_FINGERPRINT_KEY")
        .map_err(|_| "REDLINE_FINGERPRINT_KEY must contain 64 hexadecimal characters".to_owned())?;
    let fingerprint_key = parse_key(&key)?;

    let report =
        scan_staged_changes(repository, &fingerprint_key).map_err(|error| error.to_string())?;

    println!(
        "REDLINE staged scan: {} file(s), {} finding(s)",
        report.scanned_files,
        report.findings.len()
    );
    let mut should_block = false;
    for finding in report.findings {
        println!(
            "{:?}: {}:{}:{} [{}] fingerprint={}",
            finding.status,
            finding.path,
            finding.line,
            finding.column,
            finding.rule_id,
            finding.fingerprint
        );
        if matches!(
            finding.status,
            ChangeStatus::Introduced | ChangeStatus::RelocatedOrCopied
        ) {
            should_block = true;
        }
    }

    if should_block {
        eprintln!("REDLINE: new or relocated secret detected; commit blocked.");
    } else {
        println!("REDLINE: no newly introduced or relocated secrets detected.");
    }
    Ok(should_block)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("REDLINE_FINGERPRINT_KEY contains invalid hexadecimal".to_owned()),
    }
}

fn parse_key(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err("REDLINE_FINGERPRINT_KEY must be exactly 64 hexadecimal characters".to_owned());
    }

    let bytes = value.as_bytes();
    let mut key = [0_u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::parse_key;

    #[test]
    fn parses_a_32_byte_hex_key() {
        assert_eq!(parse_key(&"ab".repeat(32)).unwrap(), [0xab; 32]);
    }

    #[test]
    fn rejects_wrong_key_lengths() {
        assert!(parse_key("abcd").is_err());
    }

    #[test]
    fn rejects_non_hexadecimal_keys() {
        assert!(parse_key(&"zz".repeat(32)).is_err());
    }
}
