use dlms_crypto_tool::{
    auth_apdu, authenticate_glo_apdu, decrypt_apdu, decrypt_glo_apdu,
    decrypt_glo_apdu_with_last_counter, encrypt_apdu, encrypt_glo_apdu, generate_key,
    verify_auth_apdu, verify_glo_apdu, verify_glo_apdu_with_last_counter,
};
use std::{env, fs, process};

fn usage() -> &'static str {
    concat!(
        "Usage:\n",
        "  dlmscli key\n",
        "  dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]\n",
        "  dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]\n",
        "  dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]\n",
        "  dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> [ciphered_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]\n",
        "  dlmscli authenticate-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]\n",
        "  dlmscli verify-glo <system_title> <encryption_key> <authentication_key> [authenticated_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]\n",
        "  dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]\n",
        "  dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>"
    )
}

fn read_input(
    value: Option<&String>,
    infile: Option<&String>,
    infile_bin: Option<&String>,
) -> Result<String, String> {
    match (value, infile, infile_bin) {
        (Some(value), None, None) => Ok(value.clone()),
        (None, Some(path), None) => fs::read_to_string(path)
            .map(|content| content.trim().to_owned())
            .map_err(|error| format!("cannot read input file {path}: {error}")),
        (None, None, Some(path)) => fs::read(path)
            .map(hex::encode)
            .map_err(|error| format!("cannot read binary input file {path}: {error}")),
        _ => Err("provide exactly one of an APDU, --infile, or --infile-bin".into()),
    }
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{}", usage());
        return Ok(0);
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }

    let (command, rest) = args
        .split_first()
        .ok_or_else(|| format!("missing command\n\n{}", usage()))?;

    let mut positionals = Vec::new();
    let mut infile = None;
    let mut infile_bin = None;
    let mut outfile = None;
    let mut outfile_bin = None;
    let mut last_counter = None;
    let mut rest = rest.iter();

    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--infile" => {
                if infile.is_some() {
                    return Err("--infile specified more than once".into());
                }
                infile = Some(rest.next().ok_or("--infile requires a path")?);
            }
            "--infile-bin" => {
                if infile_bin.is_some() {
                    return Err("--infile-bin specified more than once".into());
                }
                infile_bin = Some(rest.next().ok_or("--infile-bin requires a path")?);
            }
            "--outfile" => {
                if outfile.is_some() {
                    return Err("--outfile specified more than once".into());
                }
                outfile = Some(rest.next().ok_or("--outfile requires a path")?);
            }
            "--outfile-bin" => {
                if outfile_bin.is_some() {
                    return Err("--outfile-bin specified more than once".into());
                }
                outfile_bin = Some(rest.next().ok_or("--outfile-bin requires a path")?);
            }
            "--last-counter" => {
                if last_counter.is_some() {
                    return Err("--last-counter specified more than once".into());
                }
                last_counter = Some(rest.next().ok_or("--last-counter requires a value")?);
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option: {arg}")),
            _ => positionals.push(arg),
        }
    }

    if last_counter.is_some() && command != "decrypt-glo" && command != "verify-glo" {
        return Err("--last-counter is only supported by decrypt-glo and verify-glo".into());
    }
    let apdu_command = matches!(
        command.as_str(),
        "encrypt" | "decrypt" | "encrypt-glo" | "decrypt-glo" | "authenticate-glo" | "verify-glo"
    );
    if (infile_bin.is_some() || outfile_bin.is_some()) && !apdu_command {
        return Err("binary file options are only supported by APDU commands".into());
    }
    if outfile.is_some() && outfile_bin.is_some() {
        return Err("provide either --outfile or --outfile-bin, not both".into());
    }

    let result = match command.as_str() {
        "key" => {
            if !positionals.is_empty() || infile.is_some() || outfile.is_some() {
                return Err("key does not accept arguments or file options".into());
            }
            generate_key().map_err(|error| error.to_string())?
        }
        "encrypt" | "decrypt" | "encrypt-glo" | "authenticate-glo" => {
            if !(4..=5).contains(&positionals.len()) {
                return Err(format!(
                    "{command} requires four parameters and an APDU or --infile"
                ));
            }
            let input = read_input(positionals.get(4).copied(), infile, infile_bin)?;
            let operation = match command.as_str() {
                "encrypt" => encrypt_apdu,
                "encrypt-glo" => encrypt_glo_apdu,
                "authenticate-glo" => authenticate_glo_apdu,
                _ => decrypt_apdu,
            };
            operation(
                positionals[0],
                positionals[1],
                positionals[2],
                positionals[3],
                &input,
            )
            .map_err(|error| error.to_string())?
        }
        "decrypt-glo" | "verify-glo" => {
            if !(3..=4).contains(&positionals.len()) {
                return Err(format!(
                    "{command} requires three parameters and an APDU or --infile"
                ));
            }
            let input = read_input(positionals.get(3).copied(), infile, infile_bin)?;
            let result = match (command.as_str(), last_counter) {
                ("verify-glo", Some(last)) => verify_glo_apdu_with_last_counter(
                    positionals[0],
                    positionals[1],
                    positionals[2],
                    &input,
                    last,
                ),
                ("verify-glo", None) => {
                    verify_glo_apdu(positionals[0], positionals[1], positionals[2], &input)
                }
                (_, Some(last)) => decrypt_glo_apdu_with_last_counter(
                    positionals[0],
                    positionals[1],
                    positionals[2],
                    &input,
                    last,
                ),
                (_, None) => {
                    decrypt_glo_apdu(positionals[0], positionals[1], positionals[2], &input)
                }
            };
            result.map_err(|error| error.to_string())?.1
        }
        "auth" => {
            if positionals.len() != 5 || infile.is_some() {
                return Err("auth requires four parameters and a challenge".into());
            }
            auth_apdu(
                positionals[0],
                positionals[1],
                positionals[2],
                positionals[3],
                positionals[4],
            )
            .map_err(|error| error.to_string())?
        }
        "verify-auth" => {
            if positionals.len() != 6 || infile.is_some() || outfile.is_some() {
                return Err("verify-auth requires four parameters, a challenge, and a tag".into());
            }
            let valid = verify_auth_apdu(
                positionals[0],
                positionals[1],
                positionals[2],
                positionals[3],
                positionals[4],
                positionals[5],
            )
            .map_err(|error| error.to_string())?;
            println!("{}", if valid { "valid" } else { "invalid" });
            return Ok(if valid { 0 } else { 1 });
        }
        _ => return Err(format!("unknown command: {command}")),
    };

    if let Some(path) = outfile_bin {
        let bytes =
            hex::decode(&result).map_err(|error| format!("invalid binary output: {error}"))?;
        fs::write(path, bytes)
            .map_err(|error| format!("cannot write binary output file {path}: {error}"))?;
    } else if let Some(path) = outfile {
        fs::write(path, format!("{result}\n"))
            .map_err(|error| format!("cannot write output file {path}: {error}"))?;
    } else {
        println!("{result}");
    }
    Ok(0)
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("Error: {error}");
            process::exit(1);
        }
    }
}
