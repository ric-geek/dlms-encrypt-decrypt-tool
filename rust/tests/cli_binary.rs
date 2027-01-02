use std::{
    env, fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const TITLE: &str = "4D4D4D0000BC614E";
const COUNTER: &str = "01234567";
const EK: &str = "000102030405060708090A0B0C0D0E0F";
const AK: &str = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
const APDU: &str = "C0010000080000010000FF0200";
const ENCRYPTED: &str = "411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
const GLO_ENCRYPTED: &str = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
const GLO_AUTHENTICATED: &str = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";

fn temporary_directory() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        env::temp_dir().join(format!("dlms-rust-binary-{}-{nonce}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    directory
}

#[test]
fn apdu_commands_read_and_write_binary_files() {
    let directory = temporary_directory();
    let infile = directory.join("input.bin");
    let outfile = directory.join("output.bin");
    let cases = [
        ("encrypt", APDU, ENCRYPTED, false),
        ("decrypt", ENCRYPTED, APDU, false),
        ("encrypt-glo", APDU, GLO_ENCRYPTED, false),
        ("decrypt-glo", GLO_ENCRYPTED, APDU, true),
        ("authenticate-glo", APDU, GLO_AUTHENTICATED, false),
        ("verify-glo", GLO_AUTHENTICATED, APDU, true),
    ];
    for (name, incoming, expected, check_counter) in cases {
        fs::write(&infile, hex::decode(incoming).unwrap()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_dlmscli"));
        command.arg(name).arg(TITLE);
        if matches!(
            name,
            "encrypt" | "decrypt" | "encrypt-glo" | "authenticate-glo"
        ) {
            command.arg(COUNTER);
        }
        command
            .args([EK, AK, "--infile-bin"])
            .arg(&infile)
            .arg("--outfile-bin")
            .arg(&outfile);
        if check_counter {
            command.args(["--last-counter", "01234566"]);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(&outfile).unwrap(),
            hex::decode(expected).unwrap(),
            "{name}"
        );
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn binary_options_reject_conflicting_input_and_output() {
    let directory = temporary_directory();
    let file = directory.join("apdu.bin");
    fs::write(&file, hex::decode(APDU).unwrap()).unwrap();
    let cases = [
        (Some(APDU), false, false),
        (None, true, false),
        (None, false, true),
    ];
    for (positional, text_input, text_output) in cases {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dlmscli"));
        command.args(["encrypt", TITLE, COUNTER, EK, AK]);
        if let Some(value) = positional {
            command.arg(value);
        }
        if text_input {
            command.arg("--infile").arg(&file);
        }
        command.arg("--infile-bin").arg(&file);
        if text_output {
            command
                .arg("--outfile")
                .arg(&file)
                .arg("--outfile-bin")
                .arg(&file);
        }
        assert!(!command.output().unwrap().status.success());
    }
    fs::remove_dir_all(directory).unwrap();
}
