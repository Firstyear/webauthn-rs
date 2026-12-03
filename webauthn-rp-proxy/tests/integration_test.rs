use anyhow::{Error, Result};
use serde_json::Value;
use std::{
    env,
    io::Write,
    process::{Command, Stdio},
    thread,
};

fn run(subcommand: &str, input_file: &'static [u8]) -> Result<Value, Error> {
    // Allow overriding the webauthn-rp-proxy path so that we can test WASI targets using a
    // host's integration test binary, because WASI doesn't allow spawning processes.
    let program = match env::var("WEBAUTHN_RP_PROXY") {
        Ok(program) => program,
        Err(_) => env!("CARGO_BIN_EXE_webauthn-rp-proxy").to_string(),
    };
    eprintln!("Running webauthn-rp-proxy via: {program:?}");

    let mut child = Command::new(program)
        .arg("--pretty-print")
        .arg(subcommand)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to start webauthn-rp-proxy");

    let mut stdin = child.stdin.take().expect("should be able to take stdin");
    thread::spawn(move || {
        stdin
            .write_all(input_file)
            .expect("writing to child process should succeed");
    });

    let output = child
        .wait_with_output()
        .expect("child stdout should be readable");
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn test_register_start() -> Result<(), Error> {
    let input_file = include_bytes!("data/register-start.json");
    let v = run("register-start", input_file)?;

    assert!(v.get("error").is_none());
    assert!(v["client"].is_object());
    assert!(v["client"]["publicKey"].is_object());
    assert!(v["server"].is_object());

    assert!(v["server"]["rs"]["challenge"].is_string());
    Ok(())
}

#[test]
fn test_register_finish() -> Result<(), Error> {
    let input_file = include_bytes!("data/register-finish.json");
    let v = run("register-finish", input_file)?;

    assert!(v.get("client").is_none());
    assert!(v.get("error").is_none());
    assert!(v["server"].is_object());
    assert!(v["server"]["cred"]["cred_id"].is_string());
    Ok(())
}

#[test]
fn test_authenticate_start() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-start.json");
    let v = run("authenticate-start", input_file)?;

    assert!(v.get("error").is_none());
    assert!(v["client"].is_object());
    assert!(v["client"]["publicKey"].is_object());
    assert!(v["server"].is_object());
    assert!(v["server"]["ast"]["credentials"].is_array());
    Ok(())
}

#[test]
fn test_authenticate_finish() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-finish.json");
    let v = run("authenticate-finish", input_file)?;

    assert!(v.get("client").is_none());
    assert!(v.get("error").is_none());
    assert!(v["server"].is_object());
    assert!(v["server"]["cred_id"].is_string());
    Ok(())
}

#[test]
fn test_authenticate_finish_fail() -> Result<(), Error> {
    let input_file = include_bytes!("data/authenticate-finish-fail.json");
    let v = run("authenticate-finish", input_file)?;

    assert_eq!(
        v["error"],
        "missing field `credentials` at line 40 column 5"
    );
    Ok(())
}
