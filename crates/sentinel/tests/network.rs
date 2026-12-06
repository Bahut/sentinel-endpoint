use std::{net::TcpListener, process::Command};

#[test]
fn reports_a_real_loopback_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .arg("network")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let result = stdout.lines().find(|line| line.contains(&address)).unwrap();
    assert!(result.contains("LISTEN"), "{result}");
    assert!(!result.contains("EXPOSURE"), "{result}");
}
