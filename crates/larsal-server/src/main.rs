//! `larsal-server --data <folder> --port <number>`: Larsal's sync server on
//! 127.0.0.1 (E16-S3). It prints its address and its certificate's
//! fingerprint, then serves until it is stopped. Demo data only: it is built
//! and run on this Mac, never hosted without the owner's yes (LD-262 (2)).
//! With the four `--web` flags it serves the web vault too (WEB-02).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: larsal-server --data <folder> --port <number>
  --data <folder>  the server's data folder; made at the first start (mode 0700)
  --port <number>  the port on 127.0.0.1 (1 to 65535)
  --origin <origin>  the origin a sign-in signs, https://<host>:<port>; without
                     it https://127.0.0.1:<number>
The web vault is off unless all four are given:
  --web <folder>         the folder of a signed web vault release
  --web-origin <origin>  its origin as a browser writes it: https://<host>:<port>,
                         without :443
  --web-cert <file>      the certificate chain to present, in PEM form
  --web-key <file>       the certificate's private key, in PEM form (mode 0600)";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    data: PathBuf,
    port: u16,
    origin: Option<String>,
    web: larsal_server::web::Settings,
}

/// Reads the flags; `Ok(None)` for `--help`. An argument that is not UTF-8
/// text is refused in words, never a panic (Rust rule 4).
fn parse(args: &[OsString]) -> Result<Option<Options>, String> {
    let words = args
        .iter()
        .map(|a| {
            a.to_str()
                .ok_or_else(|| format!("argument {a:?} is not UTF-8 text"))
        })
        .collect::<Result<Vec<&str>, String>>()?;
    let (mut data, mut port) = (None, None);
    let (mut origin, mut web) = (None, larsal_server::web::Settings::default());
    let mut rest = words.into_iter();
    while let Some(flag) = rest.next() {
        match flag {
            "--help" | "-h" => return Ok(None),
            "--data" => data = Some(PathBuf::from(rest.next().ok_or("--data needs a folder")?)),
            "--port" => {
                let value = rest.next().ok_or("--port needs a number")?;
                port = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or("--port takes a number from 1 to 65535")?,
                );
            }
            "--origin" => origin = Some(rest.next().ok_or("--origin needs an origin")?.to_owned()),
            "--web" => web.folder = Some(rest.next().ok_or("--web needs a folder")?.into()),
            "--web-origin" => {
                web.origin = Some(rest.next().ok_or("--web-origin needs an origin")?.into());
            }
            "--web-cert" => web.cert = Some(rest.next().ok_or("--web-cert needs a file")?.into()),
            "--web-key" => web.key = Some(rest.next().ok_or("--web-key needs a file")?.into()),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    match (data, port) {
        (Some(data), Some(port)) => Ok(Some(Options {
            data,
            port,
            origin,
            web,
        })),
        (None, _) => Err("--data is required".to_owned()),
        (_, None) => Err("--port is required".to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let options = match parse(&args) {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(problem) => {
            eprintln!("larsal-server: {problem}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // P14: tokio's current-thread runtime.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("larsal-server: cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let run = runtime.block_on(async {
        let config = larsal_server::http::Config::default();
        let (data, origin, web) = (&options.data, options.origin.as_deref(), &options.web);
        let server =
            larsal_server::Server::start_web(data, options.port, config, origin, web).await?;
        println!("Larsal sync server (demo): https://{}", server.address()?);
        println!(
            "Certificate fingerprint (SHA-256): {}",
            server.certificate().fingerprint()
        );
        server.serve().await
    });
    match run {
        Ok(()) => ExitCode::SUCCESS,
        // WEB-02.9: the web vault's messages start with their own id.
        Err(e) if e.to_string().starts_with("MSG-") => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("larsal-server: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn flags() {
        let ok = parse(&args(&["--data", "/tmp/d", "--port", "8443"])).unwrap();
        assert_eq!(
            ok,
            Some(Options {
                data: PathBuf::from("/tmp/d"),
                port: 8443,
                origin: None,
                web: larsal_server::web::Settings::default(),
            })
        );
        let all = args(&[
            "--data",
            "/tmp/d",
            "--port",
            "8443",
            "--origin",
            "https://a.test:8443",
            "--web",
            "/w",
            "--web-origin",
            "https://b.test:8443",
            "--web-cert",
            "/c",
            "--web-key",
            "/k",
        ]);
        assert_eq!(
            parse(&all).unwrap(),
            Some(Options {
                data: PathBuf::from("/tmp/d"),
                port: 8443,
                origin: Some("https://a.test:8443".to_owned()),
                web: larsal_server::web::Settings {
                    folder: Some("/w".into()),
                    origin: Some("https://b.test:8443".to_owned()),
                    cert: Some("/c".into()),
                    key: Some("/k".into()),
                },
            })
        );
        // Cut before any flag's value, the list is refused.
        for cut in (1..all.len()).step_by(2) {
            assert!(parse(&all[..cut]).is_err(), "{cut}");
        }
        assert_eq!(parse(&args(&["--help"])), Ok(None));
        for bad in [
            &["--data", "/tmp/d"][..],
            &["--port", "1"],
            &["--data", "/tmp/d", "--port", "0"],
            &["--data", "/tmp/d", "--port", "65536"],
            &["--data", "/tmp/d", "--port", "x"],
            &["--data"],
            &["--listen", "0.0.0.0"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
        // A folder name that is not UTF-8: refused in words.
        use std::os::unix::ffi::OsStringExt;
        let mut not_utf8 = args(&["--data", "", "--port", "8443"]);
        not_utf8[1] = OsString::from_vec(b"/tmp/\xff".to_vec());
        let problem = parse(&not_utf8).unwrap_err();
        assert_eq!(problem, r#"argument "/tmp/\xFF" is not UTF-8 text"#);
    }
}
