// SPDX-License-Identifier: AGPL-3.0-only

//! CLI subcommand `kat0-pipeline vault <set|list|remove>` managing the encrypted local vault.

use std::{
    ffi::OsString,
    io::{self, Read as _},
    path::PathBuf,
};

use kat0_pipeline_engine::{SecretProvider as _, SecretString, validate_secret_name};
use kat0_pipeline_store::{EncryptedVaultProvider, VAULT_KEY_ENV};

use crate::RunResult;

/// Default encrypted local vault file path.
pub(crate) const DEFAULT_VAULT_PATH: &str = ".kat0/vault.enc";

pub(super) const HELP: &str = "\
USAGE:
    kat0-pipeline vault set <NAME> [--vault <FILE>] [--from-env <ENV_VAR> | --value <VAL>]
    kat0-pipeline vault list [--vault <FILE>]
    kat0-pipeline vault remove <NAME> [--vault <FILE>]

Manages secrets in an authenticated ChaCha20-Poly1305 encrypted local vault (0600 permissions).
Requires the master passphrase in KAT0_PIPELINE_VAULT_KEY. Values are never echoed to stdout.

OPTIONS:
    --vault <FILE>              Encrypted vault path (default: .kat0/vault.enc)
    --from-env <ENV_VAR>        Read the secret value from host environment variable <ENV_VAR>
    --value <VAL>               Provide secret value directly (or omit to read from stdin)
    -h, --help                  Print help information";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParsedVault {
    Help,
    Command(VaultCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum VaultValueSource {
    FromEnv(String),
    Literal(SecretString),
    Stdin,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum VaultCommand {
    Set {
        vault_path: PathBuf,
        name: String,
        source: VaultValueSource,
    },
    List {
        vault_path: PathBuf,
    },
    Remove {
        vault_path: PathBuf,
        name: String,
    },
}

pub(super) fn parse(args: &[OsString]) -> Result<ParsedVault, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(format!("Missing subcommand for `vault`.\n\n{HELP}"));
    };
    match sub.to_str() {
        Some("-h" | "--help" | "help") => Ok(ParsedVault::Help),
        Some("set") => parse_set(rest),
        Some("list") => parse_list(rest),
        Some("remove") => parse_remove(rest),
        Some(other) => Err(format!("Unknown `vault` subcommand {other:?}.\n\n{HELP}")),
        None => Err("Non-UTF-8 `vault` subcommand".to_owned()),
    }
}

fn parse_set(args: &[OsString]) -> Result<ParsedVault, String> {
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_PATH);
    let mut name: Option<String> = None;
    let mut source: Option<VaultValueSource> = None;
    let mut idx = 0;

    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedVault::Help),
            Some("--vault") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --vault".to_owned())?;
                vault_path = PathBuf::from(val);
                idx += 2;
            }
            Some("--from-env") => {
                if source.is_some() {
                    return Err("--from-env and --value are mutually exclusive".to_owned());
                }
                let val = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing variable name for --from-env".to_owned())?;
                source = Some(VaultValueSource::FromEnv(val.to_owned()));
                idx += 2;
            }
            Some("--value") => {
                if source.is_some() {
                    return Err("--from-env and --value are mutually exclusive".to_owned());
                }
                let val = args
                    .get(idx + 1)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| "Missing secret value for --value".to_owned())?;
                source = Some(VaultValueSource::Literal(SecretString::new(val)));
                idx += 2;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("Unrecognized option for `vault set`: {flag}"));
            }
            Some(pos) => {
                if name.is_some() {
                    return Err(format!("Unexpected extra argument for `vault set`: {pos}"));
                }
                validate_secret_name(pos).map_err(|e| e.to_string())?;
                name = Some(pos.to_owned());
                idx += 1;
            }
            None => return Err("Non-UTF-8 argument for `vault set`".to_owned()),
        }
    }

    let name = name.ok_or_else(|| "Missing <NAME> for `vault set`".to_owned())?;
    Ok(ParsedVault::Command(VaultCommand::Set {
        vault_path,
        name,
        source: source.unwrap_or(VaultValueSource::Stdin),
    }))
}

fn parse_list(args: &[OsString]) -> Result<ParsedVault, String> {
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_PATH);
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedVault::Help),
            Some("--vault") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --vault".to_owned())?;
                vault_path = PathBuf::from(val);
                idx += 2;
            }
            other => {
                return Err(format!(
                    "Unrecognized option for `vault list`: {:?}",
                    other.unwrap_or("<non-utf8>")
                ));
            }
        }
    }
    Ok(ParsedVault::Command(VaultCommand::List { vault_path }))
}

fn parse_remove(args: &[OsString]) -> Result<ParsedVault, String> {
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_PATH);
    let mut name: Option<String> = None;
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(ParsedVault::Help),
            Some("--vault") => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing path for --vault".to_owned())?;
                vault_path = PathBuf::from(val);
                idx += 2;
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(format!("Unrecognized option for `vault remove`: {flag}"));
            }
            Some(pos) => {
                if name.is_some() {
                    return Err(format!(
                        "Unexpected extra argument for `vault remove`: {pos}"
                    ));
                }
                validate_secret_name(pos).map_err(|e| e.to_string())?;
                name = Some(pos.to_owned());
                idx += 1;
            }
            None => return Err("Non-UTF-8 argument for `vault remove`".to_owned()),
        }
    }
    let name = name.ok_or_else(|| "Missing <NAME> for `vault remove`".to_owned())?;
    Ok(ParsedVault::Command(VaultCommand::Remove {
        vault_path,
        name,
    }))
}

pub(super) async fn execute(cmd: VaultCommand) -> RunResult {
    match cmd {
        VaultCommand::Set {
            vault_path,
            name,
            source,
        } => {
            let value = match source {
                VaultValueSource::FromEnv(env_name) => {
                    let raw = std::env::var(&env_name).map_err(|_| {
                        format!("Environment variable {env_name:?} is not set for `vault set`")
                    })?;
                    SecretString::new(raw)
                }
                VaultValueSource::Literal(secret) => secret,
                VaultValueSource::Stdin => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    let trimmed = buf.trim_end_matches(['\r', '\n']).to_owned();
                    SecretString::new(trimmed)
                }
            };
            let mut vault = EncryptedVaultProvider::open_from_env(&vault_path)?;
            vault.set_secret(&name, value)?;
            println!(
                "Stored encrypted secret {name:?} in {} (key source: {VAULT_KEY_ENV}).",
                vault_path.display()
            );
            Ok(())
        }
        VaultCommand::List { vault_path } => {
            let vault = EncryptedVaultProvider::open_from_env(&vault_path)?;
            let names = vault.list_names()?;
            if names.is_empty() {
                println!("Vault {} contains no secrets.", vault_path.display());
            } else {
                for name in names {
                    println!("{name}");
                }
            }
            Ok(())
        }
        VaultCommand::Remove { vault_path, name } => {
            let mut vault = EncryptedVaultProvider::open_from_env(&vault_path)?;
            if vault.remove_secret(&name)? {
                println!("Removed secret {name:?} from {}.", vault_path.display());
            } else {
                println!(
                    "Secret {name:?} was not present in {}.",
                    vault_path.display()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_vault_subcommands_and_rejects_invalid_secret_names() {
        assert_eq!(
            parse(&os(&["list", "--vault", "my.enc"])).unwrap(),
            ParsedVault::Command(VaultCommand::List {
                vault_path: PathBuf::from("my.enc"),
            })
        );
        assert_eq!(
            parse(&os(&["set", "API_KEY", "--from-env", "MY_KEY"])).unwrap(),
            ParsedVault::Command(VaultCommand::Set {
                vault_path: PathBuf::from(DEFAULT_VAULT_PATH),
                name: "API_KEY".into(),
                source: VaultValueSource::FromEnv("MY_KEY".into()),
            })
        );
        assert!(parse(&os(&["set", "bad-name", "--from-env", "X"])).is_err());
        assert!(parse(&os(&["set", "API_KEY", "--from-env", "A", "--value", "B"])).is_err());
    }
}
