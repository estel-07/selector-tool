//! Command line front end for the selector tool.

mod keccak;
mod selector;

use std::env;
use std::io::{self, BufRead};
use std::process::ExitCode;

use crate::selector::{hex_selector, SelectorIndex};

const USAGE: &str = "usage: selector-tool <signature>...
       selector-tool --stdin < signatures.txt
       selector-tool --collisions < signatures.txt

Prints the four byte selector for each Solidity function signature.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Inline,
    Stdin,
    Collisions,
}

enum Failure {
    Usage(String),
    Runtime(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            eprintln!("{message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(message)) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), Failure> {
    let mut mode = Mode::Inline;
    let mut inline = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--stdin" => mode = Mode::Stdin,
            "--collisions" => mode = Mode::Collisions,
            other if other.starts_with('-') => {
                return Err(Failure::Usage(format!("unknown flag: {other}")));
            }
            other => inline.push(other.to_string()),
        }
    }

    let signatures = match mode {
        Mode::Inline if inline.is_empty() => {
            return Err(Failure::Usage("no signature given".to_string()));
        }
        Mode::Inline => inline,
        _ => read_stdin()?,
    };

    let mut index = SelectorIndex::new();
    for signature in &signatures {
        index
            .insert(signature)
            .map_err(|err| Failure::Runtime(err.to_string()))?;
    }

    if mode == Mode::Collisions {
        report_collisions(&index);
    } else {
        for record in index.records() {
            println!("{}  {}", hex_selector(&record.selector), record.canonical);
        }
    }

    Ok(())
}

fn read_stdin() -> Result<Vec<String>, Failure> {
    let stdin = io::stdin();
    let mut signatures = Vec::new();
    for line in stdin.lock().lines() {
        let line = line.map_err(|err| Failure::Runtime(format!("cannot read stdin: {err}")))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        signatures.push(trimmed.to_string());
    }
    if signatures.is_empty() {
        return Err(Failure::Runtime("no signatures on stdin".to_string()));
    }
    Ok(signatures)
}

fn report_collisions(index: &SelectorIndex) {
    let collisions = index.collisions();
    for (selector, names) in &collisions {
        println!("{}", hex_selector(selector));
        for name in names {
            println!("  {name}");
        }
    }
    println!(
        "checked {} signature(s), {} collision group(s)",
        index.len(),
        collisions.len()
    );
}
