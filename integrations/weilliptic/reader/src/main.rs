mod evidence;
mod live;
mod receipts;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::io::{self, Read};
use std::process::ExitCode;

const HELP: &str = "vai-reader report FILE|- [--snapshot FILE] [--anchor FILE]
vai-reader receipts FILE|-
vai-reader testnet HTTPS_ORIGIN PUBLISHER TOPIC [REPORT [--anchor FILE]]
Report mode reads local simulation evidence. Receipts checks signed file tool calls offline.
Testnet mode sends unsigned view queries.
Exit 0 = consistent, 1 = evidence mismatch, 2 = input or transport error.";

fn load(path: &str) -> Result<Value> {
    let input: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(std::fs::File::open(path).context("cannot open input")?)
    };
    let mut bytes = Vec::new();
    const LIMIT: u64 = 16 * 1024 * 1024;
    input.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "input exceeds 16 MiB");
    Ok(serde_json::from_slice(&bytes)?)
}

fn audit(
    path: &str,
    contract: &str,
    view: Option<&Value>,
    anchor: Option<&Value>,
    source: &str,
) -> Result<Value> {
    let report = load(path)?;
    // "Save run JSON" bundles both sides with the pre-export capture.
    // Ignore the previously computed reader output and the baseline verdict.
    // An explicit second read always takes precedence over a bundled capture.
    if report.get("integrated").is_some() {
        let row = &report["integrated"];
        ensure!(row["case"] == report["case"], "mismatched comparison case");
        if view.is_none() {
            let full = report
                .get("snapshot")
                .context("missing comparison capture")?;
            return Ok(evidence::check(
                row,
                contract,
                Some(full),
                anchor,
                "bundled local capture",
            ));
        }
        return Ok(evidence::check(row, contract, view, anchor, source));
    }
    let one = |row: &Value| evidence::check(row, contract, view, anchor, source);
    if let Some(list) = report.as_array() {
        ensure!(!list.is_empty(), "empty report");
        ensure!(
            list.len() == 1 || (view.is_none() && anchor.is_none()),
            "expected a single case for comparison"
        );
        Ok(Value::Array(list.iter().map(one).collect()))
    } else {
        ensure!(report.is_object(), "expected a case or list of cases");
        Ok(one(&report))
    }
}

fn run(args: &[String]) -> Result<Value> {
    if let [cmd, path] = args
        && cmd == "receipts"
    {
        return Ok(receipts::check(&load(path)?));
    }
    let (args, anchor) = match args {
        [rest @ .., flag, path] if flag == "--anchor" => (rest, Some(load(path)?)),
        _ => (args, None),
    };
    match args {
        [cmd, path, opts @ ..] if cmd == "report" => {
            let view = match opts {
                [] => None,
                [flag, file] if flag == "--snapshot" => Some(load(file)?),
                _ => bail!(HELP),
            };
            let source = if view.is_some() {
                "local stream capture"
            } else {
                "local export"
            };
            audit(
                path,
                evidence::LOCAL,
                view.as_ref(),
                anchor.as_ref(),
                source,
            )
        }
        [cmd, _, contract, topic, other @ ..] if cmd == "testnet" && other.len() <= 1 => {
            ensure!(
                !other.is_empty() || anchor.is_none(),
                "anchor requires a matching report"
            );
            let view = live::run(&args[1..4])?;
            if let Some(path) = other.first() {
                audit(
                    path,
                    contract,
                    Some(&view),
                    anchor.as_ref(),
                    "testnet Publisher",
                )
            } else {
                let result = evidence::snapshot(&view, contract, topic);
                Ok(
                    json!({"ok":result.is_ok(),"source":"testnet Publisher","topic":topic,"contract":contract,
                    "count":view["count"],"head":view["head"],"records":view["records"],
                    "reason":result.err().map_or_else(|| "Stream linkage only. No application evidence checked.".to_string(),|e|e.to_string())}),
                )
            }
        }
        _ => bail!(HELP),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] || args == ["-h"] {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(result) => {
            let good = |v: &Value| v["ok"] == true;
            let ok = result
                .as_array()
                .map_or_else(|| good(&result), |a| a.iter().all(good));
            println!("{result}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("vai-reader: {err:#}");
            ExitCode::from(2)
        }
    }
}
