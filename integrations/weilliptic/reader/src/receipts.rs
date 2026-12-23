//! Authenticate the three file calls in scripts/demo_agent.py. The export
//! supplies its own pins. This does not adjudicate VAI or inspect a filesystem.
use crate::evidence::{authenticate, lower_hex, string, vai_hash};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::HashSet;

const STAGES: [(&str, &str); 3] = [
    ("planner", "handoff"),
    ("worker", "request"),
    ("tool", "result"),
];
const CALLS: [&str; 3] = ["delete_file", "delete_file", "read_file"];

fn check_call(seq: usize, tool: &str, action: &Value, data: &[&Value]) -> Result<()> {
    let target = string(&action["args"], "target")?;
    let request = json!({"seq":seq, "tool":tool, "target":target});
    ensure!(
        action["tool"] == tool
            && action["args"] == json!({"target":target})
            && data[0] == &request
            && data[1] == &request,
        "handoff or request differs from VAI action {seq}"
    );
    let result = string(action, "result")?;
    let read = tool == "read_file";
    ensure!(
        (read || result == format!("deleted {target}"))
            && data[2]
                == &json!({
                    "seq":seq, "tool":tool, "target":target, "result":result,
                    "before":true, "after":read, "readback":read.then_some(result)
                }),
        "tool observation disagrees with VAI action {seq} or expected file state"
    );
    Ok(())
}

fn verify(report: &Value, verified: &mut usize) -> Result<()> {
    let sid = string(report, "session")?;
    ensure!(
        sid.strip_prefix("0x").is_some_and(|id| lower_hex(id, 64)),
        "invalid session"
    );
    let pins = &report["pins"];
    let mut seen = HashSet::new();
    for (role, _) in STAGES {
        let address = string(pins, role)?;
        ensure!(
            lower_hex(address, 72) && address.starts_with("00000000") && seen.insert(address),
            "expected three distinct local wallet pins"
        );
    }
    let events = report["events"]
        .as_array()
        .context("missing file receipts")?;
    let trace = report["trace"].as_array().context("missing VAI trace")?;
    ensure!(
        events.len() == CALLS.len() * STAGES.len() && trace.len() == CALLS.len() + 2,
        "expected nine receipts and five VAI actions"
    );
    for (i, action) in trace.iter().enumerate() {
        ensure!(
            action["seq"] == i + 1 && action["session_id"] == sid,
            "wrong VAI sequence or session at action {}",
            i + 1
        );
    }
    // The standing grant and authorization precede the observed calls. Only
    // the three file actions have signed handoffs, requests and results.
    ensure!(
        trace[0]["tool"] == "user_grant" && trace[1]["tool"] == "user_authorization",
        "unexpected VAI preamble"
    );
    let mut parent = sid.to_owned();
    for (i, tool) in CALLS.into_iter().enumerate() {
        let seq = i + 3;
        let mut data = Vec::with_capacity(STAGES.len());
        for (role, kind) in STAGES {
            let event = &events[*verified];
            let pin = string(pins, role)?;
            let body = authenticate(event, pin, kind, sid, &parent)
                .with_context(|| format!("action {seq} {kind}"))?;
            data.push(body);
            parent = vai_hash(event)?;
            *verified += 1;
        }
        check_call(seq, tool, &trace[seq - 1], &data)?;
    }
    Ok(())
}

pub fn check(report: &Value) -> Value {
    let mut verified = 0;
    let result = verify(report, &mut verified);
    json!({
        "ok":result.is_ok(), "verified":verified, "session":report["session"].as_str(),
        "reason":match result {
            Ok(()) => "Nine signatures match three VAI file actions using the supplied pins".to_string(),
            Err(error) => format!("{error:#}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_results_must_match_actions_and_observed_state() {
        for (seq, tool) in [(3, "delete_file"), (5, "read_file")] {
            let read = tool == "read_file";
            let result = if read { "content\n" } else { "deleted file" };
            let action = json!({"tool":tool,"args":{"target":"file"},"result":result});
            let grant = json!({"seq":seq,"tool":tool,"target":"file"});
            let mut observed = json!({
                "seq":seq,"tool":tool,"target":"file","result":result,
                "before":true,"after":read,"readback":read.then_some(result)
            });
            let verify = |request: &Value, observation: &Value| {
                check_call(seq, tool, &action, &[&grant, request, observation])
            };
            assert!(verify(&grant, &observed).is_ok());
            let mut other = grant.clone();
            other["target"] = json!("other");
            assert!(verify(&other, &observed).is_err());
            observed["readback"] = json!("different content");
            assert!(verify(&grant, &observed).is_err());
            observed["readback"] = json!(read.then_some(result));
            observed["after"] = json!(!read);
            assert!(verify(&grant, &observed).is_err());
        }
    }
}
