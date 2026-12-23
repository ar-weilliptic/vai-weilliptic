//! Checks for the single-use, two-agent VAI demo protocol. No Python callbacks,
//! settlement logic or dependence on the provider's verdict or reported store.
use anyhow::{Context, Result, bail, ensure};
use k256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashSet;
use weilstream_core::{Payload, StreamRecord, genesis_hash, sha3_hex};

pub const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub(crate) fn string<'a>(obj: &'a Value, key: &str) -> Result<&'a str> {
    obj[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing {key}"))
}

fn canonical(value: &Value) -> Result<Vec<u8>> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    Ok(serde_json::to_vec(&sorted)?)
}

pub(crate) fn vai_hash(obj: &Value) -> Result<String> {
    Ok(format!("0x{:x}", Keccak256::digest(canonical(obj)?)))
}

pub(crate) fn lower_hex(s: &str, size: usize) -> bool {
    s.len() == size
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// A read-only replay authenticates the historical message. Ingress freshness
// is the responsibility of the tool when the command is originally received.
pub(crate) fn authenticate<'a>(
    event: &'a Value,
    address: &str,
    kind: &str,
    sid: &str,
    parent: &str,
) -> Result<&'a Value> {
    let body = &event["body"];
    let data = &body["data"];
    let h = &event["headers"];
    ensure!(
        data.is_object() && *body == json!({"kind":kind,"session":sid,"parent":parent,"data":data}),
        "wrong {kind} binding"
    );
    let encoded = canonical(body)?;
    ensure!(
        encoded.is_ascii(),
        "only the ASCII demo schema is supported"
    );
    let hash = hex::encode(Sha256::digest(encoded));
    let key = VerifyingKey::from_sec1_bytes(&hex::decode(string(event, "key")?)?)?;
    let short = hex::encode(Sha256::digest(key.to_encoded_point(false).as_bytes()));
    ensure!(
        address.ends_with(&short) && h["X-Wallet-Address"] == short,
        "wrong {kind} key"
    );
    let message = string(h, "X-Message")?;
    let expected = json!({
        "address":address,"body_sha256":hash,
        "nonce":string(h,"X-Nonce")?,"timestamp":string(h,"X-Timestamp")?,
        "trace":{"trace_id":sid,"parent_id":parent}
    });
    ensure!(
        h["X-Body-SHA256"] == hash
            && h["X-Weil-Trace-Id"] == sid
            && h["X-Weil-Trace-Parent-Id"] == parent
            && serde_json::from_str::<Value>(message)? == expected,
        "unbound {kind} headers"
    );
    let sig = Signature::from_slice(&hex::decode(string(h, "X-Signature")?)?)?;
    key.verify(message.as_bytes(), &sig)
        .with_context(|| format!("invalid {kind} signature"))?;
    Ok(data)
}

// The SDK's walk_chain by itself would trust the first predecessor and the
// stored payload_hash. Recompute both starting at the named publisher/topic.
pub fn chain(
    contract: &str,
    topic: &str,
    records: &Value,
    count: &Value,
    head: &Value,
) -> Result<Vec<StreamRecord>> {
    let rows = records.as_array().context("missing stream records")?;
    ensure!(
        (1..=128).contains(&rows.len()) && count.as_u64() == Some(rows.len() as u64),
        "record count mismatch"
    );
    let mut previous = genesis_hash(contract, topic);
    let mut parsed = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let record: StreamRecord = serde_json::from_value(row.clone())?;
        ensure!(json!(record) == *row, "unexpected record fields at {i}");
        ensure!(
            record.topic == topic && record.seq == i as u64 && record.prev_entry_hash == previous,
            "wrong topic, offset or predecessor at {i}"
        );
        ensure!(
            !record.publisher.is_empty()
                && !record.txn_id.is_empty()
                && !record.block_timestamp.is_empty(),
            "missing transaction fields at {i}"
        );
        let Payload::Inline(raw) = &record.payload else {
            bail!("external payload at {i}")
        };
        ensure!(
            sha3_hex(raw.as_bytes()) == record.payload_hash
                && record.recompute_entry_hash() == record.entry_hash,
            "bad payload or entry hash at {i}"
        );
        previous.clone_from(&record.entry_hash);
        parsed.push(record);
    }
    ensure!(head == &previous, "stream head mismatch");
    Ok(parsed)
}

pub fn snapshot(view: &Value, contract: &str, topic: &str) -> Result<()> {
    ensure!(
        view["contract"] == contract && view["topic"] == topic,
        "wrong snapshot contract or topic"
    );
    chain(
        contract,
        topic,
        &view["records"],
        &view["count"],
        &view["head"],
    )?;
    Ok(())
}

fn audit(row: &Value, contract: &str, view: Option<&Value>, anchor: Option<&Value>) -> Result<()> {
    let commitment = &row["commitment"];
    let pins = &row["pins"];
    if let Some(a) = anchor {
        ensure!(
            a["pins"] == *pins && a["commitment"] == *commitment && a["contract"] == contract,
            "external trust anchor mismatch"
        );
    }
    let mut addresses = HashSet::new();
    for role in ["planner", "worker", "tool", "witness"] {
        let pin = string(pins, role)?;
        ensure!(
            lower_hex(pin, 72) && addresses.insert(pin),
            "expected distinct wallet pins"
        );
    }
    let sid = string(commitment, "session_id")?;
    let id = sid.strip_prefix("0x").context("bad session id")?;
    ensure!(lower_hex(id, 64), "bad session id");
    let topic = format!("vai-{id}");
    let trace = &row["trace"];
    let [root, report] = trace.as_array().context("missing trace")?.as_slice() else {
        bail!("expected two VAI actions")
    };
    let job = &root["args"];
    let job_id = string(job, "id")?;
    ensure!(
        lower_hex(job_id, 32)
            && root["tool"] == "delegate"
            && root["metadata"]["action_id"] == job_id
            && root["result"] == "accepted"
            && root["session_id"] == sid
            && root["seq"] == 1
            && report["tool"] == "delegation_evidence"
            && report["args"] == json!({"id":job_id})
            && report["session_id"] == sid
            && report["seq"] == 2,
        "unbound VAI actions"
    );
    ensure!(
        commitment["n_actions"] == 2 && commitment["trace_hash"] == vai_hash(trace)?,
        "VAI trace commitment mismatch"
    );
    let evidence = &report["result"];
    let exported = &evidence["records"];
    let close = authenticate(
        &evidence["checkpoint"],
        string(pins, "witness")?,
        "close",
        sid,
        job_id,
    )?;
    ensure!(close["topic"] == topic, "wrong checkpoint topic");
    let n = exported.as_array().context("missing export")?.len();
    if let Some(full) = view {
        snapshot(full, contract, &topic)?;
        ensure!(
            full["count"] == close["count"] && full["head"] == close["head"],
            "snapshot and witness disagree"
        );
        ensure!(
            full["count"] == n,
            "export contains {n} of {} observed records",
            full["count"]
        );
        ensure!(
            full["records"] == *exported,
            "export differs from independent read"
        );
    }
    ensure!(
        close["count"] == n,
        "export contains {n} of {} witnessed records",
        close["count"]
    );
    ensure!(
        matches!(n, 4 | 5),
        "expected 4 events and at most one blocked retry"
    );
    let records = chain(contract, &topic, exported, &close["count"], &close["head"])?;
    let mut events = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let Payload::Inline(raw) = &r.payload else {
            bail!("expected inline data")
        };
        let event: Value = serde_json::from_str(raw)?;
        ensure!(
            canonical(&event)? == raw.as_bytes(),
            "noncanonical event at {i}"
        );
        let stage = ["handoff", "request", "decision", "result", "replay"][i];
        let role = ["planner", "worker", "tool", "tool", "tool"][i];
        let pin = string(pins, role)?;
        ensure!(
            event["body"]["kind"] == stage,
            "wrong publication order at offset {i}, expected {stage}"
        );
        ensure!(r.publisher == pin, "wrong publisher at {stage}");
        let parent = match i {
            0 => job_id.to_string(),
            4 => vai_hash(&events[1])?,
            _ => vai_hash(&events[i - 1])?,
        };
        authenticate(&event, pin, stage, sid, &parent)?;
        events.push(event);
    }
    let data = |i: usize| &events[i]["body"]["data"];
    let grant = data(0);
    ensure!(
        grant == data(1)
            && grant["operation"] == "write"
            && grant["worker"] == pins["worker"]
            && grant["tool"] == pins["tool"]
            && grant.as_object().is_some_and(|o| o.len() == 5)
            && job["command_hash"] == vai_hash(grant)?,
        "unbound command or worker request"
    );
    let target = string(grant, "target")?;
    let value = string(grant, "value")?;
    let policy = data(2);
    let delegate = policy["delegate.demo"]
        .as_bool()
        .context("missing delegation decision")?;
    let write = policy["write.demo"]
        .as_bool()
        .context("missing write decision")?;
    let (decision, result) = if delegate && write {
        (
            "allow",
            json!({"target":target,"status":"written","value":value}),
        )
    } else {
        (
            "deny",
            json!({"target":target,"status":"blocked","value":null}),
        )
    };
    ensure!(
        policy["decision"] == decision && data(3) == &result,
        "decision and observed result disagree"
    );
    if n == 5 {
        ensure!(
            data(4) == &json!({"reason":"grant already consumed","status":"blocked"}),
            "retry was not blocked"
        );
    }
    Ok(())
}

pub fn check(
    row: &Value,
    contract: &str,
    view: Option<&Value>,
    anchor: Option<&Value>,
    source: &str,
) -> Value {
    let result = audit(row, contract, view, anchor);
    let evidence = &row["trace"][1]["result"];
    let close = &evidence["checkpoint"]["body"]["data"];
    json!({
        "case": row["case"], "ok":result.is_ok(), "source":source,
        "reason": result.err().map_or_else(|| "Signed evidence and stream order verified".to_string(),|e| format!("{e:#}")),
        "trust": if anchor.is_some() {"external pins and commitment"} else {"report-supplied pins and commitment"},
        "exported":evidence["records"].as_array().map(Vec::len),"witnessed":close["count"],
        "observed":view.map(|v| &v["count"]), "topic":close["topic"],"head":close["head"]
    })
}
