//! Read one dedicated testnet topic. No wallet, signing, consumer commit or
//! discovery. Only the two Publisher views from WADK's proxy.rs are reachable.

use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base32::Alphabet::Rfc4648Lower;
use flate2::{Compression, write::GzEncoder};
use reqwest::{Client, Url, multipart, redirect};
use serde_json::{Value, json};
use uuid::Uuid;
use weil_wallet::{
    contract::ContractId,
    transaction::{TransactionResult, TransactionStatus},
};
use weilstream_core::{Payload, StreamRecord};
use weilstream_sdk::proxy::TopicInfo;

struct Target {
    url: Url,
    contract: ContractId,
    pod: i32,
    topic: String,
}

impl Target {
    fn parse(args: &[String]) -> Result<Self> {
        let [origin, address, topic] = args else {
            bail!("expected HTTPS_TESTNET_ORIGIN PUBLISHER_CONTRACT TOPIC");
        };
        let mut url = Url::parse(origin).context("invalid testnet origin")?;
        // The documented cloud testnet must be passed explicitly. A DNS
        // label on a private network is a guard against operator mistakes.
        let host = url.domain().context("expected a DNS name for testnet")?;
        let canonical = url.origin().ascii_serialization();
        ensure!(
            url.scheme() == "https"
                && (canonical == "https://sentinel.weilliptic.ai"
                    || host.split(['.', '-']).any(|label| label == "testnet"))
                && origin.strip_suffix('/').unwrap_or(origin) == canonical,
            "supply a bare HTTPS testnet origin without credentials"
        );
        url.set_path("/contracts/execute_smartcontract");
        let contract = address
            .parse::<ContractId>()
            .context("invalid Publisher contract")?;
        let alphabet = Rfc4648Lower { padding: false };
        let raw = base32::decode(alphabet, address).context("bad contract id")?;
        ensure!(
            raw.len() == 36 && base32::encode(alphabet, &raw) == *address,
            "noncanonical contract id"
        );
        let pod = i32::from_be_bytes(raw[..4].try_into()?);
        ensure!(
            !topic.is_empty() && topic.len() <= 256 && !topic.chars().any(char::is_control),
            "invalid dedicated topic"
        );
        Ok(Self {
            url,
            contract,
            pod,
            topic: topic.clone(),
        })
    }
}

enum View {
    Info,
    Batch { offset: u64, limit: u64 },
}

// Rust's WeilClient.execute always signs and its SubmitTxnRequest is private.
// Follow the unsigned Python WeilClient.query_contract envelope instead.
fn unsigned(target: &Target, view: View, now: u64, salt: &str) -> Value {
    let (method, args) = match view {
        View::Info => ("topic_info", json!({"topic": target.topic})),
        View::Batch { offset, limit } => (
            "read_batch_data",
            json!({"topic": target.topic, "offset": offset, "limit": limit}),
        ),
    };
    json!({"transaction": {
        "is_xpod": false,
        "txn_header": {
            "nonce": now, "creation_time": now, "salt": salt,
            "public_key": "", "signature": "", "from_addr": "", "to_addr": "",
            "weilpod_counter": target.pod, "org": null
        },
        "verifier": {"type": "DefaultVerifier"},
        "user_txn": {
            "type": "SmartContractExecutor", "contract_address": target.contract,
            "contract_method": method, "contract_input_bytes": args.to_string(),
            "should_hide_args": true
        }
    }})
}

fn decode(result: TransactionResult) -> Result<Value> {
    // Stronger than the SDK's settled_body: refuse merely Confirmed reads.
    ensure!(
        result.status == TransactionStatus::Finalized,
        "query did not finalize"
    );
    let envelope: std::result::Result<String, Value> = serde_json::from_str(&result.txn_result)?;
    let body = envelope.map_err(|_| anyhow::anyhow!("Publisher rejected read-only query"))?;
    Ok(serde_json::from_str(&body)?)
}

async fn query(client: &Client, target: &Target, view: View) -> Result<Value> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    let request = unsigned(target, view, now, &Uuid::new_v4().to_string());
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&serde_json::to_vec(&request)?)?;
    let part = multipart::Part::bytes(gzip.finish()?)
        .file_name("transaction_data")
        .mime_str("application/octet-stream")?;
    let mut response = client
        .post(target.url.clone())
        .multipart(multipart::Form::new().part("transaction", part))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "testnet HTTP status {}",
        response.status()
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 2 * 1024 * 1024,
            "oversized testnet response"
        );
        bytes.extend_from_slice(&chunk);
    }
    decode(serde_json::from_slice(&bytes)?)
}

// Inject the view reader so all pagination and stability checks run offline.
async fn snapshot<F: Future<Output = Result<Value>>>(
    target: &Target,
    read: impl Fn(View) -> F,
) -> Result<Value> {
    let initial: TopicInfo = serde_json::from_value(read(View::Info).await?)?;
    ensure!(
        initial.topic == target.topic && initial.low_water_seq == 0,
        "wrong or trimmed topic"
    );
    let count = initial.next_seq;
    ensure!(
        (1..=128).contains(&count),
        "expected a dedicated topic with 1..128 events"
    );
    let mut records = Vec::new();
    while (records.len() as u64) < count {
        let offset = records.len() as u64;
        let limit = (count - offset).min(16);
        let page = read(View::Batch { offset, limit }).await?;
        let values = page.as_array().context("expected a Publisher batch")?;
        ensure!(
            (1..=limit as usize).contains(&values.len()),
            "missing or oversized batch"
        );
        for value in values {
            let record: StreamRecord = serde_json::from_value(value.clone())?;
            ensure!(
                record.topic == target.topic && record.seq == records.len() as u64,
                "gap or wrong topic"
            );
            ensure!(
                matches!(&record.payload, Payload::Inline(_)),
                "external payload unsupported"
            );
            ensure!(json!(record) == *value, "unexpected record fields");
            records.push(record);
        }
    }
    let last: TopicInfo = serde_json::from_value(read(View::Info).await?)?;
    ensure!(json!(initial) == json!(last), "topic changed during read");
    ensure!(
        records
            .last()
            .is_some_and(|r| r.entry_hash == last.head_entry_hash),
        "head mismatch"
    );
    // The caller independently checks genesis, payload hashes and the full chain.
    Ok(json!({
        "contract": target.contract, "topic": target.topic, "count": count,
        "head": last.head_entry_hash, "records": records
    }))
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(args: &[String]) -> Result<Value> {
    let target = Target::parse(args)?;
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    tokio::time::timeout(
        Duration::from_secs(60),
        snapshot(&target, |view| query(&client, &target, view)),
    )
    .await
    .context("testnet snapshot timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const CONTRACT: &str = "aaaaab5lvov2xk5lvov2xk5lvov2xk5lvov2xk5lvov2xk5lvov2xk5lvm";

    fn target(origin: &str) -> Result<Target> {
        Target::parse(&[origin.into(), CONTRACT.into(), "vai-test".into()])
    }

    #[test]
    fn require_explicit_testnet() {
        assert!(target("https://sentinel.weilliptic.ai").is_ok());
        assert!(target("https://testnet.example.org").is_ok());
        for url in [
            "https://sentinel.weilliptic.ai.example.org",
            "https://sentinel.weilliptic.ai:12345",
            "http://testnet.example.org",
            "https://user@testnet.example.org",
            "https://testnet.example.org/?token=value",
            "https://testnet.example.org/other",
            "https://production.example.org",
            "",
        ] {
            assert!(target(url).is_err());
        }
        assert!(Target::parse(&[]).is_err());
    }

    #[test]
    fn matches_wadk_unsigned_query() {
        let t = target("https://testnet.example.org").unwrap();
        let view = View::Batch {
            offset: 0,
            limit: 1,
        };
        // Captured offline from Python WeilClient.query_contract at the pinned
        // WADK revision with the clock and UUID fixed, transport stubbed.
        assert_eq!(
            unsigned(&t, view, 1000, "fixture"),
            json!({"transaction": {
                "is_xpod": false,
                "txn_header": {
                    "nonce": 1000, "public_key": "", "from_addr": "", "to_addr": "",
                    "signature": "", "weilpod_counter": 7, "creation_time": 1000,
                    "salt": "fixture", "org": null
                },
                "verifier": {"type": "DefaultVerifier"},
                "user_txn": {
                    "type": "SmartContractExecutor",
                    "contract_address": CONTRACT,
                    "contract_method": "read_batch_data",
                    "contract_input_bytes": r#"{"limit":1,"offset":0,"topic":"vai-test"}"#,
                    "should_hide_args": true
                }
            }})
        );
        assert_eq!(
            unsigned(&t, View::Info, 1000, "fixture")["transaction"]["user_txn"]["contract_method"],
            "topic_info"
        );
    }

    #[test]
    fn only_finalized_success_has_a_result() {
        let mut response = TransactionResult {
            status: TransactionStatus::Confirmed,
            txn_result: r#"{"Ok":"[]"}"#.into(),
            ..Default::default()
        };
        assert!(decode(response.clone()).is_err());
        response.status = TransactionStatus::Finalized;
        assert_eq!(decode(response.clone()).unwrap(), json!([]));
        response.txn_result = r#"{"Err":"denied"}"#.into();
        assert!(decode(response).is_err());
    }

    #[tokio::test]
    async fn short_pages_require_the_same_untrimmed_head_at_close() {
        let t = target("https://testnet.example.org").unwrap();
        let info = json!({
            "topic": t.topic, "next_seq": 2, "low_water_seq": 0,
            "head_entry_hash": "last", "created_at": "fixture"
        });
        let page = |seq, hash| {
            json!([{
                "topic": t.topic, "seq": seq, "payload": {"Inline": "{}"}, "payload_hash": "fixture",
                "publisher": "fixture", "txn_id": "fixture", "block_height": 1,
                "block_timestamp": "fixture", "prev_entry_hash": "fixture", "entry_hash": hash
            }])
        };
        for fault in ["none", "changed", "trimmed", "gap", "empty"] {
            let mut start = info.clone();
            let mut end = info.clone();
            let mut last = page(1, "last");
            match fault {
                "changed" => end["next_seq"] = json!(3),
                "trimmed" => start["low_water_seq"] = json!(1),
                "gap" => last[0]["seq"] = json!(2),
                "empty" => last = json!([]),
                _ => {}
            }
            let replies = RefCell::new([start, page(0, "first"), last, end].into_iter());
            let result = snapshot(&t, |_| {
                std::future::ready(Ok(replies.borrow_mut().next().unwrap()))
            })
            .await;
            assert_eq!(result.is_ok(), fault == "none", "{fault}");
        }
    }
}
