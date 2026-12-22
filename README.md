# hbrs — Rust SDK for Harambee Protocol

Official async Rust client library for the [Harambee Protocol](https://github.com/harambeeprotocolke).

## Install

Add to your `Cargo.toml`:

```toml
[dependencies]
harambee-sdk = { git = "https://github.com/harambeeprotocolke/hbrs" }
tokio = { version = "1", features = ["full"] }
```

## Quick Start

```rust
use harambee_sdk::HarambeeClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = HarambeeClient::new("https://node.harambee.net");

    // Deploy a process with 3 mothers
    let deploy = client.deploy(
        Some("my-process"),
        3,
        Some(vec!["node1-addr".into(), "node2-addr".into()]),
    ).await?;
    println!("Deployed: {}", deploy.txid);

    // Submit a transaction (routed to the process's primary mother)
    let resp = client.submit(&deploy.txid, "set greeting=Hello", 1_000_000_000_000_000).await?;
    println!("TX: {}", resp.id);

    // Wait for confirmation
    let confirmed = client.wait_committed(&resp.id, std::time::Duration::from_secs(30)).await?;
    assert!(confirmed);
    println!("✅ Confirmed!");

    Ok(())
}
```

## API Reference

### Constructors

| Function | Description |
|----------|-------------|
| `HarambeeClient::new(base_url: &str) -> Self` | Create a new client. Accepts self-signed certs for local development. |
| `HarambeeClient::with_client(base_url: &str, http: reqwest::Client) -> Self` | Create a client with a custom `reqwest::Client` |

### Client Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `primary(process_id)` | `Result<PrimaryInfo>` | Resolve the process's primary mother route |
| `submit(process, data, fee)` | `Result<SubmitResponse>` | Submit a transaction (routes to the primary, follows one 421) |
| `submit_full(&SubmitRequest)` | `Result<SubmitResponse>` | Submit with the full request record (optional `request_id`, priority, children) |
| `deploy(id, children, mothers)` | `Result<DeployResponse>` | Deploy a new process |
| `deploy_full(&DeployRequest)` | `Result<DeployResponse>` | Deploy with the full spawn record (name, module format, fee policy, autoscaler bounds) |
| `submit_tx(&msg, fee, request_id)` | `Result<TxResponse>` | Post a pre-signed message to `POST /api/v1/tx` |
| `tx_status(msg_id, process_id)` | `Result<TxStatus>` | Check tx status |
| `wait_committed(msg_id, timeout)` | `Result<bool>` | Poll until committed |
| `status()` | `Result<NodeStatus>` | Get node status |
| `state(process_id)` | `Result<String>` | Get state fingerprint |
| `read_key(process, key, &ReadOptions)` | `Result<KeyResponse>` | Fetch a value with a Merkle proof and verify it locally |
| `registry()` | `Result<Registry>` | Fetch the mesh-wide process registry |
| `mothers_who(process_id)` | `Result<Vec<MotherInfo>>` | List mothers |
| `add_mother(process_id, addr)` | `Result<()>` | Add mother dynamically |
| `remove_mother(process_id, addr)` | `Result<()>` | Remove mother dynamically |
| `mempool_pending(process_id)` | `Result<Vec<PendingEntry>>` | List pending txs |
| `burst_drain()` | `Result<()>` | Trigger immediate drain |
| `shutdown()` | `Result<ShutdownResponse>` | Graceful shutdown with mempool transfer |
| `peers()` | `Result<PeerList>` | Get peer list |
| `mem_stats()` | `Result<serde_json::Value>` | Get memory stats |

### Verified reads

```rust
use harambee_sdk::{HarambeeClient, ReadOptions};

let client = HarambeeClient::new("https://node.harambee.net");
let opts = ReadOptions {
    wallet: Some("hb1...".into()),  // optional: paying wallet (X-HB-Wallet)
    read_pass: None,                // optional: signed read pass (X-HB-ReadPass)
    node_id: None,                  // optional: O(1) routing hint
};
let res = client.read_key("hb", "greeting", &opts).await?;
println!("present={} value={:?}", res.present, res.value);

let reg = client.registry().await?;
println!("{:?}", reg.entries);
```

`read_key` verifies the sparse-Merkle proof and binds the value to the proven
value before returning. An absent key is a valid non-inclusion proof
(`present == false`), not an error. API failures return `SdkError::Api` with
`status`, `path`, and `body`. `verify_proof` checks a proof without a client.

### Retry helper

```rust
use harambee_sdk::{submit_with_retry, RetryConfig};

let (id, committed) = submit_with_retry(
    &client,
    "hb",
    "set greeting=Hello",
    1_000_000_000_000_000,
    Some(RetryConfig {
        timeout: std::time::Duration::from_secs(30),
        poll_interval: std::time::Duration::from_millis(500),
        max_retries: 3,
    }),
).await?;
println!("{id} committed={committed}");
```

`submit_with_retry` submits once and only polls for status — it never submits a
second time.

## Primary routing and safe retries

A process's writes are owned by exactly one node: its **primary mother**.
`submit()` resolves `GET /primary`, posts there with a generated `request_id`,
and returns after the node accepts the write. If the node answers `421
Misdirected Request`, the SDK follows `primary_id`/`primary_url` **once**,
resubmitting the same request id — it never fans out to several mothers, which
is what turns one logical submission into two executions.

Use `wait_committed` or `submit_with_retry` for confirmation. Set
`SubmitRequest::request_id` when retrying one logical submission yourself.

## License

MIT
