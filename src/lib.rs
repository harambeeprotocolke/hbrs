//! # harambee-sdk — Rust SDK for the Harambee Protocol
//!
//! Official async Rust client for interacting with Harambee nodes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

mod smt;
pub use smt::{b64_decode, h256_from_json, proof_from_json, verify_proof, Proof};

#[derive(Error, Debug)]
pub enum SdkError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("{status} {path}: {body}")]
    Api {
        status: u16,
        path: String,
        body: String,
    },

    /// The write reached a node that is not the process's primary mother. The
    /// node did NOT sign or admit it. Resubmit to `primary_url` with the same
    /// `request_id`.
    #[error("not the primary mother for process {process}: primary is {primary_id} ({primary_url}); resubmit there")]
    NotPrimary {
        process: String,
        primary: String,
        primary_id: String,
        primary_url: String,
        self_id: String,
        self_url: String,
    },
}

pub type Result<T> = std::result::Result<T, SdkError>;

// ── H256 as hex string (API returns JSON byte arrays) ───────────────────

mod h256_hex {
    use serde::{self, Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(deserializer)?;
        match v {
            serde_json::Value::String(s) => Ok(s),
            serde_json::Value::Array(a) => {
                let hex: String = a.iter().filter_map(|x| x.as_f64().map(|f| format!("{:02x}", f as u8))).collect();
                Ok(hex)
            }
            _ => Ok(format!("{v}")),
        }
    }
}

// ── Request / Response Types ────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct SubmitRequest {
    pub process: String,
    pub data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ussd: Option<bool>,
    /// Raises the verification dial above the process's spawn-time floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubmitResponse {
    #[serde(default, with = "h256_hex")]
    pub id: String,
    #[serde(default)]
    pub msg_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DeployRequest {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mother_target: Option<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mothers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub primary_mother: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub module_format: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub auto_scale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_mothers: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_mothers: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_up_threshold: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_down_threshold: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_cooldown_sec: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_cost: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fee_policy: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeployResponse {
    #[serde(with = "h256_hex")]
    pub txid: String,
    pub fee: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TxStatus {
    pub msg_id: String,
    pub status: String,
    pub committed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeStatus {
    pub id: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub processes: serde_json::Value,
    #[serde(default)]
    pub mempool_pending: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MotherInfo {
    pub address: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    pub applied: u64,
    pub granted: u64,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub is_primary: bool,
}

/// Who the node believes a process's primary mother is. The write ingress
/// uses it to route the client to the one node allowed to sign and admit.
#[derive(Debug, Clone, Deserialize)]
pub struct PrimaryInfo {
    #[serde(default)]
    pub primary: String,
    #[serde(default)]
    pub primary_id: String,
    #[serde(default)]
    pub primary_url: String,
    #[serde(rename = "self", default)]
    pub self_id: String,
    #[serde(default)]
    pub self_url: String,
    #[serde(rename = "isSelf", default)]
    pub is_self: bool,
    #[serde(default)]
    pub applied: u64,
    #[serde(default)]
    pub granted: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PendingEntry {
    pub process: String,
    pub data: String,
    pub fee: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShutdownResponse {
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PeerList {
    pub id: String,
    pub addr: String,
    pub peers: Vec<String>,
}

// ── Client ──────────────────────────────────────────────────────────────

// ── Proof-carrying reads / registry / signed writes ─────────────────────

/// Options for a proof-carrying read.
#[derive(Debug, Clone, Default)]
pub struct ReadOptions {
    /// Paying wallet (X-HB-Wallet) — moves the caller onto the paid tier.
    pub wallet: Option<String>,
    /// Signed read pass (X-HB-ReadPass) — bypasses the anonymous quota.
    pub read_pass: Option<String>,
    /// O(1) routing hint: the responding node's id from a previous read.
    pub node_id: Option<String>,
}

/// The result of a verified, proof-carrying read.
#[derive(Debug, Clone)]
pub struct KeyResponse {
    pub key: String,
    pub value: Vec<u8>,
    pub present: bool,
    pub root: String,
    pub height: i64,
    pub node_id: Option<String>,
    pub slot: Option<u64>,
}

/// One process's registry record: config, not state.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistryEntry {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub module_id: Value,
    #[serde(default)]
    pub owner: Value,
    #[serde(default)]
    pub children: u8,
    #[serde(default)]
    pub storage_term: u8,
    #[serde(default)]
    pub mother_target: u8,
    #[serde(default)]
    pub min_mothers: u8,
    #[serde(default)]
    pub fee_policy: String,
    #[serde(default)]
    pub mothers: Vec<String>,
    #[serde(default)]
    pub primary: String,
    #[serde(default)]
    pub cfg_hash: Value,
}

/// The mesh-wide process registry view served by any node.
#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub anchor: Value,
    #[serde(default)]
    pub registry_root: Value,
    #[serde(default)]
    pub entries: Vec<RegistryEntry>,
}

/// Admission of a signed transaction (POST /api/v1/tx).
#[derive(Debug, Clone, Deserialize)]
pub struct TxResponse {
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub msg_id: String,
    #[serde(default)]
    pub error: String,
}

/// Harambee SDK client. All methods are async.
pub struct HarambeeClient {
    base_url: String,
    http: Client,
    primary_cache: Mutex<HashMap<String, (PrimaryInfo, Instant)>>,
}

const PRIMARY_CACHE_TTL: Duration = Duration::from_secs(30);

impl HarambeeClient {
    /// Create a new client. Accepts self-signed certs for local dev.
    pub fn new(base_url: &str) -> Self {
        let http = Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("failed to build HTTP client");
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
            primary_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Create with a custom reqwest::Client.
    pub fn with_client(base_url: &str, http: Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
            primary_cache: Mutex::new(HashMap::new()),
        }
    }

    // ── Transaction Submission ──────────────────────────────────────────

    /// Resolve the process's primary mother (cached for 30 seconds).
    pub async fn primary(&self, process_id: &str) -> Result<PrimaryInfo> {
        if let Ok(cache) = self.primary_cache.lock() {
            if let Some((info, at)) = cache.get(process_id) {
                if at.elapsed() < PRIMARY_CACHE_TTL {
                    return Ok(info.clone());
                }
            }
        }
        let info: PrimaryInfo = self
            .get_json(&format!("/primary?process={process_id}"))
            .await?;
        if let Ok(mut cache) = self.primary_cache.lock() {
            cache.insert(process_id.to_string(), (info.clone(), Instant::now()));
        }
        Ok(info)
    }

    /// Submit a transaction to the process's primary mother.
    ///
    /// The client pre-resolves /primary and posts there. If the node answers
    /// 421 (moved or stale cache), the write is resubmitted ONCE to the
    /// primary URL with the same request_id — never fanned out to several
    /// mothers, which is what turns one logical submission into two messages.
    pub async fn submit(&self, process: &str, data: &str, fee: u64) -> Result<SubmitResponse> {
        self.submit_full(&SubmitRequest {
            process: process.to_string(),
            data: data.to_string(),
            fee: Some(fee),
            priority: None,
            ussd: None,
            children: None,
            request_id: None,
        })
        .await
    }

    /// Submit with full control over priority and USSD flag.
    pub async fn submit_full(&self, req: &SubmitRequest) -> Result<SubmitResponse> {
        let mut req = req.clone();
        if req.request_id.as_deref().unwrap_or("").is_empty() {
            req.request_id = Some(new_request_id());
        }

        let mut base = self.base_url.clone();
        if let Ok(info) = self.primary(&req.process).await {
            if !info.is_self && !info.primary_url.is_empty() {
                base = info.primary_url.trim_end_matches('/').to_string();
            }
        }

        match self.submit_at(&base, &req).await {
            Ok(resp) => Ok(resp),
            Err(SdkError::NotPrimary {
                process,
                primary,
                primary_id,
                primary_url,
                self_id,
                self_url,
            }) if !primary_url.is_empty() && primary_url.trim_end_matches('/') != base => {
                if let Ok(mut cache) = self.primary_cache.lock() {
                    cache.insert(
                        process.clone(),
                        (
                            PrimaryInfo {
                                primary,
                                primary_id,
                                primary_url: primary_url.clone(),
                                self_id,
                                self_url,
                                is_self: false,
                                applied: 0,
                                granted: 0,
                            },
                            Instant::now(),
                        ),
                    );
                }
                self.submit_at(primary_url.trim_end_matches('/'), &req).await
            }
            Err(e) => Err(e),
        }
    }

    async fn submit_at(&self, base: &str, req: &SubmitRequest) -> Result<SubmitResponse> {
        let mut resp: SubmitResponse = self
            .post_json_at(base, "/api/v1/submit?async=1", req)
            .await?;
        if let Some(msg_id) = resp.msg_id.take() {
            if !msg_id.is_empty() {
                resp.id = msg_id;
            }
        }
        if resp.id.is_empty() {
            return Err(SdkError::Api {
                status: 0,
                path: "/api/v1/submit".to_string(),
                body: "node returned no message id".to_string(),
            });
        }
        Ok(resp)
    }

    // ── Process Deployment ──────────────────────────────────────────────

    /// Deploy a new process. If id is None, one is auto-generated.
    pub async fn deploy(
        &self,
        id: Option<&str>,
        children: u8,
        mothers: Option<Vec<String>>,
    ) -> Result<DeployResponse> {
        self.deploy_full(&DeployRequest {
            id: id.unwrap_or("").to_string(),
            children: Some(children),
            mothers: mothers.unwrap_or_default(),
            ..Default::default()
        })
        .await
    }

    /// Deploy with the full spawn record (name, module format, fee policy,
    /// autoscaler bounds).
    pub async fn deploy_full(&self, req: &DeployRequest) -> Result<DeployResponse> {
        self.post_json("/api/v1/deploy", req).await
    }

    // ── Transaction Status ──────────────────────────────────────────────

    /// Check if a transaction has been committed.
    pub async fn tx_status(&self, msg_id: &str, process_id: Option<&str>) -> Result<TxStatus> {
        let mut path = format!("/tx/status?id={msg_id}");
        if let Some(pid) = process_id {
            path += &format!("&process={pid}");
        }
        self.get_json(&path).await
    }

    /// Poll until committed or timeout expires.
    pub async fn wait_committed(&self, msg_id: &str, timeout: Duration) -> Result<bool> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let status = self.tx_status(msg_id, None).await?;
            if status.committed {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Ok(false)
    }

    // ── Node Status ─────────────────────────────────────────────────────

    /// Fetch the node's live status.
    pub async fn status(&self) -> Result<NodeStatus> {
        self.get_json("/api/v1/status").await
    }

    /// Fetch a process's state fingerprint. This endpoint is LOCAL by design:
    /// it reports the state this node replicates and a non-mother answers 503.
    /// For a read that works on any node and is verified client-side, use
    /// [`read_key`](Self::read_key).
    pub async fn state(&self, process_id: &str) -> Result<String> {
        let res: serde_json::Value = self.get_json(&format!("/api/v1/state/{process_id}")).await?;
        Ok(res["fingerprint"]
            .as_str()
            .unwrap_or("")
            .to_string())
    }

    /// Fetch one state value with its Merkle proof and verify it locally.
    ///
    /// Works on any node: a non-mother forwards the read one hop to the
    /// process's primary mother. The proof is checked against the root the
    /// response claims, and the returned value is bound to the proven value, so
    /// the server cannot lie about it.
    pub async fn read_key(
        &self,
        process: &str,
        key: &str,
        opts: &ReadOptions,
    ) -> Result<KeyResponse> {
        let mut path = format!(
            "/api/v1/key?process={}&key={}",
            urlencode(process),
            urlencode(key)
        );
        if let Some(id) = &opts.node_id {
            path += &format!("&nodeID={}", urlencode(id));
        }
        let mut req = self.http.get(format!("{}{path}", self.base_url));
        if let Some(w) = &opts.wallet {
            req = req.header("X-HB-Wallet", w);
        }
        if let Some(p) = &opts.read_pass {
            req = req.header("X-HB-ReadPass", p);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(SdkError::Api {
                status: status.as_u16(),
                path,
                body: text,
            });
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| SdkError::Api {
            status: 0,
            path: "/api/v1/key".to_string(),
            body: format!("JSON parse error: {e}: {text}"),
        })?;
        let err = |msg: &str| SdkError::Api {
            status: 0,
            path: "/api/v1/key".to_string(),
            body: msg.to_string(),
        };
        let proof = proof_from_json(v.get("proof").ok_or_else(|| err("read: missing proof"))?)
            .ok_or_else(|| err("read: malformed proof"))?;
        let root = h256_from_json(v.get("root").unwrap_or(&Value::Null))
            .ok_or_else(|| err("read: missing root"))?;
        if proof.key != key.as_bytes() {
            return Err(err("read: proof is for a different key"));
        }
        if proof.root != root || !verify_proof(&proof, &root) {
            return Err(err("read: proof failed verification"));
        }
        let value = b64_decode(v.get("value").and_then(|x| x.as_str()).unwrap_or(""));
        if proof.present {
            if value != proof.value {
                return Err(err("read: value does not match the proof"));
            }
        } else if !value.is_empty() {
            return Err(err("read: non-inclusion proof carried a value"));
        }
        Ok(KeyResponse {
            key: v
                .get("key")
                .and_then(|x| x.as_str())
                .unwrap_or(key)
                .to_string(),
            value,
            present: proof.present,
            root: hex32(&root),
            height: v.get("height").and_then(|x| x.as_i64()).unwrap_or(0),
            node_id: v
                .get("nodeId")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            slot: v.get("slot").and_then(|x| x.as_u64()),
        })
    }

    /// Fetch the mesh-wide process registry (config + mother sets). Every node
    /// can serve it, including for processes it does not replicate.
    pub async fn registry(&self) -> Result<Registry> {
        self.get_json("/registry").await
    }

    /// Post a pre-signed message to the trustless write endpoint
    /// (`POST /api/v1/tx`). `msg` is the caller-signed types.Message envelope;
    /// the node verifies the signature and admits it. Use this when the caller
    /// holds the key, instead of the node-signed [`submit`](Self::submit).
    pub async fn submit_tx(
        &self,
        msg: &Value,
        fee: u64,
        request_id: Option<&str>,
    ) -> Result<TxResponse> {
        let mut body = serde_json::json!({ "msg": msg, "fee": fee });
        if let Some(id) = request_id {
            body["request_id"] = Value::String(id.to_string());
        }
        self.post_json("/api/v1/tx", &body).await
    }

    // ── Mother Management ───────────────────────────────────────────────

    /// List all mothers for a process.
    pub async fn mothers_who(&self, process_id: &str) -> Result<Vec<MotherInfo>> {
        #[derive(Deserialize)]
        struct MothersResp { mothers: Vec<MotherInfo> }
        let resp: MothersResp = self.get_json(&format!("/mothers/who?process={process_id}")).await?;
        Ok(resp.mothers)
    }

    /// Add a mother dynamically.
    pub async fn add_mother(&self, process_id: &str, mother_addr: &str) -> Result<()> {
        let _: serde_json::Value = self
            .post_json(
                "/api/v1/add-mother",
                &serde_json::json!({
                    "process": process_id,
                    "mother": mother_addr,
                }),
            )
            .await?;
        Ok(())
    }

    /// Remove a mother dynamically.
    pub async fn remove_mother(&self, process_id: &str, mother_addr: &str) -> Result<()> {
        let _: serde_json::Value = self
            .post_json(
                "/api/v1/remove-mother",
                &serde_json::json!({
                    "process": process_id,
                    "mother": mother_addr,
                }),
            )
            .await?;
        Ok(())
    }

    // ── Mempool ─────────────────────────────────────────────────────────

    /// Get all pending transactions for a process.
    pub async fn mempool_pending(&self, process_id: &str) -> Result<Vec<PendingEntry>> {
        self.get_json(&format!("/mempool/pending?process={process_id}"))
            .await
    }

    /// Trigger immediate drain.
    pub async fn burst_drain(&self) -> Result<()> {
        let _: serde_json::Value = self.post_json("/api/v1/burst-drain", &serde_json::json!({})).await?;
        Ok(())
    }

    // ── Graceful Shutdown ───────────────────────────────────────────────

    /// Trigger graceful shutdown. Mempool transferred to secondaries.
    pub async fn shutdown(&self) -> Result<ShutdownResponse> {
        self.post_json("/shutdown", &serde_json::Value::Null)
            .await
    }

    // ── Peers ───────────────────────────────────────────────────────────

    /// Get the node's peer list.
    pub async fn peers(&self) -> Result<PeerList> {
        self.get_json("/peers").await
    }

    // ── Memory Stats ────────────────────────────────────────────────────

    /// Get memory stats.
    pub async fn mem_stats(&self) -> Result<serde_json::Value> {
        self.get_json("/api/v1/mem").await
    }

    // ── HTTP Helpers ────────────────────────────────────────────────────

    async fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T> {
        self.post_json_at(&self.base_url, path, body).await
    }

    async fn post_json_at<T: serde::de::DeserializeOwned>(
        &self,
        base: &str,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T> {
        let resp = self
            .http
            .post(format!("{}{path}", base.trim_end_matches('/')))
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            if status.as_u16() == 421 {
                #[derive(Deserialize)]
                struct NotPrimaryBody {
                    #[serde(default)]
                    error: String,
                    #[serde(default)]
                    process: String,
                    #[serde(default)]
                    primary: String,
                    #[serde(default)]
                    primary_id: String,
                    #[serde(default)]
                    primary_url: String,
                    #[serde(rename = "self", default)]
                    self_id: String,
                    #[serde(default)]
                    self_url: String,
                }
                if let Ok(np) = serde_json::from_str::<NotPrimaryBody>(&text) {
                    if np.error == "not_primary" {
                        return Err(SdkError::NotPrimary {
                            process: np.process,
                            primary: np.primary,
                            primary_id: np.primary_id,
                            primary_url: np.primary_url,
                            self_id: np.self_id,
                            self_url: np.self_url,
                        });
                    }
                }
            }
            return Err(SdkError::Api {
                status: status.as_u16(),
                path: path.to_string(),
                body: text,
            });
        }
        serde_json::from_str(&text).map_err(|e| SdkError::Api {
            status: 0,
            path: path.to_string(),
            body: format!("JSON parse error: {e}: {text}"),
        })
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let resp = self.http.get(format!("{}{path}", self.base_url)).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(SdkError::Api {
                status: status.as_u16(),
                path: path.to_string(),
                body: text,
            });
        }
        serde_json::from_str(&text).map_err(|e| SdkError::Api {
            status: 0,
            path: path.to_string(),
            body: format!("JSON parse error: {e}: {text}"),
        })
    }
}

/// Percent-encode a query-string component.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Client idempotency key: distinct across processes and calls without a new
/// dependency (nanos + pid + per-process counter).
fn new_request_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}-{:x}-{seq:x}", std::process::id())
}

// ── Submit With Retry (Scenario 2) ─────────────────────────────────────

/// Configuration for submit_with_retry.
pub struct RetryConfig {
    pub timeout: Duration,
    pub poll_interval: Duration,
    pub max_retries: u32,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(500),
            max_retries: 3,
        }
    }
}

/// Submit with automatic retry/failover (Scenario 2).
///
/// 1. Submit to primary node
/// 2. If primary is dead, discover mothers and retry on another
/// 3. Poll /tx/status for confirmation
/// 4. If not confirmed, retry on next available mother
pub async fn submit_with_retry(
    client: &HarambeeClient,
    process: &str,
    data: &str,
    fee: u64,
    config: Option<RetryConfig>,
) -> Result<(String, bool)> {
    let cfg = config.unwrap_or_default();

    // Submit is primary-routed and follows a 421 once. It never fans out: a
    // second submission of the same logical request is exactly how two
    // messages (and two executions) are created.
    let resp = client.submit(process, data, fee).await?;
    let msg_id = resp.id;

    // Poll the admitting primary; fall back to this client's base node (the
    // committed log gossips to the mesh). No second submission.
    let mut poll_url = client.base_url.clone();
    if let Ok(info) = client.primary(process).await {
        if !info.is_self && !info.primary_url.is_empty() {
            poll_url = info.primary_url.trim_end_matches('/').to_string();
        }
    }
    let poll_client = HarambeeClient::new(&poll_url);

    let deadline = std::time::Instant::now() + cfg.timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(s) = poll_client.tx_status(&msg_id, Some(process)).await {
            if s.committed {
                return Ok((msg_id, true));
            }
        }
        if poll_url != client.base_url {
            if let Ok(s) = client.tx_status(&msg_id, Some(process)).await {
                if s.committed {
                    return Ok((msg_id, true));
                }
            }
        }
        tokio::time::sleep(cfg.poll_interval).await;
    }

    Ok((msg_id, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submit_response_accepts_msg_id_and_legacy_id_forms() {
        let r: SubmitResponse = serde_json::from_str(r#"{"msg_id":"aabb"}"#).unwrap();
        assert_eq!(r.msg_id.as_deref(), Some("aabb"));
        let r: SubmitResponse = serde_json::from_str(r#"{"id":"ccdd"}"#).unwrap();
        assert_eq!(r.id, "ccdd");
        let r: SubmitResponse = serde_json::from_str(r#"{"id":[1,2,3]}"#).unwrap();
        assert_eq!(r.id, "010203");
    }

    #[test]
    fn mother_info_parses_route_fields() {
        let m: MotherInfo = serde_json::from_str(
            r#"{"address":"n1","id":"id1","url":"http://n1","applied":7,"granted":8,"is_primary":true}"#,
        )
        .unwrap();
        assert_eq!(m.url.as_deref(), Some("http://n1"));
        assert_eq!(m.id.as_deref(), Some("id1"));
        assert!(m.is_primary);
    }

    #[test]
    fn primary_info_parses_is_self_and_identity_forms() {
        let p: PrimaryInfo = serde_json::from_str(
            r#"{"primary":"n1","primary_id":"id1","primary_url":"http://n1","self":"id2","self_url":"http://n2","isSelf":false}"#,
        )
        .unwrap();
        assert!(!p.is_self);
        assert_eq!(p.primary_id, "id1");
        assert_eq!(p.self_id, "id2");
    }

    #[test]
    fn request_ids_are_unique() {
        let a = new_request_id();
        let b = new_request_id();
        assert_ne!(a, b);
        assert!(!a.is_empty());
    }
}
