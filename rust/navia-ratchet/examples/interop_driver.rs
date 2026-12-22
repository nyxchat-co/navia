//! Interop driver for tests/interop: reads one JSON request per line from stdin, writes one JSON
//! response per line to stdout. The protocol is in tests/interop/README.md.

use std::io::{BufRead, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use navia_ratchet::{AccountBlob, PeerBundle, RatchetEngine, SessionBlob};
use serde_json::{json, Value};

fn b64(value: &Value, key: &str) -> Vec<u8> {
    STANDARD
        .decode(value[key].as_str().expect("field is missing"))
        .expect("field is not base64")
}

fn key32(bytes: Vec<u8>) -> [u8; 32] {
    bytes.try_into().expect("key is not 32 bytes")
}

#[derive(Default)]
struct Driver {
    engine: Option<RatchetEngine>,
    account: Option<AccountBlob>,
    session: Option<SessionBlob>,
}

impl Driver {
    fn handle(&mut self, req: &Value) -> Result<Value, String> {
        let op = req["op"].as_str().ok_or("no op")?;
        if op == "new" {
            self.engine = Some(RatchetEngine::new(key32(b64(req, "key"))));
            return Ok(json!({}));
        }
        let engine = self.engine.as_ref().ok_or("no engine")?;
        let code = |e: navia_ratchet::RatchetError| e.code().to_string();
        match op {
            "account" => {
                let account = engine.new_account().map_err(code)?;
                let ik = engine.identity_key(&account).map_err(code)?;
                self.account = Some(account);
                Ok(json!({ "ik": STANDARD.encode(ik) }))
            }
            "bundle" => {
                let account = self.account.as_ref().ok_or("no account")?;
                let bundle = engine.bundle(account).map_err(code)?;
                self.account = Some(bundle.account);
                Ok(json!({
                    "ik": STANDARD.encode(bundle.ik),
                    "otk": STANDARD.encode(bundle.otk),
                    "kem": STANDARD.encode(&bundle.kem),
                    "caps": bundle.caps,
                }))
            }
            "start" => {
                let account = self.account.as_ref().ok_or("no account")?;
                let kem = b64(req, "kem");
                let session = engine
                    .start_outbound(
                        account,
                        &PeerBundle {
                            ik: key32(b64(req, "ik")),
                            otk: key32(b64(req, "otk")),
                            kem: &kem,
                            caps: req["caps"].as_u64().ok_or("no caps")? as u8,
                        },
                    )
                    .map_err(code)?;
                self.session = Some(session);
                Ok(json!({}))
            }
            "encrypt" => {
                let session = self.session.as_ref().ok_or("no session")?;
                let pt = req["pt"].as_str().ok_or("no pt")?;
                let sent = engine.encrypt(session, pt.as_bytes()).map_err(code)?;
                let epoch = engine.pq_epoch(&sent.session).map_err(code)?;
                self.session = Some(sent.session);
                Ok(json!({ "ct": STANDARD.encode(&sent.ct), "epoch": epoch }))
            }
            "decrypt" => {
                let ct = b64(req, "ct");
                let (session, plaintext) = match &self.session {
                    Some(session) => {
                        let got = engine.decrypt(session, &ct).map_err(code)?;
                        (got.session, got.plaintext)
                    }
                    None => {
                        let account = self.account.as_ref().ok_or("no account")?;
                        let pinned = req["peer_ik"]
                            .is_string()
                            .then(|| key32(b64(req, "peer_ik")));
                        let got = engine.accept_inbound(account, pinned, &ct).map_err(code)?;
                        self.account = Some(got.account);
                        (got.session, got.plaintext)
                    }
                };
                let epoch = engine.pq_epoch(&session).map_err(code)?;
                self.session = Some(session);
                let pt = String::from_utf8_lossy(&plaintext).into_owned();
                Ok(json!({ "pt": pt, "epoch": epoch }))
            }
            "epoch" => {
                let session = self.session.as_ref().ok_or("no session")?;
                Ok(json!({ "epoch": engine.pq_epoch(session).map_err(code)? }))
            }
            "pickle" => Ok(json!({
                "session": self.session.as_ref().map(|s| STANDARD.encode(s.as_bytes())),
                "account": self.account.as_ref().map(|a| STANDARD.encode(a.as_bytes())),
            })),
            "restore" => {
                self.session = req["session"]
                    .is_string()
                    .then(|| SessionBlob::from_bytes(b64(req, "session")));
                self.account = req["account"]
                    .is_string()
                    .then(|| AccountBlob::from_bytes(b64(req, "account")));
                Ok(json!({}))
            }
            _ => Err(format!("unknown op {op}")),
        }
    }
}

fn main() {
    let mut driver = Driver::default();
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let req: Value = serde_json::from_str(&line).expect("request is not JSON");
        let res = match driver.handle(&req) {
            Ok(value) => value,
            Err(error) => json!({ "error": error }),
        };
        writeln!(out, "{res}").expect("stdout");
        out.flush().expect("stdout");
    }
}
