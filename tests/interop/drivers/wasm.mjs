// Interop driver on the wasm binding (wasm-pack --target nodejs). Protocol: ../README.md.
import { createInterface } from "node:readline";
import { createRequire } from "node:module";

const navia = createRequire(import.meta.url)(`${process.env.INTEROP_WASM_PKG}/navia_wasm.js`);
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const unb64 = (text) => new Uint8Array(Buffer.from(text, "base64"));

let engine = null;
let account = null;
let session = null;

function handle(req) {
  if (req.op === "new") {
    engine = new navia.RatchetEngine(unb64(req.key));
    return {};
  }
  switch (req.op) {
    case "account":
      account = engine.new_account();
      return { ik: b64(engine.identity_key(account)) };
    case "bundle": {
      const bundle = engine.bundle(account);
      account = bundle.account;
      return { ik: b64(bundle.ik), otk: b64(bundle.otk), kem: b64(bundle.kem), caps: bundle.caps };
    }
    case "start":
      session = engine.start_outbound(account, unb64(req.ik), unb64(req.otk), unb64(req.kem), req.caps);
      return {};
    case "encrypt": {
      const sent = engine.encrypt(session, new TextEncoder().encode(req.pt));
      session = sent.session;
      return { ct: b64(sent.ct), epoch: engine.pq_epoch(session) };
    }
    case "decrypt": {
      let plaintext;
      if (session) {
        const got = engine.decrypt(session, unb64(req.ct));
        session = got.session;
        plaintext = got.plaintext;
      } else {
        const got = engine.accept_inbound(account, req.peer_ik ? unb64(req.peer_ik) : undefined, unb64(req.ct));
        account = got.account;
        session = got.session;
        plaintext = got.plaintext;
      }
      return { pt: new TextDecoder().decode(plaintext), epoch: engine.pq_epoch(session) };
    }
    case "epoch":
      return { epoch: engine.pq_epoch(session) };
    case "pickle":
      return { session: session ? b64(session) : null, account: account ? b64(account) : null };
    case "restore":
      session = req.session ? unb64(req.session) : null;
      account = req.account ? unb64(req.account) : null;
      return {};
    default:
      throw new Error(`unknown op ${req.op}`);
  }
}

for await (const line of createInterface({ input: process.stdin })) {
  let res;
  try {
    res = handle(JSON.parse(line));
  } catch (error) {
    res = { error: error?.code ?? String(error?.message ?? error) };
  }
  process.stdout.write(JSON.stringify(res) + "\n");
}
