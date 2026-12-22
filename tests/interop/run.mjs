// Cross-runtime ratchet interop: runs every ordered pair of the available drivers through a
// handshake, alternating traffic until the post-quantum epoch has risen, a restore of each side into
// a fresh process, and out-of-order delivery. The driver protocol is in README.md.
//
//   node tests/interop/run.mjs [rust kotlin swift wasm]
//
// Driver commands come from build.sh's output directory (default: tests/interop/out), or from the
// INTEROP_<KIND> variables, a command line each.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = process.env.INTEROP_OUT ?? join(here, "out");
const COMMANDS = {
  rust: [join(out, "rust-driver")],
  kotlin: [join(out, "kotlin/bin/navia-jvm-tests")],
  swift: [join(out, "swift-driver")],
  wasm: ["node", join(here, "drivers/wasm.mjs")],
};
const env = {
  ...process.env,
  JAVA_OPTS: `-Djna.library.path=${join(out, "lib")} ${process.env.JAVA_OPTS ?? ""}`,
  INTEROP_WASM_PKG: process.env.INTEROP_WASM_PKG ?? join(out, "wasm-pkg"),
};

class Driver {
  constructor(kind) {
    this.kind = kind;
    const override = process.env[`INTEROP_${kind.toUpperCase()}`];
    const [cmd, ...args] = override ? override.split(" ") : COMMANDS[kind];
    this.proc = spawn(cmd, args, { stdio: ["pipe", "pipe", "inherit"], env });
    this.lines = createInterface({ input: this.proc.stdout })[Symbol.asyncIterator]();
    this.key = randomBytes(32).toString("base64");
  }
  async send(req, { allowError = false } = {}) {
    this.proc.stdin.write(JSON.stringify(req) + "\n");
    const { value, done } = await this.lines.next();
    if (done) throw new Error(`${this.kind} driver exited`);
    const res = JSON.parse(value);
    if (res.error && !allowError) throw new Error(`${this.kind} ${req.op}: ${res.error}`);
    return res;
  }
  close() {
    this.proc.stdin.end();
  }
}

const check = (ok, what) => {
  if (!ok) throw new Error(`assertion failed: ${what}`);
};

// Picks the text of a message so a swapped or truncated one cannot match by accident.
const text = (tag, n) => `${tag} message ${n} ${"x".repeat(n % 7 === 3 ? 1600 : n % 5)}`;

async function scenario(initKind, respKind) {
  let init = new Driver(initKind);
  let resp = new Driver(respKind);
  const rows = {};
  const state = { counter: 0, epoch: { init: 0, resp: 0 } };
  const side = (name) => (name === "init" ? init : resp);
  const note = (name, res) => {
    check(res.epoch >= state.epoch[name], `${name} epoch went back ${state.epoch[name]} -> ${res.epoch}`);
    state.epoch[name] = res.epoch;
  };
  // from sends one message, to opens it; the plaintext must come back exact.
  const hop = async (from, to, extra = {}) => {
    const pt = text(from, state.counter++);
    const sent = await side(from).send({ op: "encrypt", pt });
    note(from, sent);
    const got = await side(to).send({ op: "decrypt", ct: sent.ct, ...extra });
    check(got.pt === pt, `${from}->${to} plaintext differs`);
    note(to, got);
  };
  const rounds = async (n) => {
    for (let i = 0; i < n; i++) {
      await hop("resp", "init");
      await hop("init", "resp");
    }
  };
  // Alternates until both epochs are at least start + 2 (bounded), and asserts it got there.
  const risesBy2 = async (what) => {
    const start = Math.min(state.epoch.init, state.epoch.resp);
    for (let i = 0; i < 40 && Math.min(state.epoch.init, state.epoch.resp) < start + 2; i++) await rounds(1);
    const reached = Math.min(state.epoch.init, state.epoch.resp);
    check(reached >= start + 2, `${what}: epoch ${start} -> ${reached}`);
    return `${start}->${reached}`;
  };
  const restore = async (name) => {
    const old = side(name);
    const kind = old.kind;
    const pickled = await old.send({ op: "pickle" });
    old.close();
    const fresh = new Driver(kind);
    fresh.key = old.key;
    await fresh.send({ op: "new", key: fresh.key });
    await fresh.send({ op: "restore", session: pickled.session, account: pickled.account });
    check((await fresh.send({ op: "epoch" })).epoch === state.epoch[name], `${name} epoch after restore`);
    if (name === "init") init = fresh;
    else resp = fresh;
  };

  try {
    await init.send({ op: "new", key: init.key });
    await resp.send({ op: "new", key: resp.key });
    const initAccount = await init.send({ op: "account" });
    await resp.send({ op: "account" });
    const bundle = await resp.send({ op: "bundle" });
    await init.send({ op: "start", ik: bundle.ik, otk: bundle.otk, kem: bundle.kem, caps: bundle.caps });

    // 1. handshake, then traffic both ways.
    await hop("init", "resp", { peer_ik: initAccount.ik });
    rows.rise = await risesBy2("handshake");

    // 2. restore each side into a fresh process, keep going.
    await restore("init");
    rows.restoreInit = await risesBy2("restore initiator");
    await restore("resp");
    rows.restoreResp = await risesBy2("restore responder");

    // 4. out of order: a burst, delivered shuffled, then a replay, then more traffic.
    for (const [from, to] of [["init", "resp"], ["resp", "init"]]) {
      const burst = [];
      for (let i = 0; i < 6; i++) {
        const pt = text(from, state.counter++);
        const sent = await side(from).send({ op: "encrypt", pt });
        note(from, sent);
        burst.push({ pt, ct: sent.ct });
      }
      for (const i of [2, 0, 4, 1, 5, 3]) {
        const got = await side(to).send({ op: "decrypt", ct: burst[i].ct });
        check(got.pt === burst[i].pt, `reordered ${from}->${to} #${i}`);
        note(to, got);
      }
      const replay = await side(to).send({ op: "decrypt", ct: burst[2].ct }, { allowError: true });
      check(replay.error === "duplicate", `replay ${from}->${to}: ${JSON.stringify(replay.error)}`);
    }
    rows.reorder = await risesBy2("after reorder");

    // 4b. reversed bursts across epoch changes.
    const before = Math.min(state.epoch.init, state.epoch.resp);
    for (let i = 0; i < 10; i++) {
      for (const [from, to] of [["resp", "init"], ["init", "resp"]]) {
        const burst = [];
        for (let k = 0; k < 3; k++) {
          const pt = text(from, state.counter++);
          const sent = await side(from).send({ op: "encrypt", pt });
          note(from, sent);
          burst.push({ pt, ct: sent.ct });
        }
        for (const msg of burst.reverse()) {
          const got = await side(to).send({ op: "decrypt", ct: msg.ct });
          check(got.pt === msg.pt, `reversed burst ${from}->${to}`);
          note(to, got);
        }
      }
    }
    const after = Math.min(state.epoch.init, state.epoch.resp);
    check(after >= before + 2, `reversed bursts: epoch ${before} -> ${after}`);
    rows.burst = `${before}->${after}`;
    return rows;
  } finally {
    init.close();
    resp.close();
  }
}

const kinds = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(COMMANDS);
let failed = 0;
console.log("initiator -> responder | handshake | restore init | restore resp | reorder | reversed bursts (min epoch before->after)");
for (const a of kinds) {
  for (const b of kinds) {
    if (a === b && process.env.INTEROP_SELF !== "1") continue;
    try {
      const r = await scenario(a, b);
      console.log(`${a} -> ${b} | PASS ${r.rise} | PASS ${r.restoreInit} | PASS ${r.restoreResp} | PASS ${r.reorder} | PASS ${r.burst}`);
    } catch (error) {
      failed++;
      console.log(`${a} -> ${b} | FAIL ${error.message}`);
    }
  }
}
process.exit(failed ? 1 : 0);
