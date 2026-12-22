# Contributing to Navia

Thank you for helping. This page tells you how to set up, what a pull request needs, and what you agree to when you contribute.

## Before you start

- Open an issue before a large change, so we can say early whether it fits.
- Do not report security problems in a public issue or pull request. Follow `SECURITY.md`.
- Navia is the cryptographic core of two apps. A change to a wire format, a key derivation or a ratchet step needs a reason in the pull request description and test vectors; a change to an exported function needs rustdoc.
- The licence of the code is the GNU AGPL, version 3 (`LICENSE`). By contributing you also accept the contributor licence agreement below.

## Build and test

`README.md` has the toolchain and the build steps. The Makefile wraps the common ones:

```bash
make test   # cargo test in rust/navia-core
make fmt    # cargo fmt
```

Run `cargo test` and `cargo fmt --check` in each crate you change (`rust/navia-core`, `rust/navia-ratchet`, `rust-tor`). Changes to `go-pt` run `make test-pt`, and `scripts/check-pt-licenses.sh --check` must pass when you change its dependencies.

## A pull request

- One change per pull request, with a title that says what changes.
- One test for each behaviour; a bug fix comes with a test that fails without it.
- No new dependency without a reason in the pull request description. Its licence must be compatible with the AGPL, and it goes into `THIRD_PARTY_NOTICES.md`.
- Keep comments to what the code cannot say by itself.

## Contributor licence agreement

Nyx Chat ("we") may distribute this software under licences other than the one it is published under, for example in the app stores, whose terms the AGPL does not fit. For that we need your agreement to the terms below before we merge a contribution.

By submitting a contribution (a pull request, a patch, or any other work you send us for inclusion), you agree that:

1. **You keep your copyright.** This agreement does not transfer ownership of your contribution.
2. **Copyright licence.** You grant us and everyone who receives the software from us a perpetual, worldwide, non-exclusive, royalty-free, irrevocable licence to use, copy, modify, publicly display, publicly perform, sublicense and distribute your contribution and derivative works of it, under this project's licence or any other licence we choose, including a proprietary one, subject to point 6.
3. **Patent licence.** You grant us and everyone who receives the software from us a perpetual, worldwide, non-exclusive, royalty-free, irrevocable patent licence to make, have made, use, sell, offer to sell, import and otherwise transfer your contribution, where the patent claims are necessarily infringed by your contribution alone or together with the software. If you start patent litigation claiming that the software or a contribution infringes a patent, the patent licences you granted end on the day you start it.
4. **Your right to contribute.** The contribution is your own original work, or you have the right to submit it under these terms. If your employer or a client has rights in it, you have their permission. You tell us about any third-party code or licence in the contribution when you submit it.
5. **No warranty, no obligation.** You provide the contribution as is. We may decline, change or remove any contribution.
6. **Always open.** Whatever other licence we distribute your contribution under, we keep it available to everyone under an open source licence approved by the Open Source Initiative (OSI), at least the licence this project is published under today. We will not make your contribution available only under a proprietary licence.

You accept these terms once, with the CLA check. When you open your first pull request, a bot comments on it and asks you to reply with the sentence "I agree to the contributor licence agreement in CONTRIBUTING.md". The bot records your GitHub username, your GitHub user id and the pull request number in `signatures/cla.json` on the `cla-signatures` branch of this repository, and the `CLA` check turns green. The agreement then covers all your later contributions. The check must pass before we merge. If you contribute for a company, the person who signs must be allowed to bind it.
