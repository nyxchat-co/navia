# Third-party notices

Navia is under the GNU Affero General Public License, version 3 (`LICENSE`, `NOTICE`). The Android AAR, the iOS XCFrameworks and the desktop jar and natives built from it contain the third-party code below. The lists are generated from `cargo metadata --locked` for `rust/navia-core` and `rust-tor` (Android, iOS and desktop targets) and for `rust-call` (desktop targets) and from the Go module list of `go-pt`. Apps that ship Navia must reproduce these notices.

## Rust crates of navia

The native library of the app is navia: `navia-core`, the Tor client `navia-tor` and, on the desktop, the call library `navia-call` (`rust-call`), built from the crates below with `cargo metadata --locked` for the Android (`aarch64-linux-android`), iOS (`aarch64-apple-ios`) and desktop (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) targets, normal dependencies only. Build-time and test-only crates are not shipped and are not listed. The Android and the Linux desktop libraries also contain OpenSSL 3.5 (Apache-2.0), built from the `openssl-src` crate and linked statically. Where a crate offers a choice of licences, Nyx uses it under the permissive one. `navia-didcomm` (Apache-2.0) and `navia-ratchet` (Apache-2.0) are Nyx crates and are covered by `NOTICE`.

The MPL-2.0 crates are the `uniffi` crates 0.28.3 that make the bindings, `option-ext`, `webpki-roots`, `im`, `bitmaps` and `sized-chunks`; Nyx has changed none of them, and their source is at <https://crates.io> under the crate name. The texts of all licences are at the end of this file.

<!-- generated:rust:begin -->
| Crate | Version | Licence | Copyright |
|---|---|---|---|
| abnf | 0.13.0 | MIT OR Apache-2.0 | Copyright (c) 2020 Damian Poddebniak |
| abnf-core | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2020 Damian Poddebniak |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | Copyright (C) Jonas Schievink |
| aead | 0.5.2 | MIT OR Apache-2.0 | Copyright (c) 2019 The RustCrypto Project Developers; Copyright (c) 2019 MobileCoin, LLC |
| aead | 0.6.1 | MIT OR Apache-2.0 | Copyright (c) 2019-2026 The RustCrypto Project Developers; Copyright (c) 2019 MobileCoin, LLC |
| aes | 0.8.4 | MIT OR Apache-2.0 | Copyright (c) 2018 Artyom Pavlov |
| aes | 0.9.4 | MIT OR Apache-2.0 | Copyright (c) 2018-2024 The RustCrypto Project Developers; Copyright (c) 2018 Artyom Pavlov |
| aes-gcm | 0.10.3 | Apache-2.0 OR MIT | Copyright (c) 2019 The RustCrypto Project Developers |
| affinidi-crypto | 0.3.4 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-crypto | 0.5.0 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-data-integrity | 0.10.0 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-common | 0.1.4 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-common | 0.4.10 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-common | 0.6.0 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-key | 0.1.4 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-resolver-cache-sdk | 0.8.57 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-resolver-traits | 0.1.6 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-did-web | 0.1.11 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-encoding | 0.1.8 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-encoding | 0.2.0 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-net-guard | 0.1.4 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-rdf-encoding | 0.1.12 | Apache-2.0 | Authors: Glenn Gore |
| affinidi-secrets-resolver | 0.4.0 | Apache-2.0 | Copyright [2024] [Affinidi Pte. Ltd.] |
| affinidi-secrets-resolver | 0.7.0 | Apache-2.0 | Copyright [2024] [Affinidi Pte. Ltd.] |
| ahash | 0.7.8 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| ahash | 0.8.12 | MIT OR Apache-2.0 | Copyright (c) 2018 Tom Kaitchuck |
| aho-corasick | 1.1.5 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| allocator-api2 | 0.2.21 | MIT OR Apache-2.0 | Authors: Zakarum |
| amplify | 4.9.0 | MIT | Copyright (c) 2019-2024 LNP/BP Common Standards |
| amplify_derive | 4.0.1 | Apache-2.0 | Copyright 2020-2023 UBIDECO Institute, Switzerland |
| amplify_num | 0.5.4 | Apache-2.0 | Authors: Dr. Maxim Orlovsky, Yudai Kiyofuji |
| amplify_syn | 2.0.1 | Apache-2.0 | Authors: Dr. Maxim Orlovsky |
| android_system_properties | 0.1.5 | MIT OR Apache-2.0 | Copyright 2016 Nicolas Silva; Copyright (c) 2013 Nicolas Silva |
| android_system_properties | 0.1.6 | MIT OR Apache-2.0 | Copyright 2016 Nicolas Silva; Copyright (c) 2013 Nicolas Silva |
| anyhow | 1.0.104 | MIT OR Apache-2.0 | Authors: David Tolnay |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | Authors: David Tolnay |
| arc-swap | 1.7.1 | MIT OR Apache-2.0 | Copyright (c) 2017 arc-swap developers |
| argon2 | 0.5.3 | MIT OR Apache-2.0 | Copyright (c) 2021-2024 The RustCrypto Project Developers |
| arrayref | 0.3.9 | BSD-2-Clause | Copyright (c) 2015 David Roundy |
| arrayvec | 0.5.2 | MIT OR Apache-2.0 | Copyright (c) Ulrik Sverdrup "bluss" 2015-2017 |
| arrayvec | 0.7.8 | MIT OR Apache-2.0 | Copyright (c) Ulrik Sverdrup "bluss" 2015-2023 |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 | Copyright (c) Ulrik Sverdrup "bluss" 2015-2023 |
| arti-client | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| ascii | 1.1.0 | Apache-2.0 OR MIT | Copyright (c) 2017 Thomas Bahn and contributors; Copyright (c) 2014 The Rust Project Developers |
| askama | 0.12.1 | MIT OR Apache-2.0 | Copyright 2017-2020 Dirkjan Ochtman; Copyright (c) 2017-2020 Dirkjan Ochtman |
| askama_derive | 0.12.5 | MIT OR Apache-2.0 | Copyright 2017-2020 Dirkjan Ochtman; Copyright (c) 2017-2020 Dirkjan Ochtman |
| askama_escape | 0.10.3 | MIT OR Apache-2.0 | Copyright 2017-2020 Dirkjan Ochtman; Copyright (c) 2017-2020 Dirkjan Ochtman |
| askama_parser | 0.2.1 | MIT OR Apache-2.0 | Copyright 2017-2020 Dirkjan Ochtman; Copyright (c) 2017-2020 Dirkjan Ochtman |
| askar-crypto | 0.3.7 | MIT OR Apache-2.0 | Authors: Hyperledger Aries Contributors |
| askar-storage | 0.2.4 | MIT OR Apache-2.0 | Authors: Hyperledger Aries Contributors |
| asn1-rs | 0.7.2 | MIT OR Apache-2.0 | Copyright (c) 2017 Pierre Chifflier |
| asn1-rs-derive | 0.6.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Pierre Chifflier |
| asn1-rs-impl | 0.2.0 | MIT OR Apache-2.0 | Authors: Pierre Chifflier |
| async-compression | 0.4.54 | MIT OR Apache-2.0 | Copyright (c) 2018 the rustasync developers |
| async-lock | 3.4.1 | Apache-2.0 OR MIT | Authors: Stjepan Glavina |
| async-stream | 0.3.6 | MIT | Copyright (c) 2019 Carl Lerche; Copyright (c) 2018 David Tolnay |
| async-stream-impl | 0.3.6 | MIT | Copyright (c) 2019 Carl Lerche; Copyright (c) 2018 David Tolnay |
| async-trait | 0.1.89 | MIT OR Apache-2.0 | Authors: David Tolnay |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | Authors: David Tolnay |
| async_executors | 0.7.0 | Unlicense | Authors: Naja Melan |
| asynchronous-codec | 0.7.0 | MIT | Copyright (c) 2019 - 2020 Matt Hunzinger; Copyright (c) 2021 Max Inden |
| atoi | 2.0.0 | MIT | Copyright (c) 2017 |
| atomic | 0.5.3 | Apache-2.0 OR MIT | Copyright (c) 2016 The Rust Project Developers |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| aws-lc-rs | 1.19.0 | ISC AND (Apache-2.0 OR ISC) | Authors: AWS-LibCrypto |
| aws-lc-sys | 0.47.0 | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | Copyright (c) 2014-2024 Google Inc.; Copyright (c) 2025-2026 Google Inc. |
| base-x | 0.2.11 | MIT | Copyright base-x contributors and Oleksii Rudenko (c) 2016 |
| base16ct | 0.2.0 | Apache-2.0 OR MIT | Copyright (c) 2014 Steve "Sc00bz" Thomas (steve at tobtu dot com); Copyright (c) 2022 The RustCrypto Project Developers |
| base16ct | 1.0.0 | Apache-2.0 OR MIT | Copyright (c) 2014 Steve "Sc00bz" Thomas (steve at tobtu dot com); Copyright (c) 2022-2025 The RustCrypto Project Developers |
| base256emoji | 1.0.2 | MIT |  |
| base58 | 0.2.0 | MIT | Authors: debris |
| base64 | 0.13.1 | MIT OR Apache-2.0 | Copyright (c) 2015 Alice Maz |
| base64 | 0.21.7 | MIT OR Apache-2.0 | Copyright (c) 2015 Alice Maz |
| base64 | 0.22.1 | MIT OR Apache-2.0 | Copyright (c) 2015 Alice Maz |
| base64 | 0.23.1 | MIT OR Apache-2.0 | Copyright (c) 2025 Alice Maz, Marshall Pierce |
| base64ct | 1.8.3 | Apache-2.0 OR MIT | Copyright (c) 2014 Steve "Sc00bz" Thomas (steve at tobtu dot com); Copyright (c) 2021-2025 The RustCrypto Project Developers |
| basic-toml | 0.1.10 | MIT OR Apache-2.0 | Authors: Alex Crichton, David Tolnay |
| bech32 | 0.8.1 | MIT | Authors: Clark Moody |
| bincode | 1.3.3 | MIT | Copyright (c) 2014 Ty Overby |
| bincode | 2.0.1 | MIT | Copyright (c) 2014 Ty Overby |
| bit_utils | 0.1.1 | MIT OR Apache-2.0 | Copyright (c) 2015 The bit_utils-rs Developers |
| bitflags | 1.3.2 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| bitflags | 2.10.0 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| bitmaps | 2.1.0 | MPL-2.0+ | Authors: Bodil Stokke |
| bitvec | 0.20.4 | MIT | Copyright (c) 2018 myrrlyn (Alexander Payne) |
| bitvec | 1.1.1 | MIT | Copyright (c) 2018 myrrlyn (Alexander Payne) |
| blake2 | 0.10.6 | MIT OR Apache-2.0 | Copyright (c) 2015-2016 The blake2-rfc Developers, Cesar Barros; Copyright (c) 2017 Artyom Pavlov |
| blake2b_simd | 0.5.11 | MIT | Authors: Jack O'Connor |
| blake2b_simd | 1.0.3 | MIT | Authors: Jack O'Connor |
| blake2s_simd | 1.0.3 | MIT | Authors: Jack O'Connor |
| blake3 | 1.8.2 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | Copyright 2019 Jack O'Connor and Samuel Neves |
| blanket | 0.3.0 | MIT | Copyright (c) 2020 Martin Larralde |
| blind-rsa-signatures | 0.19.0 | MIT | Copyright (c) 2021-2026 Frank Denis |
| block | 0.1.6 | MIT | Authors: Steven Sheldon |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 The RustCrypto Project Developers |
| block-buffer | 0.12.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2025 The RustCrypto Project Developers |
| block-buffer | 0.9.0 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 The RustCrypto Project Developers |
| block-modes | 0.9.1 | MIT OR Apache-2.0 | Authors: RustCrypto Developers |
| block-padding | 0.3.3 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 The RustCrypto Project Developers |
| block-padding | 0.4.2 | MIT OR Apache-2.0 | Copyright (c) 2018-2025 The RustCrypto Project Developers |
| block2 | 0.6.2 | MIT | Authors: Mads Marquart |
| bls12_381 | 0.8.0 | MIT OR Apache-2.0 | Authors: Sean Bowe, Jack Grigg |
| bmrng | 0.5.2 | MIT OR Apache-2.0 | Authors: Oguz Bilgener |
| bs58 | 0.4.0 | MIT OR Apache-2.0 | Copyright (c) 2016 The roaring-rs developers. |
| bs58 | 0.5.1 | MIT OR Apache-2.0 | Copyright (c) 2016 The roaring-rs developers. |
| bstr | 1.14.0 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 Andrew Gallant |
| btree-range-map | 0.7.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| btree-slab | 0.6.1 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| bumpalo | 3.19.0 | MIT OR Apache-2.0 | Copyright (c) 2019 Nick Fitzgerald |
| by_address | 1.2.1 | MIT OR Apache-2.0 | Copyright (c) 2017 Matt Brubeck |
| bytemuck | 1.25.2 | Zlib OR Apache-2.0 OR MIT | Copyright (c) 2019 Daniel "Lokathor" Gee. |
| byteorder | 1.5.0 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| byteorder-lite | 0.1.0 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| bytes | 1.11.1 | MIT | Copyright (c) 2018 Carl Lerche |
| bytes | 1.12.2 | MIT | Copyright (c) 2018 Carl Lerche |
| cached | 0.30.0 | MIT | Copyright (c) 2017 James Kominick |
| camino | 1.2.1 | MIT OR Apache-2.0 | Authors: Without Boats, Ashley Williams, Steve Klabnik, Rain |
| camino | 1.2.2 | MIT OR Apache-2.0 | Authors: Without Boats, Ashley Williams, Steve Klabnik, Rain |
| camino | 1.2.6 | MIT OR Apache-2.0 | Authors: Without Boats, Ashley Williams, Steve Klabnik, Rain |
| caret | 0.11.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| cargo-platform | 0.1.9 | MIT OR Apache-2.0 |  |
| cargo_metadata | 0.15.4 | MIT | Authors: Oliver Schneider |
| cbc | 0.1.2 | MIT OR Apache-2.0 | Copyright (c) 2018-2022 RustCrypto Developers; Copyright (c) 2018 Artyom Pavlov |
| cbc | 0.2.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2022 RustCrypto Developers; Copyright (c) 2018 Artyom Pavlov |
| cc-traits | 2.0.0 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| cfg-if | 0.1.10 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| cfg-if | 1.0.4 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| chacha20 | 0.10.2 | MIT OR Apache-2.0 | Copyright (c) 2019-2026 The RustCrypto Project Developers |
| chacha20 | 0.9.1 | Apache-2.0 OR MIT | Copyright (c) 2019-2023 The RustCrypto Project Developers |
| chacha20poly1305 | 0.10.1 | Apache-2.0 OR MIT | Copyright (c) 2019 The RustCrypto Project Developers |
| chacha20poly1305 | 0.11.0 | Apache-2.0 OR MIT | Copyright (c) 2019-2026 The RustCrypto Project Developers |
| chrono | 0.4.42 | MIT OR Apache-2.0 | Copyright (c) 2014, Kang Seonghoon. |
| chrono | 0.4.45 | MIT OR Apache-2.0 | Copyright (c) 2014, Kang Seonghoon. |
| chrono | 0.4.46 | MIT OR Apache-2.0 | Copyright (c) 2014, Kang Seonghoon. |
| ciborium | 0.2.2 | Apache-2.0 | Authors: Nathaniel McCallum |
| ciborium-io | 0.2.2 | Apache-2.0 | Authors: Nathaniel McCallum |
| ciborium-ll | 0.2.2 | Apache-2.0 | Authors: Nathaniel McCallum |
| cid | 0.8.6 | MIT | Authors: Friedel Ziegelmayer |
| cipher | 0.4.4 | MIT OR Apache-2.0 | Copyright (c) 2016-2020 RustCrypto Developers |
| cipher | 0.5.2 | MIT OR Apache-2.0 | Copyright (c) 2016-2025 RustCrypto Developers |
| clear_on_drop | 0.2.5 | MIT OR Apache-2.0 | Copyright (c) 2017 The clear_on_drop Developers |
| cmov | 0.5.4 | Apache-2.0 OR MIT | Copyright (c) 2022-2026 The RustCrypto Project Developers |
| coarsetime | 0.1.38 | BSD-2-Clause | Copyright (c) 2016-2026, Frank Denis |
| cocoa | 0.20.2 | MIT  OR  Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| cocoa-foundation | 0.2.1 | MIT OR Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| combination | 0.1.5 | MIT OR Apache-2.0 | Authors: shawroger |
| combine | 4.6.9 | MIT | Copyright (c) 2015 Markus Westerlind |
| compression-codecs | 0.4.49 | MIT OR Apache-2.0 | Copyright (c) 2018 the rustasync developers |
| compression-core | 0.4.34 | MIT OR Apache-2.0 | Copyright (c) 2018 the rustasync developers |
| const-oid | 0.10.3 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 The RustCrypto Project Developers |
| const-oid | 0.7.1 | Apache-2.0 OR MIT | Copyright (c) 2020 The RustCrypto Project Developers |
| const-oid | 0.9.6 | Apache-2.0 OR MIT | Copyright (c) 2020-2022 The RustCrypto Project Developers |
| const-str | 0.4.3 | MIT | Authors: Nugine |
| constant_time_eq | 0.1.5 | CC0-1.0 | Authors: Cesar Eduardo Barros |
| constant_time_eq | 0.3.1 | CC0-1.0 OR MIT-0 OR Apache-2.0 | Authors: Cesar Eduardo Barros |
| contextual | 0.1.6 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| convert_case | 0.10.0 | MIT | Copyright (c) 2025 rutrum |
| cookie-factory | 0.3.3 | MIT | Authors: Geoffroy Couprie, Pierre Chifflier |
| core-foundation | 0.10.1 | MIT OR Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-foundation | 0.7.0 | MIT  OR  Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-foundation | 0.9.4 | MIT OR Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-foundation-sys | 0.7.0 | MIT  OR  Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-graphics | 0.19.2 | MIT  OR  Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-graphics-types | 0.2.0 | MIT OR Apache-2.0 | Copyright (c) 2012-2013 Mozilla Foundation |
| core-media-sys | 0.1.2 | MIT | Copyright (c) 2018 寧靜 |
| core-video-sys | 0.1.4 | MIT | Copyright (c) 2018 寧靜 |
| core2 | 0.4.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2021 Brendan Molloy |
| coset | 0.3.8 | Apache-2.0 | Authors: David Drysdale, Paul Crowley |
| cpubits | 0.1.1 | MIT OR Apache-2.0 | Copyright (c) 2023-2026 The RustCrypto Project Developers |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | Copyright (c) 2020-2025 The RustCrypto Project Developers |
| cpufeatures | 0.3.1 | MIT OR Apache-2.0 | Copyright (c) 2020-2026 The RustCrypto Project Developers |
| cpufeatures | 0.3.2 | MIT OR Apache-2.0 | Copyright (c) 2020-2026 The RustCrypto Project Developers |
| crc | 3.4.0 | MIT OR Apache-2.0 | Copyright (c) 2017 crc-rs Developers |
| crc-catalog | 2.4.0 | MIT OR Apache-2.0 | Authors: Akhil Velagapudi |
| crc32fast | 1.5.0 | MIT OR Apache-2.0 | Copyright (c) 2018 Sam Rijs, Alex Crichton and contributors |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | Copyright (c) 2018 Sam Rijs, Alex Crichton and contributors |
| crossbeam-channel | 0.5.15 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers; Copyright (c) 2009 The Go Authors. All rights reserved. |
| crossbeam-epoch | 0.9.20 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers |
| crossbeam-queue | 0.3.12 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers |
| crossbeam-queue | 0.3.14 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers |
| crossbeam-utils | 0.8.21 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 | Copyright (c) 2019 The Crossbeam Project Developers |
| crunchy | 0.2.4 | MIT | Copyright 2017-2023 Eira Fransham. |
| crypto-bigint | 0.3.2 | Apache-2.0 OR MIT | Copyright (c) 2021 The RustCrypto Project Developers |
| crypto-bigint | 0.5.5 | Apache-2.0 OR MIT | Copyright (c) 2021 The RustCrypto Project Developers |
| crypto-bigint | 0.7.11 | Apache-2.0 OR MIT | Copyright (c) 2021-2026 The RustCrypto Project Developers |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | Copyright (c) 2021 RustCrypto Developers |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 | Copyright (c) 2021-2026 RustCrypto Developers |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT | Copyright 2022-* Bogdan Opanchuk |
| crypto_box | 0.9.1 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 The RustCrypto Project Developers |
| crypto_secretbox | 0.1.1 | Apache-2.0 OR MIT | Copyright (c) 2019-2023 The RustCrypto Project Developers |
| ct-codecs | 1.1.8 | MIT | Copyright (c) 2020-2026 Frank Denis |
| ctr | 0.10.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2022 RustCrypto Developers; Copyright (c) 2018 Artyom Pavlov |
| ctr | 0.9.2 | MIT OR Apache-2.0 | Copyright (c) 2018-2022 RustCrypto Developers; Copyright (c) 2018 Artyom Pavlov |
| ctutils | 0.4.8 | Apache-2.0 OR MIT | Copyright (c) 2025-2026 The RustCrypto Project Developers |
| curve25519-dalek | 4.1.3 | BSD-3-Clause | Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2016-2021 Henry de Valence. All rights reserved. |
| curve25519-dalek | 5.0.0 | BSD-3-Clause | Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2016-2021 Henry de Valence. All rights reserved. |
| curve25519-dalek | 5.1.0 | BSD-3-Clause | Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2016-2021 Henry de Valence. All rights reserved. |
| curve25519-dalek-derive | 0.1.1 | MIT OR Apache-2.0 |  |
| cxx | 1.0.206 | MIT OR Apache-2.0 | Authors: David Tolnay |
| cxxbridge-macro | 1.0.206 | MIT OR Apache-2.0 | Authors: David Tolnay |
| darling | 0.13.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling | 0.14.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling | 0.20.11 | MIT | Copyright (c) 2017 Ted Driggs |
| darling | 0.21.3 | MIT | Copyright (c) 2017 Ted Driggs |
| darling | 0.24.1 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_core | 0.13.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_core | 0.14.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_core | 0.20.11 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_core | 0.21.3 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_core | 0.24.1 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_macro | 0.13.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_macro | 0.14.4 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_macro | 0.20.11 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_macro | 0.21.3 | MIT | Copyright (c) 2017 Ted Driggs |
| darling_macro | 0.24.1 | MIT | Copyright (c) 2017 Ted Driggs |
| data-encoding | 2.11.1 | MIT | Copyright (c) 2015-2020 Julien Cretin; Copyright (c) 2017-2020 Google Inc. |
| data-encoding | 2.9.0 | MIT | Copyright (c) 2015-2020 Julien Cretin; Copyright (c) 2017-2020 Google Inc. |
| data-encoding-macro | 0.1.18 | MIT | Copyright (c) 2015-2020 Julien Cretin; Copyright (c) 2017-2020 Google Inc. |
| data-encoding-macro-internal | 0.1.16 | MIT | Copyright (c) 2015-2020 Julien Cretin; Copyright (c) 2017-2020 Google Inc. |
| decoded-char | 0.1.1 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| der | 0.5.1 | Apache-2.0 OR MIT | Copyright (c) 2020 The RustCrypto Project Developers |
| der | 0.7.10 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 The RustCrypto Project Developers |
| der | 0.8.3 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 The RustCrypto Project Developers |
| der-parser | 10.0.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Pierre Chifflier |
| deranged | 0.5.5 | MIT OR Apache-2.0 | Copyright 2024 Jacob Pratt et al.; Copyright (c) 2024 Jacob Pratt et al. |
| deranged | 0.5.9 | MIT OR Apache-2.0 | Copyright 2024 Jacob Pratt et al.; Copyright (c) 2024 Jacob Pratt et al. |
| derivative | 2.2.0 | MIT OR Apache-2.0 | Copyright (c) 2016 Martin Carton |
| derive-deftly | 1.14.0 | MIT | Copyright (C) 2022 onwards, Ian Jackson, Tor Project Inc, and contributors |
| derive-deftly-macros | 1.14.0 | MIT | Authors: Ian Jackson, and the contributors to Rust derive-deftly |
| derive-new | 0.7.0 | MIT | Copyright (c) 2017-2021 nrc (Nick Cameron) and the derive-new contributors |
| derive_builder_core_fork_arti | 0.11.2 | MIT OR Apache-2.0 | Copyright (c) 2016 rust-derive-builder contributors |
| derive_builder_fork_arti | 0.11.2 | MIT OR Apache-2.0 | Copyright (c) 2016 rust-derive-builder contributors |
| derive_builder_macro_fork_arti | 0.11.2 | MIT OR Apache-2.0 | Copyright (c) 2016 rust-derive-builder contributors |
| derive_more | 2.1.1 | MIT | Copyright (c) 2016 Jelte Fennema |
| derive_more-impl | 2.1.1 | MIT | Copyright (c) 2016 Jelte Fennema |
| device-info | 0.1.1 | Apache-2.0 |  |
| did-ethr | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-ion | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-jwk | 0.2.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-method-key | 0.3.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-peer | 0.6.4 | Apache-2.0 | Authors: Glenn Gore |
| did-peer | 0.7.5 | Apache-2.0 | Authors: Glenn Gore |
| did-pkh | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-scid | 0.4.11 | Apache-2.0 | Authors: Glenn Gore |
| did-tz | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| did-web | 0.3.4 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| didwebvh-rs | 0.8.6 | Apache-2.0 | Authors: Glenn Gore |
| digest | 0.10.7 | MIT OR Apache-2.0 | Copyright (c) 2017 Artyom Pavlov |
| digest | 0.11.3 | MIT OR Apache-2.0 | Copyright (c) 2017-2025 RustCrypto Developers; Copyright (c) 2017 Artyom Pavlov |
| digest | 0.9.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Artyom Pavlov |
| directories | 6.0.0 | MIT OR Apache-2.0 | Copyright (c) 2018 directories-rs contributors |
| dirs | 6.0.0 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 dirs-rs contributors |
| dirs-sys | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2018-2019 dirs-rs contributors |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT | Authors: Mads Marquart, Mary |
| displaydoc | 0.2.5 | MIT OR Apache-2.0 | Authors: Jane Lusby |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | Authors: Jane Lusby |
| document-features | 0.2.12 | MIT OR Apache-2.0 | Copyright (c) 2020 Olivier Goffart |
| dotenvy | 0.15.7 | MIT | Copyright (c) 2014 Santiago Lapresta and contributors |
| downcast-rs | 2.0.2 | MIT OR Apache-2.0 | Copyright (c) 2020 Ashish Myles and contributors |
| dyn-clone | 1.0.20 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ecdsa | 0.16.9 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2022 RustCrypto Developers |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2026 RustCrypto Developers |
| ed25519 | 2.2.3 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2023 RustCrypto Developers |
| ed25519 | 3.0.0 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2026 RustCrypto Developers |
| ed25519-dalek | 2.2.0 | BSD-3-Clause | Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved. |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved. |
| educe | 0.4.23 | MIT | Copyright (c) 2018 magiclen.org (Ron Li) |
| educe | 0.5.11 | MIT | Copyright (c) 2023 magiclen.org (Ron Li) |
| either | 1.15.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| either | 1.19.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| elliptic-curve | 0.13.8 | Apache-2.0 OR MIT | Copyright (c) 2020-2022 RustCrypto Developers |
| elliptic-curve | 0.14.3 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 RustCrypto Developers |
| encoding_rs | 0.8.35 | (Apache-2.0 OR MIT) AND BSD-3-Clause | Copyright © WHATWG (Apple, Google, Mozilla, Microsoft). |
| enum-ordinalize | 3.1.15 | MIT | Copyright (c) 2018 magiclen.org (Ron Li) |
| enum-ordinalize | 4.3.2 | MIT | Copyright (c) 2023 magiclen.org (Ron Li) |
| enum-ordinalize-derive | 4.3.2 | MIT | Copyright (c) 2023 magiclen.org (Ron Li) |
| enum_dispatch | 0.3.13 | MIT OR Apache-2.0 | Copyright (c) 2019 Anton Lazarev |
| enumset | 1.1.15 | MIT OR Apache-2.0 | Copyright (c) 2017-2025 Alissa Rao |
| enumset_derive | 0.15.1 | MIT OR Apache-2.0 | Copyright (c) 2017-2025 Alissa Rao |
| equivalent | 1.0.2 | Apache-2.0 OR MIT | Copyright (c) 2016--2023 |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | Copyright (c) 2016--2023 |
| errno | 0.3.14 | MIT OR Apache-2.0 | Copyright (c) 2014 Chris Wong |
| errno | 0.3.15 | MIT OR Apache-2.0 | Copyright (c) 2014 Chris Wong |
| etcetera | 0.8.0 | MIT OR Apache-2.0 |  |
| event-listener | 5.4.2 | Apache-2.0 OR MIT | Authors: Stjepan Glavina, John Nunley |
| event-listener-strategy | 0.5.4 | Apache-2.0 OR MIT | Authors: John Nunley |
| extend | 1.2.0 | MIT | Authors: David Pedersen |
| fallible-iterator | 0.3.0 | MIT OR Apache-2.0 | Copyright (c) 2015 The rust-openssl-verify Developers |
| fallible-streaming-iterator | 0.1.9 | MIT OR Apache-2.0 | Copyright (c) 2016 The fallible-streaming-iterator Developers |
| fastrand | 2.3.0 | Apache-2.0 OR MIT | Authors: Stjepan Glavina |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | Authors: Stjepan Glavina |
| ff | 0.13.1 | MIT OR Apache-2.0 | Copyright (c) 2017 Sean Bowe |
| ff | 0.14.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Sean Bowe |
| figment | 0.10.19 | MIT OR Apache-2.0 | Copyright (c) 2020 Sergio Benitez |
| filetime | 0.2.30 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| fixed-hash | 0.7.0 | MIT OR Apache-2.0 | Authors: Parity Technologies |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | Copyright (c) 2014-2026 Alex Crichton |
| flate2 | 1.1.5 | MIT OR Apache-2.0 | Copyright (c) 2014-2025 Alex Crichton |
| fluid-let | 1.0.0 | MIT | Copyright (c) 2019, ilammy |
| flume | 0.11.1 | Apache-2.0 OR MIT | Authors: Joshua Barretto |
| fnv | 1.0.7 | Apache-2.0  OR  MIT | Copyright (c) 2017 Contributors |
| foldhash | 0.1.5 | Zlib | Copyright (c) 2024 Orson Peters |
| foldhash | 0.2.0 | Zlib | Copyright (c) 2024 Orson Peters |
| foreign-types | 0.3.2 | MIT OR Apache-2.0 | Copyright (c) 2017 The foreign-types Developers |
| foreign-types-shared | 0.1.1 | MIT OR Apache-2.0 | Copyright (c) 2017 The foreign-types Developers |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | Copyright (c) 2013-2016 The rust-url developers |
| from_variants | 1.0.2 | MIT OR Apache-2.0 | Authors: Ted Driggs |
| from_variants_impl | 1.0.2 | MIT OR Apache-2.0 | Authors: Ted Driggs |
| fs-err | 2.11.0 | MIT OR Apache-2.0 | Authors: Andrew Hickman |
| fs-mistrust | 0.16.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| fslock-guard | 0.9.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| funty | 1.1.0 | MIT | Authors: myrrlyn |
| funty | 2.0.0 | MIT | Copyright (c) 2020 myrrlyn (Alexander Payne) |
| futures | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-channel | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-core | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-executor | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-intrusive | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2019 Matthias Einwag |
| futures-io | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-lite | 2.6.1 | Apache-2.0 OR MIT | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-macro | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-rustls | 0.26.0 | MIT OR Apache-2.0 | Copyright 2020 quininer kel; Copyright (c) 2020 quininer kel |
| futures-sink | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-task | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-util | 0.3.31 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors |
| generic-array | 0.14.7 | MIT | Copyright (c) 2015 Bartłomiej Kamiński |
| getrandom | 0.2.16 | MIT OR Apache-2.0 | Copyright (c) 2018-2024 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | Copyright (c) 2018-2024 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | Copyright (c) 2018-2025 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | Copyright (c) 2018-2026 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | Copyright (c) 2018-2026 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers |
| getset | 0.1.7 | MIT | Authors: Ana Hobden, John Baublitz <john.m.baublitz@gmail.com |
| ghash | 0.5.1 | Apache-2.0 OR MIT | Copyright (c) 2019 RustCrypto Developers |
| glob | 0.3.3 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| glob-match | 0.2.1 | MIT | Copyright (c) 2023 Devon Govett |
| goblin | 0.8.2 | MIT | Copyright (c) m4b 2016-2024 |
| group | 0.13.0 | MIT OR Apache-2.0 | Authors: Sean Bowe, Jack Grigg |
| group | 0.14.0 | MIT OR Apache-2.0 | Authors: Sean Bowe, Jack Grigg |
| h2 | 0.3.27 | MIT | Copyright (c) 2017 h2 authors |
| h2 | 0.4.16 | MIT | Copyright (c) 2017 h2 authors |
| half | 1.8.3 | MIT OR Apache-2.0 | Authors: Kathryn Long |
| half | 2.7.1 | MIT OR Apache-2.0 | Authors: Kathryn Long |
| hashbrown | 0.11.2 | Apache-2.0 OR MIT | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.12.3 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.13.2 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.14.5 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.15.5 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.16.1 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | Copyright (c) 2016 Amanieu d'Antras |
| hashlink | 0.10.0 | MIT OR Apache-2.0 | Authors: kyren |
| hashlink | 0.12.2 | MIT OR Apache-2.0 |  |
| heck | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| hex | 0.4.3 | MIT OR Apache-2.0 | Copyright (c) 2013-2014 The Rust Project Developers.; Copyright (c) 2015-2020 The rust-hex Developers |
| hex_fmt | 0.3.0 | MIT OR Apache-2.0 | Copyright (c) 2018, POA Networks, Ltd. |
| highway | 1.3.0 | MIT | Authors: Nick Babcock |
| hkdf | 0.12.4 | MIT OR Apache-2.0 | Copyright (c) 2015-2018 Vlad Filippov; Copyright (c) 2018-2021 RustCrypto Developers |
| hkdf | 0.13.0 | MIT OR Apache-2.0 | Copyright (c) 2015-2018 Vlad Filippov; Copyright (c) 2018-2021 RustCrypto Developers |
| hmac | 0.12.1 | MIT OR Apache-2.0 | Copyright (c) 2017 Artyom Pavlov |
| hmac | 0.13.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Artyom Pavlov |
| hmac-sha256 | 1.1.15 | ISC | Copyright (c) 2019-2026, Frank Denis. |
| hmac-sha512 | 1.1.13 | ISC | Copyright (c) 2020-2026, Frank Denis. |
| home | 0.5.12 | MIT OR Apache-2.0 | Authors: Brian Anderson |
| hostname-validator | 1.1.1 | MIT | Copyright (c) 2018 System76 |
| hpke | 0.15.2 | MIT OR Apache-2.0 | Copyright 2020 Michael Rosenberg; Copyright (c) 2020 Michael Rosenberg |
| http | 0.2.12 | MIT OR Apache-2.0 | Copyright 2017 http-rs authors; Copyright (c) 2017 http-rs authors |
| http | 1.4.0 | MIT OR Apache-2.0 | Copyright 2017 http-rs authors; Copyright (c) 2017 http-rs authors |
| http | 1.5.0 | MIT OR Apache-2.0 | Copyright 2017 http-rs authors; Copyright (c) 2017 http-rs authors |
| http | 1.6.0 | MIT OR Apache-2.0 | Copyright 2017 http-rs authors; Copyright (c) 2017 http-rs authors |
| http-body | 0.4.6 | MIT | Copyright (c) 2019 Hyper Contributors |
| http-body | 1.0.1 | MIT | Copyright (c) 2019-2024 Sean McArthur & Hyper Contributors |
| http-body | 1.1.0 | MIT | Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors |
| http-body-util | 0.1.3 | MIT | Copyright (c) 2019-2025 Sean McArthur & Hyper Contributors |
| http-body-util | 0.1.5 | MIT | Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors |
| httparse | 1.10.1 | MIT OR Apache-2.0 | Copyright (c) 2015-2025 Sean McArthur |
| httpdate | 1.0.3 | MIT OR Apache-2.0 | Copyright (c) 2016 Pyfisch |
| humantime | 2.4.0 | MIT OR Apache-2.0 | Copyright (c) 2016 The humantime Developers; Copyright (c) 2016 Pyfisch |
| humantime-serde | 1.1.1 | MIT OR Apache-2.0 | Copyright (c) 2017 The serde-humantime Developers |
| hybrid-array | 0.4.15 | MIT OR Apache-2.0 | Copyright (c) 2022-2026 The RustCrypto Project Developers |
| hyper | 0.14.32 | MIT | Copyright (c) 2014-2021 Sean McArthur |
| hyper | 1.13.1 | MIT | Copyright (c) 2014-2026 Sean McArthur |
| hyper | 1.8.1 | MIT | Copyright (c) 2014-2025 Sean McArthur |
| hyper-rustls | 0.24.2 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| hyper-rustls | 0.27.10 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| hyper-rustls | 0.27.7 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| hyper-tls | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Sean McArthur |
| hyper-tls | 0.6.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Sean McArthur |
| hyper-util | 0.1.19 | MIT | Copyright (c) 2023-2025 Sean McArthur |
| hyper-util | 0.1.22 | MIT | Copyright (c) 2023-2025 Sean McArthur |
| iana-time-zone | 0.1.64 | MIT OR Apache-2.0 | Copyright 2020 Andrew Straw; Copyright (c) 2020 Andrew D. Straw |
| iana-time-zone | 0.1.65 | MIT OR Apache-2.0 | Copyright 2020 Andrew Straw; Copyright (c) 2020 Andrew D. Straw |
| icu_collections | 2.1.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_collections | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_locale_core | 2.1.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_locale_core | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_normalizer | 2.1.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_normalizer | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_normalizer_data | 2.1.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_properties | 2.1.2 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_properties | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_properties_data | 2.1.2 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_properties_data | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_provider | 2.1.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| icu_provider | 2.4.0 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| ident_case | 1.0.1 | MIT OR Apache-2.0 | Authors: Ted Driggs |
| idna | 1.1.0 | MIT OR Apache-2.0 | Copyright (c) 2013-2025 The rust-url developers |
| idna_adapter | 1.2.1 | Apache-2.0 OR MIT | Copyright (c) The rust-url developers |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | Copyright (c) The rust-url developers |
| im | 15.1.0 | MPL-2.0+ | Authors: Bodil Stokke |
| image | 0.25.10 | MIT OR Apache-2.0 | Authors: The image-rs Developers |
| imara-diff | 0.2.0 | Apache-2.0 | Authors: pascalkuthe |
| indexmap | 1.9.3 | Apache-2.0 OR MIT | Copyright (c) 2016--2017 |
| indexmap | 2.14.2 | Apache-2.0 OR MIT | Copyright (c) 2016--2017 |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | Copyright (c) 2016--2017 |
| indoc | 2.0.7 | MIT OR Apache-2.0 | Authors: David Tolnay |
| inotify | 0.11.5 | ISC | Copyright (c) Hanno Braun and contributors |
| inotify-sys | 0.1.8 | ISC | Copyright (c) Hanno Braun and contributors |
| inout | 0.1.4 | MIT OR Apache-2.0 | Copyright (c) 2022 The RustCrypto Project Developers; Copyright (c) 2022 Artyom Pavlov |
| inout | 0.2.6 | MIT OR Apache-2.0 | Copyright (c) 2022-2025 The RustCrypto Project Developers; Copyright (c) 2022 Artyom Pavlov |
| inventory | 0.3.25 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ipnet | 2.11.0 | MIT OR Apache-2.0 | Copyright 2017 Juniper Networks, Inc. |
| ipnet | 2.12.2 | MIT OR Apache-2.0 | Copyright 2017 Juniper Networks, Inc. |
| ipnet | 2.12.3 | MIT OR Apache-2.0 | Copyright 2017 Juniper Networks, Inc. |
| iprange | 0.6.7 | MIT | Copyright (c) 2017 Yilin Chen |
| iref | 3.2.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| iref-core | 3.2.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| iri-string | 0.7.9 | MIT OR Apache-2.0 | Copyright 2019-2024 YOSHIOKA Takuma |
| itertools | 0.14.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| itertools | 0.15.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| itoa | 1.0.15 | MIT OR Apache-2.0 | Authors: David Tolnay |
| itoa | 1.0.19 | MIT OR Apache-2.0 | Authors: David Tolnay |
| jiff | 0.2.46 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff | 1.0.3 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-core | 0.1.8 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-core | 1.0.2 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-tzdb | 0.1.10 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-tzdb | 1.0.0 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-tzdb-platform | 0.1.3 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jiff-tzdb-platform | 1.0.0 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| jni | 0.22.4 | MIT OR Apache-2.0 | Authors: jni team |
| jni-macros | 0.22.4 | MIT OR Apache-2.0 |  |
| jni-sys | 0.4.1 | MIT OR Apache-2.0 | Copyright (c) 2015 The rust-jni-sys Developers |
| jni-sys-macros | 0.4.1 | MIT OR Apache-2.0 | Authors: Robert Bragg |
| js-sys | 0.3.83 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| json-ld | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-compaction | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-context-processing | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-core | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-expansion | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-serialization | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-ld-syntax | 0.21.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-number | 0.4.9 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| json-patch | 0.2.7 | MIT OR Apache-2.0 | Copyright (c) 2017 Ivan Dubrov |
| json-syntax | 0.12.5 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| k256 | 0.13.4 | Apache-2.0 OR MIT | Copyright (c) 2020-2024 RustCrypto Developers |
| k256 | 0.14.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2024 RustCrypto Developers |
| keccak | 0.1.6 | Apache-2.0 OR MIT | Copyright (c) 2018-2022 RustCrypto Developers |
| keccak | 0.2.2 | Apache-2.0 OR MIT | Copyright (c) 2018-2026 The RustCrypto Project Developers |
| keccak-hash | 0.7.0 | MIT OR Apache-2.0 | Authors: Parity Technologies |
| kqueue | 1.2.1 | MIT | Copyright (c) 2016 William Orr |
| kqueue-sys | 1.1.2 | MIT | Copyright (c) 2016 William Orr |
| langtag | 0.4.0 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| lazy_static | 1.5.0 | MIT OR Apache-2.0 | Copyright (c) 2010 The Rust Project Developers |
| lazy_static | 1.5.1 | MIT OR Apache-2.0 | Authors: Marvin Löbel |
| lexical | 7.0.5 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| lexical-core | 1.0.6 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| lexical-parse-float | 1.0.6 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| lexical-parse-integer | 1.0.6 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| lexical-util | 1.0.7 | MIT OR Apache-2.0 | Authors: Alex Huszagh |
| lexical-write-float | 1.0.6 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| lexical-write-integer | 1.0.6 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2014, the V8 project authors. All rights reserved. |
| libc | 0.2.189 | MIT OR Apache-2.0 | Copyright (c) The Rust Project Developers |
| libc | 0.2.191 | MIT OR Apache-2.0 | Copyright (c) The Rust Project Developers |
| libcrux-intrinsics | 0.0.10 | Apache-2.0 | Authors: Cryspen |
| libcrux-ml-kem | 0.0.12 | Apache-2.0 | Authors: Cryspen |
| libcrux-platform | 0.0.4 | Apache-2.0 | Authors: Cryspen |
| libcrux-secrets | 0.0.8 | Apache-2.0 | Authors: Cryspen |
| libcrux-sha3 | 0.0.12 | Apache-2.0 | Authors: Cryspen |
| libcrux-traits | 0.0.10 | Apache-2.0 | Authors: Cryspen |
| libipld | 0.14.0 | MIT OR Apache-2.0 | Authors: David Craven |
| libipld-cbor | 0.14.0 | MIT OR Apache-2.0 | Authors: David Craven |
| libipld-cbor-derive | 0.14.0 | MIT OR Apache-2.0 | Authors: David Craven |
| libipld-core | 0.14.0 | MIT OR Apache-2.0 | Authors: David Craven |
| libipld-json | 0.14.0 | MIT OR Apache-2.0 | Authors: Irakli Gozalishvili |
| libipld-macro | 0.14.0 | MIT OR Apache-2.0 | Authors: David Craven |
| libloading | 0.8.9 | ISC | Copyright © 2015, Simonas Kazlauskas |
| liblzma | 0.4.9 | MIT OR Apache-2.0 | Copyright (c) 2016-2023 Alex Crichton and Portable-Network-Archive Developers |
| liblzma-sys | 0.4.9 | MIT OR Apache-2.0 | Copyright (c) 2016-2023 Alex Crichton and Portable-Network-Archive Developers |
| libm | 0.2.15 | MIT | Copyright (c) 2018 Jorge Aparicio; Copyright © 2005-2020 Rich Felker, et al. |
| libm | 0.2.16 | MIT | Copyright (c) 2018 Jorge Aparicio; Copyright © 2005-2020 Rich Felker, et al. |
| libsqlite3-sys | 0.30.1 | MIT | Copyright (c) 2014-2021 The rusqlite developers |
| libsqlite3-sys | 0.38.2 | MIT | Copyright (c) 2014 The rusqlite developers |
| link-cplusplus | 1.0.12 | MIT OR Apache-2.0 | Authors: David Tolnay |
| linked-data | 0.1.2 | MIT OR Apache-2.0 | Authors: Spruce Systems, Inc. |
| linked-data-derive | 0.1.0 | MIT OR Apache-2.0 | Authors: Spruce Systems, Inc. |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Authors: Dan Gohman |
| litemap | 0.8.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| litemap | 0.8.3 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| litrs | 1.0.0 | MIT OR Apache-2.0 | Copyright (c) 2020 Project Developers |
| livekit-common | 0.2.2 | Apache-2.0 |  |
| livekit-data-stream | 0.3.2 | Apache-2.0 |  |
| livekit-datatrack | 0.3.2 | Apache-2.0 |  |
| livekit-net | 0.2.0 | Apache-2.0 |  |
| livekit-protocol | 0.11.0 | Apache-2.0 |  |
| livekit-region | 0.1.2 | Apache-2.0 |  |
| livekit-rpc | 0.4.2 | Apache-2.0 |  |
| livekit-signaling | 0.4.1 | Apache-2.0 |  |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | Copyright (c) 2016 The Rust Project Developers |
| locspan | 0.8.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| locspan-derive | 0.6.0 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| log | 0.4.29 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| log | 0.4.35 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| lru-slab | 0.1.3 | MIT OR Apache-2.0 OR Zlib | Copyright (c) 2024 The lru-slab Developers |
| malloc_buf | 0.0.6 | MIT | Authors: Steven Sheldon |
| match-lookup | 0.1.1 | MIT | Authors: mriise |
| matrix-pickle | 0.2.3 | Apache-2.0 |  |
| matrix-pickle-derive | 0.2.3 | Apache-2.0 |  |
| md-5 | 0.10.6 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| memchr | 2.7.6 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| memchr | 2.8.3 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| memchr | 2.8.4 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| memmap2 | 0.9.12 | MIT OR Apache-2.0 | Copyright [2015] [Dan Burkert]; Copyright (c) 2020 Yevhenii Reizner |
| metal | 0.18.0 | MIT OR Apache-2.0 | Copyright (c) 2010 The Rust Project Developers |
| mime | 0.3.17 | MIT OR Apache-2.0 | Copyright (c) 2014 Sean McArthur |
| mime_guess | 2.0.5 | MIT | Copyright (c) 2015 Austin Bonander |
| minimal-lexical | 0.2.1 | MIT OR Apache-2.0 | Copyright (c) 2009 The Go Authors. All rights reserved. |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | Copyright 2013-2014 RAD Game Tools and Valve Software; Copyright 2010-2014 Rich Geldreich and Tenacious Software LLC |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | Copyright 2013-2014 RAD Game Tools and Valve Software; Copyright 2010-2014 Rich Geldreich and Tenacious Software LLC |
| mio | 1.2.2 | MIT | Copyright (c) 2014 Carl Lerche and other MIO contributors |
| mio | 1.2.5 | MIT | Copyright (c) 2014 Carl Lerche and other MIO contributors |
| mio | 1.2.6 | MIT | Copyright (c) 2014 Carl Lerche and other MIO contributors |
| moka | 0.12.11 | (MIT OR Apache-2.0) AND Apache-2.0 | Copyright 2020 - 2025 Tatsuya Kawano; Copyright (c) 2020 - 2025 Tatsuya Kawano |
| mown | 0.2.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| moxcms | 0.8.2 | BSD-3-Clause OR Apache-2.0 | Copyright 2024 Radzivon Bartoshyk; Copyright (c) Radzivon Bartoshyk. All rights reserved. |
| multibase | 0.8.0 | MIT | Authors: Friedel Ziegelmayer |
| multibase | 0.9.2 | MIT | Copyright (C) Friedel Ziegelmayer |
| multihash | 0.16.3 | MIT | Copyright (C) 2015-2016 Friedel Ziegelmayer |
| multihash | 0.19.3 | MIT | Copyright (C) 2015-2016 Friedel Ziegelmayer |
| multihash-derive | 0.8.1 | MIT | Authors: David Craven |
| nanorand | 0.7.0 | Zlib | Copyright (c) 2021 lucy |
| native-tls | 0.2.14 | MIT OR Apache-2.0 | Copyright (c) 2016 The rust-native-tls Developers |
| nix | 0.31.4 | MIT | Copyright (c) 2015 Carl Lerche + nix-rust Authors |
| nokhwa | 0.10.11 | Apache-2.0 | Authors: l1npengtul |
| nokhwa-bindings-linux | 0.1.4 | Apache-2.0 |  |
| nokhwa-bindings-macos | 0.2.4 | Apache-2.0 | Authors: l1npengtul |
| nokhwa-bindings-windows | 0.4.6 | Apache-2.0 | Authors: l1npengtul |
| nokhwa-core | 0.1.9 | Apache-2.0 | Authors: l1npengtul |
| nom | 7.1.3 | MIT | Copyright (c) 2014-2019 Geoffroy Couprie |
| nonany | 0.3.0 | MIT OR Apache-2.0 | Authors: Rick de Water |
| notify | 8.2.2 | CC0-1.0 | Authors: Félix Saparelli, Daniel Faust, Aron Heinecke |
| notify-types | 2.3.1 | MIT OR Apache-2.0 | Copyright 2023 Notify Contributors; Copyright (c) 2023 Notify Contributors |
| ntapi | 0.4.3 | Apache-2.0 OR MIT | Authors: MSxDOS |
| num-bigint | 0.4.6 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-bigint | 0.4.8 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-bigint-dig | 0.8.6 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt |
| num-derive | 0.3.3 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-integer | 0.1.46 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-integer | 0.1.47 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-iter | 0.1.45 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-iter | 0.1.46 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-rational | 0.4.2 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| num_enum | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | Copyright (c) 2018, Daniel Wagner-Hall |
| num_enum_derive | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | Copyright (c) 2018, Daniel Wagner-Hall |
| objc | 0.2.7 | MIT | Copyright (c) Steven Sheldon |
| objc2 | 0.6.5 | MIT | Authors: Mads Marquart |
| objc2-core-foundation | 0.3.2 | Zlib OR Apache-2.0 OR MIT |  |
| objc2-encode | 4.1.0 | MIT | Authors: Mads Marquart |
| objc2-foundation | 0.3.2 | MIT |  |
| objc2-io-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT |  |
| objc_exception | 0.1.2 | MIT | Authors: Steven Sheldon |
| once_cell | 1.21.3 | MIT OR Apache-2.0 | Authors: Aleksey Kladov |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | Authors: Aleksey Kladov |
| oneshot-fused-workaround | 0.8.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| opaque-debug | 0.3.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2024 The RustCrypto Project Developers |
| openssl | 0.10.82 | Apache-2.0 | Copyright 2011-2017 Google Inc. |
| openssl-macros | 0.1.1 | MIT OR Apache-2.0 | Copyright (c) 2022 Steven Fackler |
| openssl-probe | 0.1.6 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| openssl-probe | 0.2.2 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| openssl-sys | 0.9.118 | MIT | Copyright (c) 2014 Alex Crichton |
| option-ext | 0.2.0 | MPL-2.0 | Authors: Simon Ochsenreither |
| ordered-float | 2.10.1 | MIT | Copyright (c) 2015 Jonathan Reem |
| ordered-float | 3.9.2 | MIT | Copyright (c) 2015 Jonathan Reem |
| ordered-float | 4.6.0 | MIT | Copyright (c) 2015 Jonathan Reem |
| os_info | 3.15.0 | MIT | Copyright (c) 2017 Stanislav Tkach |
| os_str_bytes | 6.6.1 | MIT OR Apache-2.0 | Copyright (c) 2019 dylni (https://github.com/dylni) |
| owning_ref | 0.4.1 | MIT | Copyright (c) 2015 Marvin Löbel |
| p256 | 0.13.2 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 RustCrypto Developers |
| p256 | 0.14.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 RustCrypto Developers |
| p384 | 0.13.1 | Apache-2.0 OR MIT | Copyright (c) 2020-2021 RustCrypto Developers |
| p384 | 0.14.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2021 RustCrypto Developers |
| p521 | 0.13.3 | Apache-2.0 OR MIT | Copyright (c) 2020-2022 RustCrypto Developers |
| p521 | 0.14.1 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 RustCrypto Developers |
| parking | 2.2.1 | Apache-2.0 OR MIT | Copyright 2014-2020 The Rust Project Developers |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | Copyright (c) 2016 The Rust Project Developers |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | Copyright (c) 2016 The Rust Project Developers |
| password-hash | 0.5.0 | MIT OR Apache-2.0 | Copyright (c) 2020-2023 RustCrypto Developers |
| paste | 1.0.15 | MIT OR Apache-2.0 | Authors: David Tolnay |
| pbjson | 0.9.0 | MIT |  |
| pbjson-types | 0.9.0 | MIT |  |
| pct-str | 2.0.0 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| pem-rfc7468 | 0.3.1 | Apache-2.0 OR MIT | Copyright (c) 2021 The RustCrypto Project Developers |
| pem-rfc7468 | 0.7.0 | Apache-2.0 OR MIT | Copyright (c) 2021 The RustCrypto Project Developers |
| pem-rfc7468 | 1.0.0 | Apache-2.0 OR MIT | Copyright (c) 2021-2025 The RustCrypto Project Developers |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | Copyright (c) 2013-2025 The rust-url developers |
| permutohedron | 0.2.4 | MIT OR Apache-2.0 | Copyright (c) 2015-2017 Ulrik Sverdrup "bluss" |
| phf | 0.14.0 | MIT | Copyright (c) 2014-2022 Steven Fackler, Yuki Okushi |
| phf_generator | 0.14.0 | MIT | Copyright (c) 2014-2022 Steven Fackler, Yuki Okushi |
| phf_macros | 0.14.0 | MIT | Copyright (c) 2014-2022 Steven Fackler, Yuki Okushi |
| phf_shared | 0.14.0 | MIT | Copyright (c) 2014-2022 Steven Fackler, Yuki Okushi |
| pin-project | 1.1.10 | Apache-2.0 OR MIT |  |
| pin-project | 1.2.0 | Apache-2.0 OR MIT |  |
| pin-project-internal | 1.1.10 | Apache-2.0 OR MIT |  |
| pin-project-internal | 1.2.0 | Apache-2.0 OR MIT |  |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT |  |
| pin-utils | 0.1.0 | MIT OR Apache-2.0 | Copyright 2018 The pin-utils authors; Copyright (c) 2018 The pin-utils authors |
| pkcs1 | 0.3.3 | Apache-2.0 OR MIT | Copyright (c) 2021 The RustCrypto Project Developers |
| pkcs1 | 0.7.5 | Apache-2.0 OR MIT | Copyright (c) 2021-2023 The RustCrypto Project Developers |
| pkcs1 | 0.8.0 | Apache-2.0 OR MIT | Copyright (c) 2021-2026 The RustCrypto Project Developers |
| pkcs8 | 0.10.2 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 The RustCrypto Project Developers |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2026 The RustCrypto Project Developers |
| pkcs8 | 0.8.0 | Apache-2.0 OR MIT | Copyright (c) 2020 The RustCrypto Project Developers |
| plain | 0.2.3 | MIT OR Apache-2.0 | Copyright (c) 2017 Plain contributors |
| poly1305 | 0.8.0 | Apache-2.0 OR MIT | Copyright (c) 2015-2019 RustCrypto Developers |
| poly1305 | 0.9.1 | Apache-2.0 OR MIT | Copyright (c) 2015-2026 The RustCrypto Project Developers |
| polyval | 0.6.2 | Apache-2.0 OR MIT | Copyright (c) 2019-2023 RustCrypto Developers |
| polyval | 0.7.3 | Apache-2.0 OR MIT | Copyright (c) 2019-2026 The RustCrypto Project Developers |
| portable-atomic | 1.11.1 | Apache-2.0 OR MIT |  |
| postage | 0.5.0 | MIT | Copyright (c) 2022 Austin Jones |
| potential_utf | 0.1.4 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| potential_utf | 0.1.6 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| powerfmt | 0.2.0 | MIT OR Apache-2.0 | Copyright 2023 Jacob Pratt et al.; Copyright (c) 2023 Jacob Pratt et al. |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | Copyright 2023 Jacob Pratt et al.; Copyright (c) 2023 Jacob Pratt et al. |
| ppv-lite86 | 0.2.21 | MIT OR Apache-2.0 | Copyright 2019 The CryptoCorrosion Contributors; Copyright (c) 2019 The CryptoCorrosion Contributors |
| pretty_dtoa | 0.3.0 | MIT OR Apache-2.0 | Authors: Matthew Torrence |
| primefield | 0.14.0 | Apache-2.0 OR MIT | Copyright (c) 2024-2026 RustCrypto Developers |
| primeorder | 0.13.6 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 RustCrypto Developers |
| primeorder | 0.14.0 | Apache-2.0 OR MIT | Copyright (c) 2020-2023 RustCrypto Developers |
| primitive-types | 0.9.1 | MIT OR Apache-2.0 | Authors: Parity Technologies |
| proc-macro-crate | 1.1.3 | Apache-2.0 OR MIT | Authors: Bastian Köcher |
| proc-macro-crate | 3.5.0 | MIT OR Apache-2.0 | Authors: Bastian Köcher |
| proc-macro-error | 1.0.4 | MIT OR Apache-2.0 | Copyright 2019-2020 CreepySkeleton; Copyright (c) 2019-2020 CreepySkeleton |
| proc-macro-error-attr | 1.0.4 | MIT OR Apache-2.0 | Copyright 2019-2020 CreepySkeleton; Copyright (c) 2019-2020 CreepySkeleton |
| proc-macro2 | 1.0.103 | MIT OR Apache-2.0 | Authors: David Tolnay, Alex Crichton |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | Authors: David Tolnay, Alex Crichton |
| prost | 0.14.6 | Apache-2.0 | Authors: Dan Burkert, Lucio Franco, Casper Meijn, Tokio Contributors |
| prost-derive | 0.14.6 | Apache-2.0 | Authors: Dan Burkert, Lucio Franco, Casper Meijn, Tokio Contributors |
| pwd-grp | 1.0.2 | MIT | Copyright (C) 2022 Ian Jackson and contributors |
| pxfm | 0.2.1 | BSD-3-Clause OR Apache-2.0 | Copyright 2024 Radzivon Bartoshyk; Copyright (c) Radzivon Bartoshyk. All rights reserved. |
| quinn | 0.11.12 | MIT OR Apache-2.0 | Copyright (c) 2018 The quinn Developers |
| quinn-proto | 0.11.19 | MIT OR Apache-2.0 | Copyright (c) 2018 The quinn Developers |
| quinn-udp | 0.5.16 | MIT OR Apache-2.0 | Copyright (c) 2018 The quinn Developers |
| quote | 1.0.42 | MIT OR Apache-2.0 | Authors: David Tolnay |
| quote | 1.0.47 | MIT OR Apache-2.0 | Authors: David Tolnay |
| radium | 0.6.2 | MIT | Copyright (c) 2019 kneecaw (Nika Layzell) |
| radium | 0.7.0 | MIT | Copyright (c) 2019 kneecaw (Nika Layzell) |
| rand | 0.10.4 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand | 0.10.5 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand | 0.8.8 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand | 0.9.5 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_chacha | 0.10.0 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_chacha | 0.3.1 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_chacha | 0.9.0 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2026 The Rand Project Developers |
| rand_core | 0.6.4 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_core | 0.9.5 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_jitter | 0.6.1 | MIT OR Apache-2.0 | Copyright 2018 Developers of the Rand project; Copyright (c) 2014 The Rust Project Developers |
| rand_pcg | 0.10.3 | MIT OR Apache-2.0 | Copyright (c) 2014-2017 Melissa O'Neill and PCG Project contributors; Copyright 2018 Developers of the Rand project |
| rand_xoshiro | 0.6.0 | MIT OR Apache-2.0 | Copyright (c) 2018 Developers of the Rand project |
| range-traits | 0.3.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| rangemap | 1.9.0 | MIT OR Apache-2.0 | Copyright 2019-2022 Jeff Parsons, and [contributors](https://github.com/jeffparsons/rangemap/contributors); Copyright 2019 Jeffrey Parsons |
| raw-btree | 0.3.3 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| rdf-types | 0.22.5 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| rdrand | 0.9.0 | ISC | Copyright © 2014, Simonas Kazlauskas |
| ref-cast | 1.0.25 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ref-cast | 1.0.27 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ref-cast-impl | 1.0.25 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ref-cast-impl | 1.0.27 | MIT OR Apache-2.0 | Authors: David Tolnay |
| regex | 1.13.2 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | Copyright (c) 2014 The Rust Project Developers |
| replace_with | 0.1.8 | MIT OR Apache-2.0 | Authors: Alec Mocatta |
| reqwest | 0.11.27 | MIT OR Apache-2.0 | Copyright 2016 Sean McArthur; Copyright (c) 2016 Sean McArthur |
| reqwest | 0.12.25 | MIT OR Apache-2.0 | Copyright 2016 Sean McArthur; Copyright (c) 2016-2025 Sean McArthur |
| reqwest | 0.12.28 | MIT OR Apache-2.0 | Copyright 2016 Sean McArthur; Copyright (c) 2016-2025 Sean McArthur |
| reqwest | 0.13.5 | MIT OR Apache-2.0 | Copyright 2016 Sean McArthur; Copyright (c) 2016-2026 Sean McArthur |
| reseeding_rng | 0.10.7 | Apache-2.0 | Authors: LiosK |
| retry-error | 0.14.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| rfc6979 | 0.4.0 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2022 RustCrypto Developers |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT | Copyright 2018-2022 RustCrypto Developers; Copyright (c) 2018-2026 RustCrypto Developers |
| ring | 0.17.14 | Apache-2.0 AND ISC | Copyright (c) 2009 The Go Authors. All rights reserved.; Copyright 2015 The Chromium Authors. All rights reserved. |
| ripemd160 | 0.9.1 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| rsa | 0.10.0 | MIT OR Apache-2.0 | Authors: RustCrypto Developers, dignifiedquire |
| rsa | 0.6.1 | MIT OR Apache-2.0 | Authors: RustCrypto Developers, dignifiedquire |
| rsa | 0.9.10 | MIT OR Apache-2.0 | Authors: RustCrypto Developers, dignifiedquire |
| rtrb | 0.3.6 | MIT OR Apache-2.0 | Authors: Stjepan Glavina, Matthias Geier |
| rusqlite | 0.40.2 | MIT | Copyright (c) 2014 The rusqlite developers |
| rustc-hash | 2.1.3 | Apache-2.0 OR MIT | Authors: The Rust Project Developers |
| rustc-hash | 2.1.4 | Apache-2.0 OR MIT | Authors: The Rust Project Developers |
| rusticata-macros | 4.1.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Pierre Chifflier |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Authors: Dan Gohman, Jakub Konka |
| rustls | 0.21.12 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls-native-certs | 0.8.2 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls-native-certs | 0.8.5 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls-pemfile | 1.0.4 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| rustls-pki-types | 1.13.1 | MIT OR Apache-2.0 | Copyright 2023 Dirkjan Ochtman; Copyright (c) 2023 Dirkjan Ochtman |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | Copyright 2023 Dirkjan Ochtman; Copyright (c) 2023 Dirkjan Ochtman |
| rustls-platform-verifier | 0.7.1 | MIT OR Apache-2.0 | Copyright (c) 2022 1Password |
| rustls-platform-verifier-android | 0.2.0 | MIT OR Apache-2.0 |  |
| rustls-webpki | 0.101.7 | ISC | Copyright 2015 Brian Smith. |
| rustls-webpki | 0.103.16 | ISC | Copyright 2015 Brian Smith. |
| rustls-webpki | 0.103.17 | ISC | Copyright 2015 Brian Smith. |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | Authors: David Tolnay |
| ryu | 1.0.20 | Apache-2.0 OR BSL-1.0 | Authors: David Tolnay |
| ryu | 1.0.23 | Apache-2.0 OR BSL-1.0 | Authors: David Tolnay |
| ryu-js | 0.2.2 | Apache-2.0 OR BSL-1.0 | Authors: David Tolnay, boa-dev |
| ryu-js | 1.0.2 | Apache-2.0 OR BSL-1.0 | Authors: David Tolnay, boa-dev |
| ryu_floating_decimal | 0.1.0 | Apache-2.0 | Authors: Matt Torrence |
| safelog | 0.10.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| salsa20 | 0.10.2 | MIT OR Apache-2.0 | Copyright (c) 2019 Eric McCorkle |
| same-file | 1.0.6 | Unlicense OR MIT | Copyright (c) 2017 Andrew Gallant |
| sanitize-filename | 0.6.0 | MIT | Copyright (c) 2024 Sanitize Filename contributors |
| saturating-time | 0.6.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Clara Engler |
| schannel | 0.1.28 | MIT | Copyright (c) 2015 steffengy |
| schannel | 0.1.31 | MIT | Copyright (c) 2015 steffengy |
| schemars | 0.9.0 | MIT | Copyright (c) 2019 Graham Esau |
| schemars | 1.1.0 | MIT | Copyright (c) 2019 Graham Esau |
| schemars | 1.2.3 | MIT | Copyright (c) 2019 Graham Esau |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | Copyright (c) 2016-2019 Ulrik Sverdrup "bluss" and scopeguard developers |
| scroll | 0.12.0 | MIT | Copyright (c) m4b 2016 |
| scroll_derive | 0.12.1 | MIT | Copyright (c) 2017 |
| sct | 0.7.1 | Apache-2.0 OR ISC OR MIT | Copyright (c) 2016, Joseph Birr-Pixton; Copyright (c) 2016 Joseph Birr-Pixton |
| sec1 | 0.7.3 | Apache-2.0 OR MIT | Copyright (c) 2021-2022 The RustCrypto Project Developers |
| sec1 | 0.8.1 | Apache-2.0 OR MIT | Copyright (c) 2021-2026 The RustCrypto Project Developers |
| security-framework | 2.11.1 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Fackler |
| security-framework | 3.5.1 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Fackler |
| security-framework | 3.7.0 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Fackler |
| security-framework-sys | 2.15.0 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Fackler |
| security-framework-sys | 2.17.0 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Fackler |
| self_cell | 1.2.1 | Apache-2.0 OR GPL-2.0-only | Authors: Lukas Bergdoll |
| semver | 1.0.27 | MIT OR Apache-2.0 | Authors: David Tolnay |
| semver | 1.0.28 | MIT OR Apache-2.0 | Authors: David Tolnay |
| serde | 1.0.229 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde | 1.0.230 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde-attributes | 0.2.1 | Apache-2.0 OR MIT | Authors: vkill |
| serde-big-array | 0.3.3 | MIT OR Apache-2.0 | Copyright 2018; Copyright (c) 2018 |
| serde-enum-str | 0.4.0 | Apache-2.0 OR MIT | Authors: vkill |
| serde-json-core | 0.6.0 | MIT OR Apache-2.0 | Copyright (c) 2018 Jorge Aparicio |
| serde-rename-rule | 0.2.2 | Apache-2.0 OR MIT | Authors: vkill |
| serde-value | 0.7.0 | MIT | Copyright (c) 2016 arcnmx |
| serde-wasm-bindgen | 0.6.5 | MIT | Copyright (c) 2019 Cloudflare, Inc. |
| serde_bytes | 0.11.19 | MIT OR Apache-2.0 | Authors: David Tolnay |
| serde_cbor | 0.11.2 | MIT OR Apache-2.0 | Copyright (c) 2015 Pyfisch |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | Authors: Erick Tryzelaar, David Tolnay |
| serde_ignored | 0.1.14 | MIT OR Apache-2.0 | Authors: David Tolnay |
| serde_jcs | 0.1.0 | MIT OR Apache-2.0 | Authors: l1h3r |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |  |
| serde_json_canonicalizer | 0.3.1 | MIT | Copyright (c) 2023 Attila Mravik |
| serde_json_canonicalizer | 0.4.1 | MIT | Copyright (c) 2023 Attila Mravik |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| serde_spanned | 1.1.3 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| serde_urlencoded | 0.7.1 | MIT OR Apache-2.0 | Copyright (c) 2016 Anthony Ramine |
| serde_with | 1.14.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serde_with | 2.3.3 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serde_with | 3.25.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serde_with_macros | 1.5.2 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serde_with_macros | 2.3.3 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serde_with_macros | 3.25.0 | MIT OR Apache-2.0 | Copyright (c) 2015 |
| serdect | 0.4.3 | Apache-2.0 OR MIT | Copyright (c) 2022-2025 The RustCrypto Project Developers |
| sha1 | 0.10.6 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| sha1 | 0.10.7 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| sha1 | 0.11.0 | MIT OR Apache-2.0 | Copyright (c) 2016-2026 The RustCrypto Project Developers; Copyright (c) 2016 Artyom Pavlov |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | Copyright (c) 2016-2026 The RustCrypto Project Developers; Copyright (c) 2016 Artyom Pavlov |
| sha2 | 0.9.9 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| sha3 | 0.10.8 | MIT OR Apache-2.0 | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation |
| sha3 | 0.12.0 | MIT OR Apache-2.0 | Copyright (c) 2020-2026 The RustCrypto Project Developers; Copyright (c) 2016-2023 Artyom Pavlov, Marek Kotewicz |
| shake | 0.1.0 | MIT OR Apache-2.0 | Copyright (c) 2026 The RustCrypto Project Developers |
| shellexpand | 3.1.2 | MIT OR Apache-2.0 | Copyright (c) 2016 Vladimir Matveev |
| signal-hook-registry | 1.4.8 | MIT OR Apache-2.0 | Copyright (c) 2017 tokio-jsonrpc developers |
| signal-hook-registry | 1.4.9 | MIT OR Apache-2.0 | Copyright (c) 2017 tokio-jsonrpc developers |
| signature | 2.2.0 | Apache-2.0 OR MIT | Copyright (c) 2018-2023 RustCrypto Developers |
| signature | 3.0.0 | Apache-2.0 OR MIT | Copyright (c) 2018-2026 RustCrypto Developers |
| simd-adler32 | 0.3.10 | MIT | Copyright (c) [2021] [Marvin Countryman] |
| simd-adler32 | 0.3.8 | MIT | Copyright (c) [2021] [Marvin Countryman] |
| simd_cesu8 | 1.2.1 | Apache-2.0 OR MIT | Authors: Sean C. Roach |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 | Authors: Hans Kratz |
| simple_asn1 | 0.5.4 | ISC | Copyright (c) 2017 Adam Wick |
| siphasher | 0.3.11 | MIT OR Apache-2.0 | Copyright 2012-2016 The Rust Project Developers.; Copyright 2016-2023 Frank Denis. |
| siphasher | 1.0.4 | MIT OR Apache-2.0 | Copyright 2012-2016 The Rust Project Developers.; Copyright 2016-2026 Frank Denis. |
| sized-chunks | 0.6.5 | MPL-2.0+ | Authors: Bodil Stokke |
| slab | 0.4.11 | MIT | Copyright (c) 2019 Carl Lerche |
| slab | 0.4.12 | MIT | Copyright (c) 2019 Carl Lerche |
| slotmap | 1.1.1 | Zlib | Copyright (c) 2021 Orson Peters |
| slotmap-careful | 0.9.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| smallstr | 0.3.1 | MIT OR Apache-2.0 | Copyright (c) 2018-2020 Murarth |
| smallvec | 1.15.1 | MIT OR Apache-2.0 | Copyright (c) 2018 The Servo Project Developers |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | Copyright (c) 2018 The Servo Project Developers |
| smawk | 0.3.2 | MIT | Copyright (c) 2017 Martin Geisler |
| socket2 | 0.5.10 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| socket2 | 0.6.7 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| spin | 0.9.9 | MIT | Copyright (c) 2014 Mathijs van de Nes |
| spki | 0.5.4 | Apache-2.0 OR MIT | Copyright (c) 2021-2022 The RustCrypto Project Developers |
| spki | 0.7.3 | Apache-2.0 OR MIT | Copyright (c) 2021-2023 The RustCrypto Project Developers |
| spki | 0.8.1 | Apache-2.0 OR MIT | Copyright (c) 2021-2026 The RustCrypto Project Developers |
| sponge-cursor | 0.1.0 | MIT OR Apache-2.0 | Copyright (c) 2026 The RustCrypto Project Developers |
| sqlx | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-core | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-macros | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-macros-core | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-mysql | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-postgres | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| sqlx-sqlite | 0.8.6 | MIT OR Apache-2.0 | Copyright 2020 LaunchBadge, LLC; Copyright (c) 2020 LaunchBadge, LLC |
| ssh-cipher-fork-arti | 0.2.0 | Apache-2.0 OR MIT | Copyright (c) 2023 The RustCrypto Project Developers |
| ssh-encoding-fork-arti | 0.2.0 | Apache-2.0 OR MIT | Copyright (c) 2021-2023 The RustCrypto Project Developers |
| ssh-key-fork-arti | 0.6.7 | Apache-2.0 OR MIT | Copyright (c) 2021-2024 The RustCrypto Project Developers |
| sshkeys | 0.3.4 | BSD-2-Clause | Copyright (c) 2017 Marin Atanasov Nikolov |
| ssi | 0.12.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-caips | 0.2.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-claims | 0.4.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-claims-core | 0.1.3 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-contexts | 0.1.10 | Apache-2.0 | Copyright © 2018-2021 World Wide Web Consortium, (Massachusetts Institute of Technology, European Research Consortium for Informatics and Mathematics, Keio University, Beihang). All Rights Reserved. This work is distributed under the [W3C® Software and Document License][1] in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.; Copyright in the schema by the sponsors of schema.org (Google, Inc., Yahoo, Inc., Microsoft Corporation and Yandex) are licensed to website publishers and other third parties under the Creative Commons Attribution-ShareAlike License (version 3.0) according to their Terms of Service, please visit https://schema.org/docs/terms.html. To view a copy of this license, please visit http://creativecommons.org/licenses/by-sa/3.0/. |
| ssi-core | 0.2.3 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-cose | 0.1.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-crypto | 0.2.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-data-integrity | 0.2.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-data-integrity-core | 0.3.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-data-integrity-suites | 0.2.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-di-sd-primitives | 0.2.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-dids | 0.2.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-dids-core | 0.1.3 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-eip712 | 0.1.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-json-ld | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-jwk | 0.3.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-jws | 0.3.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-jwt | 0.3.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-multicodec | 0.2.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-rdf | 0.1.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-sd-jwt | 0.3.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-security | 0.1.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-ssh | 0.2.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-status | 0.5.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-ucan | 0.2.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-vc | 0.6.1 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-vc-jose-cose | 0.4.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-verification-methods | 0.1.3 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-verification-methods-core | 0.1.2 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| ssi-zcap-ld | 0.5.0 | Apache-2.0 | Authors: Spruce Systems, Inc. |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | Copyright (c) 2017 Robert Grosse |
| static-iref | 3.0.0 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| static-regular-grammar | 2.0.2 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| static_assertions | 1.1.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Nikolai Vazquez |
| stringprep | 0.1.5 | MIT OR Apache-2.0 | Copyright (c) 2017 The rust-stringprep Developers |
| strobe-rs | 0.13.0 | MIT OR Apache-2.0 | Copyright 2018 Michael Rosenberg; Copyright (c) 2018 Michael Rosenberg |
| strsim | 0.10.0 | MIT | Copyright (c) 2015 Danny Guo; Copyright (c) 2016 Titus Wormer |
| strsim | 0.11.1 | MIT | Copyright (c) 2015 Danny Guo; Copyright (c) 2016 Titus Wormer |
| strum | 0.28.0 | MIT | Copyright (c) 2019 Peter Glotfelty |
| strum_macros | 0.28.0 | MIT | Copyright (c) 2019 Peter Glotfelty |
| subtle | 2.6.1 | BSD-3-Clause | Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.; Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved. |
| syn | 1.0.109 | MIT OR Apache-2.0 | Authors: David Tolnay |
| syn | 2.0.111 | MIT OR Apache-2.0 | Authors: David Tolnay |
| syn | 2.0.119 | MIT OR Apache-2.0 | Authors: David Tolnay |
| syn | 3.0.10 | MIT OR Apache-2.0 | Authors: David Tolnay |
| sync_wrapper | 0.1.2 | Apache-2.0 | Authors: Actyx AG |
| sync_wrapper | 1.0.2 | Apache-2.0 | Authors: Actyx AG |
| sync_wrapper | 1.0.3 | Apache-2.0 | Authors: Actyx AG |
| synstructure | 0.12.6 | MIT | Copyright 2016 Nika Layzell |
| synstructure | 0.13.2 | MIT | Copyright 2016 Nika Layzell |
| synstructure | 0.14.0 | MIT | Copyright 2016 Nika Layzell |
| sysinfo | 0.38.4 | MIT | Copyright (c) 2015 Guillaume Gomez |
| system-configuration | 0.5.1 | MIT OR Apache-2.0 | Authors: Mullvad VPN |
| system-configuration-sys | 0.5.0 | MIT OR Apache-2.0 | Authors: Mullvad VPN |
| tagptr | 0.2.0 | MIT OR Apache-2.0 | Copyright 2021 Oliver Giersch; Copyright (c) 2021 Oliver Giersch |
| tap | 1.0.1 | MIT | Copyright (c) 2017 Elliot Linder |
| tempfile | 3.23.0 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Allen |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | Copyright (c) 2015 Steven Allen |
| textwrap | 0.16.2 | MIT | Copyright (c) 2016 Martin Geisler |
| thiserror | 1.0.69 | MIT OR Apache-2.0 | Authors: David Tolnay |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | Authors: David Tolnay |
| thiserror-impl | 1.0.69 | MIT OR Apache-2.0 | Authors: David Tolnay |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | Authors: David Tolnay |
| time | 0.3.47 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| time | 0.3.55 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| time-core | 0.1.8 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| time-core | 0.1.9 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| time-macros | 0.2.27 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| time-macros | 0.2.32 | MIT OR Apache-2.0 | Copyright (c) Jacob Pratt et al. |
| tiny-keccak | 2.0.2 | CC0-1.0 | Authors: debris |
| tinystr | 0.8.2 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| tinystr | 0.8.5 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| tinyvec | 1.10.0 | Zlib OR Apache-2.0 OR MIT | Copyright (c) 2019 Daniel "Lokathor" Gee. |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | Copyright (c) 2019 Daniel "Lokathor" Gee. |
| tinyvec_macros | 0.1.1 | MIT OR Apache-2.0 OR Zlib | Copyright 2020 Tomasz "Soveu" Marx; Copyright (c) 2020 Soveu |
| tokio | 1.53.3 | MIT | Copyright (c) Tokio Contributors |
| tokio | 1.54.1 | MIT | Copyright (c) Tokio Contributors |
| tokio | 1.54.2 | MIT | Copyright (c) Tokio Contributors |
| tokio-macros | 2.7.2 | MIT | Copyright (c) 2019 Yoshua Wuyts; Copyright (c) Tokio Contributors |
| tokio-native-tls | 0.3.1 | MIT | Copyright (c) 2019 Tokio Contributors |
| tokio-rustls | 0.24.1 | MIT OR Apache-2.0 | Copyright 2017 quininer kel; Copyright (c) 2017 quininer kel |
| tokio-rustls | 0.26.4 | MIT OR Apache-2.0 | Copyright 2017 quininer kel; Copyright (c) 2017 quininer kel |
| tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | Copyright 2017 quininer kel; Copyright (c) 2017 quininer kel |
| tokio-stream | 0.1.17 | MIT | Copyright (c) Tokio Contributors |
| tokio-stream | 0.1.19 | MIT | Copyright (c) Tokio Contributors |
| tokio-tungstenite | 0.29.0 | MIT | Copyright (c) 2017 Daniel Abramov; Copyright (c) 2017 Alexey Galakhov |
| tokio-util | 0.7.17 | MIT | Copyright (c) Tokio Contributors |
| tokio-util | 0.7.20 | MIT | Copyright (c) Tokio Contributors |
| toml | 0.5.11 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| toml | 0.8.23 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_datetime | 0.6.11 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_datetime | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_edit | 0.22.27 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_edit | 0.25.21+spec-1.1.0 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_parser | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_write | 0.1.2 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| toml_writer | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | Copyright (c) Individual contributors |
| tor-async-utils | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-basic-utils | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-bytes | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-cell | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-cert | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-chanmgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-checkable | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-circmgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-config | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-config-path | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-consdiff | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-dirclient | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-dircommon | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson, Clara Engler |
| tor-dirmgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-error | 0.48.0 | MIT OR Apache-2.0 | Authors: Ian Jackson |
| tor-general-addr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-guardmgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-hsclient | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-hscrypto | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-key-forge | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc. |
| tor-keymgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Gabriela Moldovan |
| tor-linkspec | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-llcrypto | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-log-ratelim | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc. |
| tor-memquota | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Ian Jackson |
| tor-memquota-cost | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Ian Jackson |
| tor-netdir | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-netdoc | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-persist | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-proto | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-protover | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-ptmgr | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-relay-selection | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-rtcompat | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-socksproto | 0.48.0 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| tor-units | 0.48.0 | MIT OR Apache-2.0 | Authors: Dennis Jackson |
| tower | 0.5.2 | MIT | Copyright (c) 2019 Tower Contributors |
| tower | 0.5.3 | MIT | Copyright (c) 2019 Tower Contributors |
| tower-http | 0.6.11 | MIT | Copyright (c) 2019-2021 Tower Contributors |
| tower-http | 0.6.8 | MIT | Copyright (c) 2019-2021 Tower Contributors |
| tower-layer | 0.3.3 | MIT | Copyright (c) 2019 Tower Contributors |
| tower-service | 0.3.3 | MIT | Copyright (c) 2019 Tower Contributors |
| tracing | 0.1.43 | MIT | Copyright (c) 2019 Tokio Contributors |
| tracing | 0.1.44 | MIT | Copyright (c) 2019 Tokio Contributors |
| tracing-attributes | 0.1.31 | MIT | Copyright (c) 2019 Tokio Contributors |
| tracing-core | 0.1.35 | MIT | Copyright (c) 2019 Tokio Contributors |
| tracing-core | 0.1.36 | MIT | Copyright (c) 2019 Tokio Contributors |
| tracing-core | 0.1.37 | MIT | Copyright (c) 2019 Tokio Contributors |
| treediff | 3.0.2 | MIT OR Apache-2.0 | Authors: Sebastian Thiel |
| try-lock | 0.2.5 | MIT | Copyright (c) 2018-2023 Sean McArthur; Copyright (c) 2016 Alex Crichton |
| tungstenite | 0.29.0 | MIT OR Apache-2.0 | Copyright (c) 2017 Alexey Galakhov; Copyright (c) 2016 Jason Housley |
| typed-index-collections | 3.5.0 | MIT OR Apache-2.0 | Copyright (c) 2020 Andrey Zheleznov |
| typenum | 1.20.1 | MIT OR Apache-2.0 | Copyright 2014 Paho Lurie-Gregg; Copyright (c) 2014 Paho Lurie-Gregg |
| uint | 0.9.5 | MIT OR Apache-2.0 | Authors: Parity Technologies |
| uncased | 0.9.10 | MIT OR Apache-2.0 | Copyright (c) 2020 Sergio Benitez |
| unicase | 2.8.1 | MIT OR Apache-2.0 | Copyright (c) 2014-2017 Sean McArthur |
| unicode-bidi | 0.3.18 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| unicode-ident | 1.0.22 | (MIT OR Apache-2.0) AND Unicode-3.0 | Copyright © 1991-2023 Unicode, Inc. |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | Copyright © 1991-2023 Unicode, Inc. |
| unicode-normalization | 0.1.25 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| unicode-properties | 0.1.4 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| unicode-segmentation | 1.13.3 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| unicode-xid | 0.2.6 | MIT OR Apache-2.0 | Copyright (c) 2015 The Rust Project Developers |
| uniffi | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_bindgen | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_checksum_derive | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_core | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_macros | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_meta | 0.28.3 | MPL-2.0 |  |
| uniffi_testing | 0.28.3 | MPL-2.0 | Authors: Firefox Sync Team |
| uniffi_udl | 0.28.3 | MPL-2.0 |  |
| universal-hash | 0.5.1 | MIT OR Apache-2.0 | Copyright (c) 2019-2020 RustCrypto Developers |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 | Copyright (c) 2019-2025 RustCrypto Developers |
| unsigned-varint | 0.7.2 | MIT | Copyright 2018 Parity Technologies (UK) Ltd. |
| unsigned-varint | 0.8.0 | MIT | Copyright 2018 Parity Technologies (UK) Ltd. |
| untrusted | 0.9.0 | ISC | // Copyright 2015-2016 Brian Smith. |
| unty | 0.0.4 | MIT OR Apache-2.0 | Copyright 2023 Bincode; Copyright (c) 2023 Bincode |
| url | 2.5.9 | MIT OR Apache-2.0 | Copyright (c) 2013-2025 The rust-url developers |
| utf8-decode | 1.0.1 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| utf8_iter | 1.0.4 | Apache-2.0 OR MIT | Authors: Henri Sivonen |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | Authors: Henri Sivonen |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | Authors: Henri Sivonen |
| uuid | 1.19.0 | Apache-2.0 OR MIT | Copyright (c) 2014 The Rust Project Developers; Copyright (c) 2018 Ashley Mannix, Christopher Armstrong, Dylan DPC, Hunar Roop Kahlon |
| uuid | 1.29.3 | Apache-2.0 OR MIT | Copyright (c) 2014 The Rust Project Developers; Copyright (c) 2018 Ashley Mannix, Christopher Armstrong, Dylan DPC, Hunar Roop Kahlon |
| v4l | 0.14.0 | MIT | Copyright (c) 2020 Christopher N. Hesse. |
| v4l2-sys-mit | 0.3.0 | MIT | Authors: Christopher N. Hesse |
| varint | 0.9.0 | MIT | Copyright (c) 2015 Techern |
| visibility | 0.1.1 | Zlib OR MIT OR Apache-2.0 | Copyright 2024 Daniel Henry-Mantilla; Copyright (c) 2024 Daniel Henry-Mantilla |
| vodozemac | 0.12.0 | Apache-2.0 | Authors: Damir Jelić, Denis Kasak |
| void | 1.0.2 | MIT | Authors: Jonathan Reem |
| walkdir | 2.5.1 | Unlicense OR MIT | Copyright (c) 2015 Andrew Gallant |
| want | 0.3.1 | MIT | Copyright (c) 2018-2019 Sean McArthur |
| want | 0.3.2 | MIT | Copyright (c) 2018-2019 Sean McArthur |
| wasm-bindgen | 0.2.106 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| wasm-bindgen-futures | 0.4.56 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| wasm-bindgen-macro | 0.2.106 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| wasm-bindgen-macro-support | 0.2.106 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| wasm-bindgen-shared | 0.2.106 | MIT OR Apache-2.0 | Copyright (c) 2014 Alex Crichton |
| weak-table | 0.4.0 | MIT | Copyright (c) 2018 Jesse A. Tov; Copyright 2026 Nick Mathewson |
| web-time-compat | 0.3.1 | MIT OR Apache-2.0 | Authors: The Tor Project, Inc., Nick Mathewson |
| webpki-roots | 0.25.4 | MPL-2.0 |  |
| webpki-roots | 0.26.11 | CDLA-Permissive-2.0 |  |
| webpki-roots | 1.0.10 | CDLA-Permissive-2.0 |  |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 |  |
| weedle2 | 5.0.0 | MIT | Copyright 2018-Present Sharad Chand; Copyright 2022 Jan-Erik Rediger |
| whoami | 1.6.1 | Apache-2.0 OR BSL-1.0 OR MIT |  |
| winapi | 0.3.9 | MIT OR Apache-2.0 | Copyright (c) 2015-2018 The winapi-rs Developers |
| winapi-util | 0.1.11 | Unlicense OR MIT | Copyright (c) 2017 Andrew Gallant |
| windows | 0.62.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-core | 0.62.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-implement | 0.60.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-interface | 0.59.3 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-registry | 0.6.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-result | 0.4.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-strings | 0.5.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-sys | 0.48.0 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-sys | 0.52.0 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-sys | 0.59.0 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-targets | 0.48.5 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows_x86_64_msvc | 0.48.5 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 | Copyright (c) Microsoft Corporation. |
| winnow | 0.7.15 | MIT |  |
| winnow | 1.0.5 | MIT |  |
| winreg | 0.50.0 | MIT | Copyright (c) 2015 Igor Shaula |
| wnaf | 0.14.1 | Apache-2.0 OR MIT | Copyright (c) 2026 RustCrypto Developers; Copyright (c) 2018-2025 `group` crate developers |
| writeable | 0.6.2 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| writeable | 0.6.4 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| wyz | 0.2.0 | MIT | Authors: myrrlyn |
| wyz | 0.5.1 | MIT | Copyright (c) 2018 myrrlyn (Alexander Payne) |
| x25519-dalek | 2.0.1 | BSD-3-Clause | Copyright (c) 2017-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2019-2021 DebugSteven. All rights reserved. |
| x25519-dalek | 3.0.0 | BSD-3-Clause | Copyright (c) 2017-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2019-2021 DebugSteven. All rights reserved. |
| xsd-types | 0.9.6 | MIT OR Apache-2.0 | Authors: Timothée Haudebourg |
| yoke | 0.8.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| yoke | 0.8.4 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| yoke-derive | 0.8.1 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| yoke-derive | 0.8.4 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerocopy | 0.8.31 | BSD-2-Clause OR Apache-2.0 OR MIT | Copyright 2023 The Fuchsia Authors; Copyright 2019 The Fuchsia Authors. |
| zerocopy | 0.8.65 | BSD-2-Clause OR Apache-2.0 OR MIT | Copyright 2023 The Fuchsia Authors; Copyright 2019 The Fuchsia Authors. |
| zerocopy | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | Copyright 2023 The Fuchsia Authors; Copyright 2019 The Fuchsia Authors. |
| zerocopy-derive | 0.8.31 | BSD-2-Clause OR Apache-2.0 OR MIT | Copyright 2023 The Fuchsia Authors; Copyright 2019 The Fuchsia Authors. |
| zerofrom | 0.1.6 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerofrom | 0.1.8 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerofrom-derive | 0.1.6 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | Copyright (c) 2018-2026 The RustCrypto Project Developers |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT | Copyright (c) 2019-2026 The RustCrypto Project Developers |
| zerotrie | 0.2.3 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerotrie | 0.2.5 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerovec | 0.11.5 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerovec | 0.11.9 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerovec-derive | 0.11.2 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zerovec-derive | 0.11.7 | Unicode-3.0 | Copyright © 2020-2024 Unicode, Inc. |
| zlib-rs | 0.6.9 | Zlib |  |
| zmij | 1.0.23 | MIT | Authors: David Tolnay |
| zstd | 0.14.5 | BSD-3-Clause | Copyright (c) 2026, Alexandre Bury |
| zstd-safe | 8.4.0 | BSD-3-Clause | Copyright (c) 2026, Alexandre Bury |
| zstd-sys | 2.2.0+zstd.1.6.0 | BSD-3-Clause AND BSD-2-Clause | Copyright (c) 2026, Alexandre Bury; Copyright (C) 2013-2016, Yann Collet. |
| zune-core | 0.5.4 | MIT OR Apache-2.0 OR Zlib | Copyright (c) zune-image developers |
| zune-jpeg | 0.5.15 | MIT OR Apache-2.0 OR Zlib | Copyright (c) zune-image developers |
<!-- generated:rust:end -->

## Go modules of go-pt

The Snowflake (BSD-3-Clause) and webtunnel (MIT) bridge clients of Tor, built with gomobile (`navia/go-pt`). The 60 Go modules below provide the packages of its binary. No GPL, LGPL or AGPL code is among them; the list is kept in step with `go.sum` by `scripts/check-pt-licenses.sh` in navia.

<!-- generated:go:begin -->
| Module | Version | Licence |
|---|---|---|
| github.com/andybalholm/brotli | v1.2.7 | MIT |
| github.com/aws/aws-sdk-go-v2 | v1.48.0 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/config | v1.32.35 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/credentials | v1.21.0 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/feature/ec2/imds | v1.20.9 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/internal/configsources | v1.5.12 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 | v2.8.12 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/internal/v4a | v1.5.12 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding | v1.13.25 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/internal/presigned-url | v1.14.12 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/signin | v1.13.1 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/sqs | v1.46.4 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/sso | v1.39.5 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/ssooidc | v1.44.5 | Apache-2.0 |
| github.com/aws/aws-sdk-go-v2/service/sts | v1.52.0 | Apache-2.0 |
| github.com/aws/smithy-go | v1.28.9 | Apache-2.0 |
| github.com/golang/mock | v1.6.0 | Apache-2.0 |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/klauspost/compress | v1.20.2 | Apache-2.0 |
| github.com/klauspost/cpuid/v2 | v2.4.0 | MIT |
| github.com/klauspost/reedsolomon | v1.14.1 | MIT |
| github.com/miekg/dns | v1.1.72 | BSD-3-Clause |
| github.com/patrickmn/go-cache | v2.1.0+incompatible | MIT |
| github.com/pion/datachannel | v1.6.2 | MIT |
| github.com/pion/dtls/v3 | v3.1.14 | MIT |
| github.com/pion/ice/v4 | v4.4.1 | MIT |
| github.com/pion/interceptor | v0.1.47 | MIT |
| github.com/pion/logging | v0.2.4 | MIT |
| github.com/pion/mdns/v2 | v2.1.0 | MIT |
| github.com/pion/randutil | v0.1.0 | MIT |
| github.com/pion/rtcp | v1.2.17 | MIT |
| github.com/pion/rtp | v1.10.5 | MIT |
| github.com/pion/sctp | v1.11.1 | MIT |
| github.com/pion/sdp/v3 | v3.0.19 | MIT |
| github.com/pion/srtp/v3 | v3.0.13 | MIT |
| github.com/pion/stun/v3 | v3.1.6 | MIT |
| github.com/pion/transport/v4 | v4.1.0 | MIT |
| github.com/pion/transport/v5 | v5.0.0 | MIT |
| github.com/pion/turn/v5 | v5.0.12 | MIT |
| github.com/pion/webrtc/v4 | v4.2.18 | MIT |
| github.com/pkg/errors | v0.9.1 | BSD-2-Clause |
| github.com/realclientip/realclientip-go | v1.0.0 | ISC/0BSD |
| github.com/refraction-networking/utls | v1.8.2 | BSD-3-Clause |
| github.com/theodorsm/covert-dtls | v1.5.1 | MIT |
| github.com/tjfoc/gmsm | v1.4.1 | Apache-2.0 |
| github.com/txthinking/runnergroup | v0.0.0-20250224021307-5864ffeb65ae | MIT |
| github.com/txthinking/socks5 | v0.0.0-20260601051520-339b044ab0eb | MIT |
| github.com/wlynxg/anet | v0.0.5 | BSD-3-Clause |
| github.com/xtaci/kcp-go/v5 | v5.6.72 | MIT |
| github.com/xtaci/smux | v1.5.57 | MIT |
| gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib | v1.6.0 | CC0-1.0 |
| gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/ptutil | v0.0.0-20250815012447-418f76dcf315 | BSD-3-Clause |
| gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2 | v2.15.4 | BSD-3-Clause |
| gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel | v0.0.7 | MIT |
| golang.org/x/crypto | v0.59.0 | BSD-3-Clause |
| golang.org/x/mobile | v0.0.0-20261117202452-47699113848a | BSD-3-Clause |
| golang.org/x/net | v0.63.0 | BSD-3-Clause |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| golang.org/x/text | v0.44.0 | BSD-3-Clause |
| golang.org/x/time | v0.15.0 | BSD-3-Clause |
<!-- generated:go:end -->

## libwebrtc of navia-call

The desktop call crate `rust-call` (`navia-call`, AGPL-3.0-only) links the prebuilt libwebrtc `webrtc-a6e4448` (webrtc-sdk/webrtc, `m150_release`, built by livekit/rust-sdks), which is not part of the Android AAR or the iOS XCFrameworks. Its own `LICENSE.md`, pinned by SHA-256 in `rust-call/scripts/vendor.sh`, carries the full texts and ships in every `navia-call` zip as `libwebrtc-LICENSE.md`. The components it names:

| Component | Licence |
|---|---|
| webrtc | BSD-3-Clause |
| abseil-cpp | Apache-2.0 |
| boringssl | OpenSSL and ISC |
| dav1d | BSD-2-Clause |
| ffmpeg | LGPL-2.1-or-later (linked, so a desktop build must allow relinking; the source is at <https://ffmpeg.org>) |
| libaom | BSD-2-Clause and the AOM Patent License 1.0 |
| libc++ | Apache-2.0 with LLVM exceptions |
| libjpeg_turbo | IJG, BSD-3-Clause and Zlib |
| libsrtp | BSD-3-Clause |
| libvpx | BSD-3-Clause |
| libyuv | BSD-3-Clause |
| openh264 | BSD-2-Clause |
| opus | BSD-3-Clause |
| zlib | Zlib |
| fft, fiat, g711, g722, ooura, perfetto, pffft, portaudio, protobuf, rnnoise, spl_sqrt_floor | BSD-style, Apache-2.0 or MIT, as in that `LICENSE.md` |

The Rust crates `rust-call` links are in the table above, except the three it patches (livekit, libwebrtc and webrtc-sys, Apache-2.0, unpacked from crates.io by `rust-call/scripts/vendor.sh` with `rust-call/patches` applied). The same crates of the Android and iOS builds are unchanged: the call library is a desktop asset only.

## Licence texts

The standard texts of the licences named above, from the SPDX licence list. The copyright holder of a crate or module is the one named in its row or in its own source; each text applies with that holder's name.

### MIT

```text
MIT License

Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### Apache-2.0

```text
Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

1. Definitions.

"License" shall mean the terms and conditions for use, reproduction, and distribution as defined by Sections 1 through 9 of this document.

"Licensor" shall mean the copyright owner or entity authorized by the copyright owner that is granting the License.

"Legal Entity" shall mean the union of the acting entity and all other entities that control, are controlled by, or are under common control with that entity. For the purposes of this definition, "control" means (i) the power, direct or indirect, to cause the direction or management of such entity, whether by contract or otherwise, or (ii) ownership of fifty percent (50%) or more of the outstanding shares, or (iii) beneficial ownership of such entity.

"You" (or "Your") shall mean an individual or Legal Entity exercising permissions granted by this License.

"Source" form shall mean the preferred form for making modifications, including but not limited to software source code, documentation source, and configuration files.

"Object" form shall mean any form resulting from mechanical transformation or translation of a Source form, including but not limited to compiled object code, generated documentation, and conversions to other media types.

"Work" shall mean the work of authorship, whether in Source or Object form, made available under the License, as indicated by a copyright notice that is included in or attached to the work (an example is provided in the Appendix below).

"Derivative Works" shall mean any work, whether in Source or Object form, that is based on (or derived from) the Work and for which the editorial revisions, annotations, elaborations, or other modifications represent, as a whole, an original work of authorship. For the purposes of this License, Derivative Works shall not include works that remain separable from, or merely link (or bind by name) to the interfaces of, the Work and Derivative Works thereof.

"Contribution" shall mean any work of authorship, including the original version of the Work and any modifications or additions to that Work or Derivative Works thereof, that is intentionally submitted to Licensor for inclusion in the Work by the copyright owner or by an individual or Legal Entity authorized to submit on behalf of the copyright owner. For the purposes of this definition, "submitted" means any form of electronic, verbal, or written communication sent to the Licensor or its representatives, including but not limited to communication on electronic mailing lists, source code control systems, and issue tracking systems that are managed by, or on behalf of, the Licensor for the purpose of discussing and improving the Work, but excluding communication that is conspicuously marked or otherwise designated in writing by the copyright owner as "Not a Contribution."

"Contributor" shall mean Licensor and any individual or Legal Entity on behalf of whom a Contribution has been received by Licensor and subsequently incorporated within the Work.

2. Grant of Copyright License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare Derivative Works of, publicly display, publicly perform, sublicense, and distribute the Work and such Derivative Works in Source or Object form.

3. Grant of Patent License. Subject to the terms and conditions of this License, each Contributor hereby grants to You a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Work, where such license applies only to those patent claims licensable by such Contributor that are necessarily infringed by their Contribution(s) alone or by combination of their Contribution(s) with the Work to which such Contribution(s) was submitted. If You institute patent litigation against any entity (including a cross-claim or counterclaim in a lawsuit) alleging that the Work or a Contribution incorporated within the Work constitutes direct or contributory patent infringement, then any patent licenses granted to You under this License for that Work shall terminate as of the date such litigation is filed.

4. Redistribution. You may reproduce and distribute copies of the Work or Derivative Works thereof in any medium, with or without modifications, and in Source or Object form, provided that You meet the following conditions:

     (a) You must give any other recipients of the Work or Derivative Works a copy of this License; and

     (b) You must cause any modified files to carry prominent notices stating that You changed the files; and

     (c) You must retain, in the Source form of any Derivative Works that You distribute, all copyright, patent, trademark, and attribution notices from the Source form of the Work, excluding those notices that do not pertain to any part of the Derivative Works; and

     (d) If the Work includes a "NOTICE" text file as part of its distribution, then any Derivative Works that You distribute must include a readable copy of the attribution notices contained within such NOTICE file, excluding those notices that do not pertain to any part of the Derivative Works, in at least one of the following places: within a NOTICE text file distributed as part of the Derivative Works; within the Source form or documentation, if provided along with the Derivative Works; or, within a display generated by the Derivative Works, if and wherever such third-party notices normally appear. The contents of the NOTICE file are for informational purposes only and do not modify the License. You may add Your own attribution notices within Derivative Works that You distribute, alongside or as an addendum to the NOTICE text from the Work, provided that such additional attribution notices cannot be construed as modifying the License.

     You may add Your own copyright statement to Your modifications and may provide additional or different license terms and conditions for use, reproduction, or distribution of Your modifications, or for any such Derivative Works as a whole, provided Your use, reproduction, and distribution of the Work otherwise complies with the conditions stated in this License.

5. Submission of Contributions. Unless You explicitly state otherwise, any Contribution intentionally submitted for inclusion in the Work by You to the Licensor shall be under the terms and conditions of this License, without any additional terms or conditions. Notwithstanding the above, nothing herein shall supersede or modify the terms of any separate license agreement you may have executed with Licensor regarding such Contributions.

6. Trademarks. This License does not grant permission to use the trade names, trademarks, service marks, or product names of the Licensor, except as required for reasonable and customary use in describing the origin of the Work and reproducing the content of the NOTICE file.

7. Disclaimer of Warranty. Unless required by applicable law or agreed to in writing, Licensor provides the Work (and each Contributor provides its Contributions) on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied, including, without limitation, any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE. You are solely responsible for determining the appropriateness of using or redistributing the Work and assume any risks associated with Your exercise of permissions under this License.

8. Limitation of Liability. In no event and under no legal theory, whether in tort (including negligence), contract, or otherwise, unless required by applicable law (such as deliberate and grossly negligent acts) or agreed to in writing, shall any Contributor be liable to You for damages, including any direct, indirect, special, incidental, or consequential damages of any character arising as a result of this License or out of the use or inability to use the Work (including but not limited to damages for loss of goodwill, work stoppage, computer failure or malfunction, or any and all other commercial damages or losses), even if such Contributor has been advised of the possibility of such damages.

9. Accepting Warranty or Additional Liability. While redistributing the Work or Derivative Works thereof, You may choose to offer, and charge a fee for, acceptance of support, warranty, indemnity, or other liability obligations and/or rights consistent with this License. However, in accepting such obligations, You may act only on Your own behalf and on Your sole responsibility, not on behalf of any other Contributor, and only if You agree to indemnify, defend, and hold each Contributor harmless for any liability incurred by, or claims asserted against, such Contributor by reason of your accepting any such warranty or additional liability.

END OF TERMS AND CONDITIONS

APPENDIX: How to apply the Apache License to your work.

To apply the Apache License to your work, attach the following boilerplate notice, with the fields enclosed by brackets "[]" replaced with your own identifying information. (Don't include the brackets!)  The text should be enclosed in the appropriate comment syntax for the file format. We also recommend that a file or class name and description of purpose be included on the same "printed page" as the copyright notice for easier identification within third-party archives.

Copyright [yyyy] [name of copyright owner]

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

### BSD-2-Clause

```text
Copyright (c) <year> <owner> 

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### BSD-3-Clause

```text
Copyright (c) <year> <owner>. 

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### ISC

```text
ISC License

Copyright <year> <owner> 

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### Zlib

```text
zlib License

This software is provided 'as-is', without any express or implied warranty.  In no event will the authors be held liable for any damages arising from the use of this software.

Permission is granted to anyone to use this software for any purpose, including commercial applications, and to alter it and redistribute it freely, subject to the following restrictions:

     1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software. If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is not required.

     2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original software.

     3. This notice may not be removed or altered from any source distribution.
```

### 0BSD

```text
Copyright (C) YEAR by AUTHOR EMAIL

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### MIT-0

```text
MIT No Attribution

Copyright <YEAR> <COPYRIGHT HOLDER>

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### Unicode-3.0

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2023 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

### MPL-2.0

```text
Mozilla Public License Version 2.0
==================================

1. Definitions
--------------

1.1. "Contributor"
    means each individual or legal entity that creates, contributes to
    the creation of, or owns Covered Software.

1.2. "Contributor Version"
    means the combination of the Contributions of others (if any) used
    by a Contributor and that particular Contributor's Contribution.

1.3. "Contribution"
    means Covered Software of a particular Contributor.

1.4. "Covered Software"
    means Source Code Form to which the initial Contributor has attached
    the notice in Exhibit A, the Executable Form of such Source Code
    Form, and Modifications of such Source Code Form, in each case
    including portions thereof.

1.5. "Incompatible With Secondary Licenses"
    means

    (a) that the initial Contributor has attached the notice described
        in Exhibit B to the Covered Software; or

    (b) that the Covered Software was made available under the terms of
        version 1.1 or earlier of the License, but not also under the
        terms of a Secondary License.

1.6. "Executable Form"
    means any form of the work other than Source Code Form.

1.7. "Larger Work"
    means a work that combines Covered Software with other material, in 
    a separate file or files, that is not Covered Software.

1.8. "License"
    means this document.

1.9. "Licensable"
    means having the right to grant, to the maximum extent possible,
    whether at the time of the initial grant or subsequently, any and
    all of the rights conveyed by this License.

1.10. "Modifications"
    means any of the following:

    (a) any file in Source Code Form that results from an addition to,
        deletion from, or modification of the contents of Covered
        Software; or

    (b) any new file in Source Code Form that contains any Covered
        Software.

1.11. "Patent Claims" of a Contributor
    means any patent claim(s), including without limitation, method,
    process, and apparatus claims, in any patent Licensable by such
    Contributor that would be infringed, but for the grant of the
    License, by the making, using, selling, offering for sale, having
    made, import, or transfer of either its Contributions or its
    Contributor Version.

1.12. "Secondary License"
    means either the GNU General Public License, Version 2.0, the GNU
    Lesser General Public License, Version 2.1, the GNU Affero General
    Public License, Version 3.0, or any later versions of those
    licenses.

1.13. "Source Code Form"
    means the form of the work preferred for making modifications.

1.14. "You" (or "Your")
    means an individual or a legal entity exercising rights under this
    License. For legal entities, "You" includes any entity that
    controls, is controlled by, or is under common control with You. For
    purposes of this definition, "control" means (a) the power, direct
    or indirect, to cause the direction or management of such entity,
    whether by contract or otherwise, or (b) ownership of more than
    fifty percent (50%) of the outstanding shares or beneficial
    ownership of such entity.

2. License Grants and Conditions
--------------------------------

2.1. Grants

Each Contributor hereby grants You a world-wide, royalty-free,
non-exclusive license:

(a) under intellectual property rights (other than patent or trademark)
    Licensable by such Contributor to use, reproduce, make available,
    modify, display, perform, distribute, and otherwise exploit its
    Contributions, either on an unmodified basis, with Modifications, or
    as part of a Larger Work; and

(b) under Patent Claims of such Contributor to make, use, sell, offer
    for sale, have made, import, and otherwise transfer either its
    Contributions or its Contributor Version.

2.2. Effective Date

The licenses granted in Section 2.1 with respect to any Contribution
become effective for each Contribution on the date the Contributor first
distributes such Contribution.

2.3. Limitations on Grant Scope

The licenses granted in this Section 2 are the only rights granted under
this License. No additional rights or licenses will be implied from the
distribution or licensing of Covered Software under this License.
Notwithstanding Section 2.1(b) above, no patent license is granted by a
Contributor:

(a) for any code that a Contributor has removed from Covered Software;
    or

(b) for infringements caused by: (i) Your and any other third party's
    modifications of Covered Software, or (ii) the combination of its
    Contributions with other software (except as part of its Contributor
    Version); or

(c) under Patent Claims infringed by Covered Software in the absence of
    its Contributions.

This License does not grant any rights in the trademarks, service marks,
or logos of any Contributor (except as may be necessary to comply with
the notice requirements in Section 3.4).

2.4. Subsequent Licenses

No Contributor makes additional grants as a result of Your choice to
distribute the Covered Software under a subsequent version of this
License (see Section 10.2) or under the terms of a Secondary License (if
permitted under the terms of Section 3.3).

2.5. Representation

Each Contributor represents that the Contributor believes its
Contributions are its original creation(s) or it has sufficient rights
to grant the rights to its Contributions conveyed by this License.

2.6. Fair Use

This License is not intended to limit any rights You have under
applicable copyright doctrines of fair use, fair dealing, or other
equivalents.

2.7. Conditions

Sections 3.1, 3.2, 3.3, and 3.4 are conditions of the licenses granted
in Section 2.1.

3. Responsibilities
-------------------

3.1. Distribution of Source Form

All distribution of Covered Software in Source Code Form, including any
Modifications that You create or to which You contribute, must be under
the terms of this License. You must inform recipients that the Source
Code Form of the Covered Software is governed by the terms of this
License, and how they can obtain a copy of this License. You may not
attempt to alter or restrict the recipients' rights in the Source Code
Form.

3.2. Distribution of Executable Form

If You distribute Covered Software in Executable Form then:

(a) such Covered Software must also be made available in Source Code
    Form, as described in Section 3.1, and You must inform recipients of
    the Executable Form how they can obtain a copy of such Source Code
    Form by reasonable means in a timely manner, at a charge no more
    than the cost of distribution to the recipient; and

(b) You may distribute such Executable Form under the terms of this
    License, or sublicense it under different terms, provided that the
    license for the Executable Form does not attempt to limit or alter
    the recipients' rights in the Source Code Form under this License.

3.3. Distribution of a Larger Work

You may create and distribute a Larger Work under terms of Your choice,
provided that You also comply with the requirements of this License for
the Covered Software. If the Larger Work is a combination of Covered
Software with a work governed by one or more Secondary Licenses, and the
Covered Software is not Incompatible With Secondary Licenses, this
License permits You to additionally distribute such Covered Software
under the terms of such Secondary License(s), so that the recipient of
the Larger Work may, at their option, further distribute the Covered
Software under the terms of either this License or such Secondary
License(s).

3.4. Notices

You may not remove or alter the substance of any license notices
(including copyright notices, patent notices, disclaimers of warranty,
or limitations of liability) contained within the Source Code Form of
the Covered Software, except that You may alter any license notices to
the extent required to remedy known factual inaccuracies.

3.5. Application of Additional Terms

You may choose to offer, and to charge a fee for, warranty, support,
indemnity or liability obligations to one or more recipients of Covered
Software. However, You may do so only on Your own behalf, and not on
behalf of any Contributor. You must make it absolutely clear that any
such warranty, support, indemnity, or liability obligation is offered by
You alone, and You hereby agree to indemnify every Contributor for any
liability incurred by such Contributor as a result of warranty, support,
indemnity or liability terms You offer. You may include additional
disclaimers of warranty and limitations of liability specific to any
jurisdiction.

4. Inability to Comply Due to Statute or Regulation
---------------------------------------------------

If it is impossible for You to comply with any of the terms of this
License with respect to some or all of the Covered Software due to
statute, judicial order, or regulation then You must: (a) comply with
the terms of this License to the maximum extent possible; and (b)
describe the limitations and the code they affect. Such description must
be placed in a text file included with all distributions of the Covered
Software under this License. Except to the extent prohibited by statute
or regulation, such description must be sufficiently detailed for a
recipient of ordinary skill to be able to understand it.

5. Termination
--------------

5.1. The rights granted under this License will terminate automatically
if You fail to comply with any of its terms. However, if You become
compliant, then the rights granted under this License from a particular
Contributor are reinstated (a) provisionally, unless and until such
Contributor explicitly and finally terminates Your grants, and (b) on an
ongoing basis, if such Contributor fails to notify You of the
non-compliance by some reasonable means prior to 60 days after You have
come back into compliance. Moreover, Your grants from a particular
Contributor are reinstated on an ongoing basis if such Contributor
notifies You of the non-compliance by some reasonable means, this is the
first time You have received notice of non-compliance with this License
from such Contributor, and You become compliant prior to 30 days after
Your receipt of the notice.

5.2. If You initiate litigation against any entity by asserting a patent
infringement claim (excluding declaratory judgment actions,
counter-claims, and cross-claims) alleging that a Contributor Version
directly or indirectly infringes any patent, then the rights granted to
You by any and all Contributors for the Covered Software under Section
2.1 of this License shall terminate.

5.3. In the event of termination under Sections 5.1 or 5.2 above, all
end user license agreements (excluding distributors and resellers) which
have been validly granted by You or Your distributors under this License
prior to termination shall survive termination.

************************************************************************
*                                                                      *
*  6. Disclaimer of Warranty                                           *
*  -------------------------                                           *
*                                                                      *
*  Covered Software is provided under this License on an "as is"       *
*  basis, without warranty of any kind, either expressed, implied, or  *
*  statutory, including, without limitation, warranties that the       *
*  Covered Software is free of defects, merchantable, fit for a        *
*  particular purpose or non-infringing. The entire risk as to the     *
*  quality and performance of the Covered Software is with You.        *
*  Should any Covered Software prove defective in any respect, You     *
*  (not any Contributor) assume the cost of any necessary servicing,   *
*  repair, or correction. This disclaimer of warranty constitutes an   *
*  essential part of this License. No use of any Covered Software is   *
*  authorized under this License except under this disclaimer.         *
*                                                                      *
************************************************************************

************************************************************************
*                                                                      *
*  7. Limitation of Liability                                          *
*  --------------------------                                          *
*                                                                      *
*  Under no circumstances and under no legal theory, whether tort      *
*  (including negligence), contract, or otherwise, shall any           *
*  Contributor, or anyone who distributes Covered Software as          *
*  permitted above, be liable to You for any direct, indirect,         *
*  special, incidental, or consequential damages of any character      *
*  including, without limitation, damages for lost profits, loss of    *
*  goodwill, work stoppage, computer failure or malfunction, or any    *
*  and all other commercial damages or losses, even if such party      *
*  shall have been informed of the possibility of such damages. This   *
*  limitation of liability shall not apply to liability for death or   *
*  personal injury resulting from such party's negligence to the       *
*  extent applicable law prohibits such limitation. Some               *
*  jurisdictions do not allow the exclusion or limitation of           *
*  incidental or consequential damages, so this exclusion and          *
*  limitation may not apply to You.                                    *
*                                                                      *
************************************************************************

8. Litigation
-------------

Any litigation relating to this License may be brought only in the
courts of a jurisdiction where the defendant maintains its principal
place of business and such litigation shall be governed by laws of that
jurisdiction, without reference to its conflict-of-law provisions.
Nothing in this Section shall prevent a party's ability to bring
cross-claims or counter-claims.

9. Miscellaneous
----------------

This License represents the complete agreement concerning the subject
matter hereof. If any provision of this License is held to be
unenforceable, such provision shall be reformed only to the extent
necessary to make it enforceable. Any law or regulation which provides
that the language of a contract shall be construed against the drafter
shall not be used to construe this License against a Contributor.

10. Versions of the License
---------------------------

10.1. New Versions

Mozilla Foundation is the license steward. Except as provided in Section
10.3, no one other than the license steward has the right to modify or
publish new versions of this License. Each version will be given a
distinguishing version number.

10.2. Effect of New Versions

You may distribute the Covered Software under the terms of the version
of the License under which You originally received the Covered Software,
or under the terms of any subsequent version published by the license
steward.

10.3. Modified Versions

If you create software not governed by this License, and you want to
create a new license for such software, you may create and use a
modified version of this License if you rename the license and remove
any references to the name of the license steward (except to note that
such modified license differs from this License).

10.4. Distributing Source Code Form that is Incompatible With Secondary
Licenses

If You choose to distribute Source Code Form that is Incompatible With
Secondary Licenses under the terms of this version of the License, the
notice described in Exhibit B of this License must be attached.

Exhibit A - Source Code Form License Notice
-------------------------------------------

  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.

If it is not possible or desirable to put the notice in a particular
file, then You may include the notice in a location (such as a LICENSE
file in a relevant directory) where a recipient would be likely to look
for such a notice.

You may add additional accurate notices of copyright ownership.

Exhibit B - "Incompatible With Secondary Licenses" Notice
---------------------------------------------------------

  This Source Code Form is "Incompatible With Secondary Licenses", as
  defined by the Mozilla Public License, v. 2.0.
```

### CC0-1.0

```text
Creative Commons Legal Code

CC0 1.0 Universal

    CREATIVE COMMONS CORPORATION IS NOT A LAW FIRM AND DOES NOT PROVIDE
    LEGAL SERVICES. DISTRIBUTION OF THIS DOCUMENT DOES NOT CREATE AN
    ATTORNEY-CLIENT RELATIONSHIP. CREATIVE COMMONS PROVIDES THIS
    INFORMATION ON AN "AS-IS" BASIS. CREATIVE COMMONS MAKES NO WARRANTIES
    REGARDING THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS
    PROVIDED HEREUNDER, AND DISCLAIMS LIABILITY FOR DAMAGES RESULTING FROM
    THE USE OF THIS DOCUMENT OR THE INFORMATION OR WORKS PROVIDED
    HEREUNDER.

Statement of Purpose

The laws of most jurisdictions throughout the world automatically confer
exclusive Copyright and Related Rights (defined below) upon the creator
and subsequent owner(s) (each and all, an "owner") of an original work of
authorship and/or a database (each, a "Work").

Certain owners wish to permanently relinquish those rights to a Work for
the purpose of contributing to a commons of creative, cultural and
scientific works ("Commons") that the public can reliably and without fear
of later claims of infringement build upon, modify, incorporate in other
works, reuse and redistribute as freely as possible in any form whatsoever
and for any purposes, including without limitation commercial purposes.
These owners may contribute to the Commons to promote the ideal of a free
culture and the further production of creative, cultural and scientific
works, or to gain reputation or greater distribution for their Work in
part through the use and efforts of others.

For these and/or other purposes and motivations, and without any
expectation of additional consideration or compensation, the person
associating CC0 with a Work (the "Affirmer"), to the extent that he or she
is an owner of Copyright and Related Rights in the Work, voluntarily
elects to apply CC0 to the Work and publicly distribute the Work under its
terms, with knowledge of his or her Copyright and Related Rights in the
Work and the meaning and intended legal effect of CC0 on those rights.

1. Copyright and Related Rights. A Work made available under CC0 may be
protected by copyright and related or neighboring rights ("Copyright and
Related Rights"). Copyright and Related Rights include, but are not
limited to, the following:

  i. the right to reproduce, adapt, distribute, perform, display,
     communicate, and translate a Work;
 ii. moral rights retained by the original author(s) and/or performer(s);
iii. publicity and privacy rights pertaining to a person's image or
     likeness depicted in a Work;
 iv. rights protecting against unfair competition in regards to a Work,
     subject to the limitations in paragraph 4(a), below;
  v. rights protecting the extraction, dissemination, use and reuse of data
     in a Work;
 vi. database rights (such as those arising under Directive 96/9/EC of the
     European Parliament and of the Council of 11 March 1996 on the legal
     protection of databases, and under any national implementation
     thereof, including any amended or successor version of such
     directive); and
vii. other similar, equivalent or corresponding rights throughout the
     world based on applicable law or treaty, and any national
     implementations thereof.

2. Waiver. To the greatest extent permitted by, but not in contravention
of, applicable law, Affirmer hereby overtly, fully, permanently,
irrevocably and unconditionally waives, abandons, and surrenders all of
Affirmer's Copyright and Related Rights and associated claims and causes
of action, whether now known or unknown (including existing as well as
future claims and causes of action), in the Work (i) in all territories
worldwide, (ii) for the maximum duration provided by applicable law or
treaty (including future time extensions), (iii) in any current or future
medium and for any number of copies, and (iv) for any purpose whatsoever,
including without limitation commercial, advertising or promotional
purposes (the "Waiver"). Affirmer makes the Waiver for the benefit of each
member of the public at large and to the detriment of Affirmer's heirs and
successors, fully intending that such Waiver shall not be subject to
revocation, rescission, cancellation, termination, or any other legal or
equitable action to disrupt the quiet enjoyment of the Work by the public
as contemplated by Affirmer's express Statement of Purpose.

3. Public License Fallback. Should any part of the Waiver for any reason
be judged legally invalid or ineffective under applicable law, then the
Waiver shall be preserved to the maximum extent permitted taking into
account Affirmer's express Statement of Purpose. In addition, to the
extent the Waiver is so judged Affirmer hereby grants to each affected
person a royalty-free, non transferable, non sublicensable, non exclusive,
irrevocable and unconditional license to exercise Affirmer's Copyright and
Related Rights in the Work (i) in all territories worldwide, (ii) for the
maximum duration provided by applicable law or treaty (including future
time extensions), (iii) in any current or future medium and for any number
of copies, and (iv) for any purpose whatsoever, including without
limitation commercial, advertising or promotional purposes (the
"License"). The License shall be deemed effective as of the date CC0 was
applied by Affirmer to the Work. Should any part of the License for any
reason be judged legally invalid or ineffective under applicable law, such
partial invalidity or ineffectiveness shall not invalidate the remainder
of the License, and in such case Affirmer hereby affirms that he or she
will not (i) exercise any of his or her remaining Copyright and Related
Rights in the Work or (ii) assert any associated claims and causes of
action with respect to the Work, in either case contrary to Affirmer's
express Statement of Purpose.

4. Limitations and Disclaimers.

 a. No trademark or patent rights held by Affirmer are waived, abandoned,
    surrendered, licensed or otherwise affected by this document.
 b. Affirmer offers the Work as-is and makes no representations or
    warranties of any kind concerning the Work, express, implied,
    statutory or otherwise, including without limitation warranties of
    title, merchantability, fitness for a particular purpose, non
    infringement, or the absence of latent or other defects, accuracy, or
    the present or absence of errors, whether or not discoverable, all to
    the greatest extent permissible under applicable law.
 c. Affirmer disclaims responsibility for clearing rights of other persons
    that may apply to the Work or any use thereof, including without
    limitation any person's Copyright and Related Rights in the Work.
    Further, Affirmer disclaims responsibility for obtaining any necessary
    consents, permissions or other rights required for any use of the
    Work.
 d. Affirmer understands and acknowledges that Creative Commons is not a
    party to this document and has no duty or obligation with respect to
    this CC0 or use of the Work.
```

### Unlicense

```text
This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or distribute this software, either in source code form or as a compiled binary, for any purpose, commercial or non-commercial, and by any means.

In jurisdictions that recognize copyright laws, the author or authors of this software dedicate any and all copyright interest in the software to the public domain. We make this dedication for the benefit of the public at large and to the detriment of our heirs and
successors. We intend this dedication to be an overt act of relinquishment in perpetuity of all present and future rights to this software under copyright law.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

For more information, please refer to <http://unlicense.org/>
```

### BSL-1.0

```text
Boost Software License - Version 1.0 - August 17th, 2003

Permission is hereby granted, free of charge, to any person or organization obtaining a copy of the software and accompanying documentation covered by this license (the "Software") to use, reproduce, display, distribute, execute, and transmit the Software, and to prepare derivative works of the Software, and to permit third-parties to whom the Software is furnished to do so, all subject to the following:

The copyright notices in the Software and this entire statement, including the above license grant, this restriction and the following disclaimer, must be included in all copies of the Software, in whole or in part, and all derivative works of the Software, unless such copies or derivative works are solely in the form of machine-executable object code generated by a source language processor.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE AND NON-INFRINGEMENT. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR ANYONE DISTRIBUTING THE SOFTWARE BE LIABLE FOR ANY DAMAGES OR OTHER LIABILITY, WHETHER IN CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### CDLA-Permissive-2.0

```text
Community Data License Agreement - Permissive - Version 2.0

This is the Community Data License Agreement - Permissive, Version 2.0 (the "agreement"). Data Provider(s) and Data Recipient(s) agree as follows:

1. Provision of the Data

1.1. A Data Recipient may use, modify, and share the Data made available by Data Provider(s) under this agreement if that Data Recipient follows the terms of this agreement.

1.2. This agreement does not impose any restriction on a Data Recipient's use, modification, or sharing of any portions of the Data that are in the public domain or that may be used, modified, or shared under any other legal exception or limitation.

2. Conditions for Sharing Data

2.1. A Data Recipient may share Data, with or without modifications, so long as the Data Recipient makes available the text of this agreement with the shared Data.

3. No Restrictions on Results

3.1. This agreement does not impose any restriction or obligations with respect to the use, modification, or sharing of Results.

4. No Warranty; Limitation of Liability

4.1. All Data Recipients receive the Data subject to the following terms:

THE DATA IS PROVIDED ON AN "AS IS" BASIS, WITHOUT REPRESENTATIONS, WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED INCLUDING, WITHOUT LIMITATION, ANY WARRANTIES OR CONDITIONS OF TITLE, NON-INFRINGEMENT, MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

NO DATA PROVIDER SHALL HAVE ANY LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING WITHOUT LIMITATION LOST PROFITS), HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE DATA OR RESULTS, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

5. Definitions

5.1. "Data" means the material received by a Data Recipient under this agreement.

5.2. "Data Provider" means any person who is the source of Data provided under this agreement and in reliance on a Data Recipient's agreement to its terms.

5.3. "Data Recipient" means any person who receives Data directly or indirectly from a Data Provider and agrees to the terms of this agreement.

5.4. "Results" means any outcome obtained by computational analysis of Data, including for example machine learning models and models' insights.
```

### Apache-2.0 LLVM exception

```text
---- LLVM Exceptions to the Apache 2.0 License ----

   As an exception, if, as a result of your compiling your source code, portions
   of this Software are embedded into an Object form of such source code, you
   may redistribute such embedded portions in such Object form without complying
   with the conditions of Sections 4(a), 4(b) and 4(d) of the License.

   In addition, if you combine or link compiled forms of this Software with
   software that is licensed under the GPLv2 ("Combined Software") and if a
   court of competent jurisdiction determines that the patent provision (Section
   3), the indemnity provision (Section 9) or other Section of the License
   conflicts with the conditions of the GPLv2, you may retroactively and
   prospectively choose to deem waived or otherwise exclude such Section(s) of
   the License, but only in their entirety and only with respect to the Combined
   Software.
```
