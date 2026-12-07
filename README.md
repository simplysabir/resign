<p align="center">
  <img src="assets/banner.svg" alt="resign: hash-based signatures for Solana wallets" width="100%">
</p>

# resign

A Solana wallet whose spending key is a **hash-based signature** instead of an elliptic curve. Every signature names the wallet's next key, so the wallet moves to a fresh key after each transaction. A key that signs twice by accident is already retired.

> **Research project.** Not audited. Runs on devnet. Do not put real money in it.

## Why this exists

Every Solana wallet today is guarded by one Ed25519 key. In theory, a large enough quantum computer could recover that key from its public half. No such machine exists, and nobody knows when one will. There is a lot of noise about it online.

Hash-based signatures are the well-understood answer. They are built only from hash functions, and NIST has standardised them as SLH-DSA (FIPS 205). The catch is that the small, fast kind gets **weaker every time one key signs**. Wallets sign often, and people double-click.

resign tests one idea: make that catch harmless, on Solana as it is today, with no changes to Solana itself.

<p align="center"><img src="assets/diagrams/why.svg" alt="A normal wallet uses one elliptic-curve key forever. A resign wallet uses a fresh hash-based key after every transaction." width="100%"></p>

## How it works

The wallet is an account owned by the resign program. It stores one 16-byte public key. To spend, you sign a short message, an *intent*: what to do, and what the next key is. The program checks the signature, does the action, then swaps in the next key.

<p align="center"><img src="assets/diagrams/key-chain.svg" alt="Key 0 signs a transfer and names Key 1. Key 1 signs the next transfer and names Key 2." width="100%"></p>

This is what makes accidents safe. Every intent signed by one key names the same next key, so only one of them can ever land.

<p align="center"><img src="assets/diagrams/double-sign.svg" alt="Key 1 signs three different transfers. The first lands and the wallet moves to Key 2. The other two are rejected." width="100%"></p>

The signature itself is FORS, the "few-time" part of SLH-DSA, with the same settings as SLH-DSA-SHA2-128s.

<p align="center"><img src="assets/diagrams/inside-a-signature.svg" alt="The transaction hash picks one leaf in each of 14 trees. The signature reveals those leaves and the hashes needed to rebuild each root." width="100%"></p>

## What we measured

| | |
|---|---|
| Signature | 2,928 bytes |
| Transfer transaction | 3,291 bytes on devnet. Solana's v1 transactions allow 4,096. |
| Compute | 38,250 compute units for a full transfer. The limit is 1,400,000. |
| Fee | 5,000 lamports, the same as any transaction |
| Program | 14,176 bytes, deployed with no upgrade authority |

The program is live on devnet: [`bjjhDrTXPK8GMCRRRk4opE2xsUusYufZFFq2DZXEaMc`](https://explorer.solana.com/address/bjjhDrTXPK8GMCRRRk4opE2xsUusYufZFFq2DZXEaMc?cluster=devnet).

How much one key weakens as it signs more different messages (from `resign params`):

| Different messages signed by one key | Work to forge, normal computer | Quantum computer, worst case |
|---:|---:|---:|
| 1 | 2^168 | 2^84 |
| 2 | 2^154 | 2^77 |
| 4 | 2^140 | 2^70 |
| 8 | 2^126 | 2^63 |
| 16 | 2^112 | 2^56 |

The quantum column assumes Grover's algorithm halves the exponent, which is the most pessimistic reading. Signing the *same* message again gives the identical signature and leaks nothing new. The CLI counts signatures per key, warns at 4, and refuses transfers at 8 until you rotate.

## Try it on devnet

You need Rust and a devnet keypair with some SOL at `~/.config/solana/id.json`. It only pays transaction fees.

```sh
cargo build --release -p resign-cli
alias resign=./target/release/resign

resign new --program-id bjjhDrTXPK8GMCRRRk4opE2xsUusYufZFFq2DZXEaMc
resign init                                    # create the wallet account
solana transfer <WALLET_ADDRESS> 0.1 -u devnet --allow-unfunded-recipient
resign send --to <ADDRESS> --sol 0.01          # spend with a hash-based signature
resign demo double-sign                        # sign 4 transfers with one key, watch only 1 land
resign status
```

Also: `resign rotate` moves to a fresh key without spending, and `resign resend` retries the last signed intent. It rebuilds the identical signature, so nothing new leaks.

## What resign does not do

- **The fee payer is still an Ed25519 key.** It pays fees only and cannot move the wallet's funds.
- **Solana itself still runs on Ed25519.** resign protects one account's spending key, nothing more.
- **The signing budget is counted on your machine.** The chain cannot see signatures that never landed.
- **No recovery.** Lose the wallet file, lose the wallet.
- **SOL only.** SPL tokens are not supported yet.

More detail in [SECURITY.md](SECURITY.md).

## Repository

| Crate | What it is |
|---|---|
| [`crates/fors`](crates/fors) | FORS signing and verification. `no_std`; verification uses no heap. Tested byte for byte against the RustCrypto `slh-dsa` crate. |
| [`crates/program`](crates/program) | The on-chain program, written with Pinocchio. |
| [`crates/cli`](crates/cli) | The `resign` command-line wallet. |

## Build and test

```sh
cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml
cargo test --workspace
cargo test -p resign-program --test program -- --nocapture   # prints transaction size and compute units
```

Solana only accepts new programs built for sBPF v3, and deploying one needs Solana CLI 4.x.

## License

MIT or Apache-2.0, at your option.
