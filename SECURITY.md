# Security

resign is a research project. It has not been audited. Do not use it to hold real money.

## Reporting a problem

Please report security issues privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public issue for them.

Useful things to include: what you found, how to reproduce it, and what an attacker could do with it.

## What resign claims

- Only a valid FORS signature from the wallet's current key can move its funds.
- A signed intent works for one program, one wallet, one key, and until one slot. It cannot be replayed after it lands, or moved to another wallet or cluster.
- After any signature lands, the key that made it is retired for good.
- The on-chain program is deployed with no upgrade authority, so nobody can change it.

## What resign does not claim

- **The fee payer is an ordinary Ed25519 key.** It pays fees only and cannot move the wallet's funds.
- **Solana itself still uses Ed25519** for validators, consensus, and every other account. resign protects one account's spending key, nothing more.
- **The signature budget is counted locally.** Each different message a key signs makes it weaker (see the table in the README). The CLI counts signatures in a log next to the wallet file, warns at 4 and refuses transfers at 8. The chain cannot see signatures that never landed, so two devices with separate logs can over-sign one key.
- **There is no recovery.** Anyone with the wallet file controls the wallet. Losing it loses the funds.
