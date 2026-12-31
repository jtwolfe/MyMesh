# Security model (alpha)

Retired experiment based on alpha.5. No formal audit or ongoing maintenance. The older Wave documents describe historical controls and proposals.

## Trust model

1. **Long-term identity** — each node has an Ed25519 keypair. Device id = public key bytes.
2. **Allowlist** — only devices in `devices.json` with `Trusted` may use terminal/files (member path).
3. **Join gate** — unknown peers may only present a **JoinRequest** when the host is **armed** (`connect-request allow`). Otherwise connections from unknowns are dropped.
4. **Human approval** — host operator must `requests accept` (or deny). Arming auto-clears after accept and expires by timeout.
5. **Transport** — iroh provides encrypted QUIC paths; relays should not see plaintext app data (trust iroh’s design; MyMesh does not re-encrypt beyond session/protocol layering already in place).

### Dual authority (S0 freeze; S3–S4 implement)

| Authority | Role |
|-----------|------|
| **Mesh master key (MMK / MRK)** | **Root of mesh policy** for mesh-destructive ops |
| **Carrier person owner claim** | Portable person binding; subordinate to MMK for destructive ops |
| **Host-local CLI** | Filesystem access to agent `Paths` = node admin on that machine |
| **Remote Admin cap** | Explicit grant only; **not** in default member capabilities |

Default member grant remains **without** Admin (`terminal` / `files` / `desktop` / `tcp`). See [MASTER-KEY.md](MASTER-KEY.md).

### Member vs guest (S0 freeze; S5 implement)

- Device `mesh_role` is `member` | `guest` only — never `owner` on a device.
- **Guests do not receive mesh-wide membership snapshots** ([GUEST.md](GUEST.md)).
- Guest access is Grant-scoped to one object host ([GRANTS.md](GRANTS.md)).

### Direct enrollment

The phone scans the ticket and shows a six-digit challenge. The operator enters it on the node. The direct path stores the supplied person details with drive permission and can replace a record for that person. It does not independently verify the supplied person key with the signed proof required by `enroll add`. Use only with a phone you trust. See [usage](USAGE.md#direct-phone-enrollment).

Carrier HTTP routes (`/pair/v1`, `/pair/v2`, `/mesh/v1`) and the standalone carrier command were removed. The optional mailbox server is separate.

## What linking proves

- Joiner proved possession of the private key matching the device id (signed JoinRequest).
- Host proved possession of its key on JoinAccept.
- Operator intent on the host (requests accept).

It does **not** prove the joiner machine is free of malware. A trusted peer with Terminal+Files can act as your user on the agent host.

## Privilege

| Component | Alpha behavior |
|-----------|----------------|
| `mymesh serve` | Runs as the invoking OS user |
| Shell | PTY as that user |
| Files | Sandbox under configured root (default: home) |

There is **no** separate “remote user” mapping yet. Future system installs must not default to root (see [INSTALL-POLICY.md](INSTALL-POLICY.md)).

## Metadata / network

- Default path uses public iroh infrastructure for NAT traversal. Peers with internet can find each other by id; expect **some metadata leakage** to discovery/relay infrastructure (similar class to Syncthing global discovery / other P2P tools).
- Local/SPAKE mailbox modes reduce reliance on public pairing helpers but are not the default multi-machine path.

## Not guaranteed in alpha

- Forward secrecy beyond what the transport provides
- Resistance to malicious trusted peers
- Stable threat model under system-wide install
- Formal verification or third-party audit
- Online rate limits for backup unwrap
- Multi-identity facet isolation
- End-to-end guest data removal across devices

## Magic plane & SSH

- **TCP tunnels** (SSH, expose, SOCKS, auto-ports) allow a trusted peer to reach **localhost ports** on the agent host as the agent user.
- Treat linked devices like accounts that can open `sshd` and any bound service on loopback.
- No Carrier rule for TCP 17878 is required.

## See also

- **[THREATS.md](THREATS.md)** — threat catalog + C1–C7 / C8–C13 implemented vs planned  
- **[RECOVERY.md](RECOVERY.md)** — dual-authority recovery runbooks (including enroll revoke)  
- [MASTER-KEY.md](MASTER-KEY.md) · [GRANTS.md](GRANTS.md) · [GUEST.md](GUEST.md) · [PAIR-V2.md](PAIR-V2.md)  
- [DEMO-PAIR.md](DEMO-PAIR.md) · [JOIN.md](JOIN.md) · [CARRIER-NEXT.md](CARRIER-NEXT.md) · [ARCHITECTURE.md](ARCHITECTURE.md)
