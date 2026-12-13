# Edge Phase 0 Spike Findings (owner: Security A)

Recorded: 2026-12-04

This closes Security A's Phase 0 spike items:
1. AsyncSSH vs. Cowrie proxy mode
2. `aiohttp` web proxy POST body capture

---

## 1. SSH Proxy: AsyncSSH vs. Cowrie Proxy Mode

**Decision:** Build the SSH proxy with **`asyncssh`** (not Cowrie proxy mode).

**Plan criterion:** *"Switch only if config or a small plugin is enough."* Cowrie
does not meet that bar for our architecture:

1. **Pre-container dynamic credential check:**
   - Our Gate (`edge/gate.py`) must evaluate login attempts against both
     `edge/gate.yaml` (`bait_fixed`, `root` denied) and the Registry's dynamic
     per-visitor credentials (`POST /auth/check`) **before** any container exists.
   - Cowrie's proxy mode authenticates against a static `userdb` file and would
     require patching its authentication path to call our Registry API and
     enforce per-IP rate limits.
2. **Per-identity container routing via `POST /allocate`:**
   - Our design allocates one Incus/Docker container per attacker identity
     through B's controller (`POST /allocate`) and routes the session to that
     container's IP.
   - Cowrie's proxy mode targets either a single fixed backend host or its own
     libvirt/QEMU VM pool—neither aligns with B's HTTP controller contract.
3. **Second-hop authentication & shared stack:**
   - `asyncssh` lets the Edge proxy terminate the attacker's password session,
     present one fixed Edge host key, and open a second SSH connection to the
     allocated container using the proxy's internal Ed25519 key (`authorized_keys`)
     without reusing attacker passwords.
   - Pure Python 3.12 `asyncio` lets the SSH proxy share `edge/gate.py`,
     `edge/events.py`, and `common/events.py` directly.

**Verified in:** `edge/tests/test_ssh_proxy.py::test_bait_pair_exec_reoriginates_and_tears_down_on_disconnect`
(password auth checked by `Gate` -> second connection via Ed25519 key -> command
output relayed back to client).

---

## 2. Web Proxy: `aiohttp` POST Body Capture

**Decision:** Use **`aiohttp`** for the Edge web proxy.

**Findings:**
- Reading `raw_body = await request.read()` in an `aiohttp.web` handler captures
  the full request payload (form-encoded, JSON, or arbitrary bytes) in memory
  before emitting `web_post_body` and forwarding/responding.
- Because `raw_body` is explicitly passed to the upstream `aiohttp.ClientSession`
  request (or parsed locally for pre-allocation `/login`), capturing it does not
  consume or truncate the body before handling.
- Truncating logged payload previews to a bounded size (e.g., 4 KiB) keeps
  `web_post_body` events safe for Redis Streams and `sessions.db`.

**Verified in:** `edge/tests/test_web_proxy.py::test_valid_login_allocates_and_proxies_authenticated_requests`.
