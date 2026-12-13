# Edge & Registry Contract Answers (v0.2, owner: Sonosy)

Security A's answers to B's open questions in `controller/contracts/backend.md`
and `controller/contracts/container-layout.md`.

## Answers to `controller/contracts/backend.md`

| # | Topic | Answer from A | Notes |
| --- | --- | --- | --- |
| **Q1** | `POST /allocate` fields beyond `identity_id` | **Phase 1:** `identity_id` only. **Phase 2:** add optional `credentials` list (`[{"username": "...", "password": "..."}]`). | Matches B's Phase 1 `AllocateRequest`. In Phase 2, A's registry generates the per-visitor `/.env` credential and owns `gate.yaml`, so A supplies the password(s) at allocation for `sudo`/`su`. |
| **Q2** | Second SSH connection auth (proxy -> container) | Controller installs the proxy's **public key** into `~<user>/.ssh/authorized_keys` at allocation. | A's SSH proxy holds one persistent internal Ed25519 keypair (never exposed to attackers). Install the public key for all allowed SSH bait users (`deploy`, `admin`, `backup`). |
| **Q6** | Controller 2-hour hard-cap backstop | **Yes.** | Proxies enforce idle timeout (15 min) and session hard cap (2 hours, shorter for `bait_fixed`) by calling `DELETE /containers/{container_id}`. The controller enforces the 2-hour hard cap as a backstop if a proxy dies or misses teardown. |
| **Q9** | `PROXY_PUBLIC_KEY` wiring in controller | **Confirmed.** | Controller reads `PROXY_PUBLIC_KEY` from the environment and injects it into `deploy`, `admin`, and `backup` (`authorized_keys`); verified end-to-end with `edge/ssh_proxy.py` on `BACKEND=incus`. |
| **Q10** | Credential expiry after `DELETE /containers/{id}` | **Implemented.** | `Gate.end_session` / `Gate.teardown_session` (`edge/gate.py`) calls `DELETE /containers/{container_id}` and immediately calls `POST /identities/{identity_id}/expire` on the Registry once no remaining active session uses that container. |

## Answers to `controller/contracts/container-layout.md`

| # | Topic | Answer from A | Notes |
| --- | --- | --- | --- |
| **L2** | Bait user names and `sudo` | `deploy` (`sudo`: yes), `admin` (`sudo`: yes), `backup` (`sudo`: no). `root` is never accepted at the gate. | Aligns with `container-layout.md` and `decoy/universe/company.json` (`07a275b`). |
| **§8** | SSH host keys | Edge AsyncSSH proxy presents **one fixed, persistent host key** to attackers. | Containers keep their own internal host key on `incusbr0`, and the proxy skips `known_hosts` verification on that isolated internal bridge. Returning attackers never see a host-key mismatch at the Edge. |
