# Clone-density audit — vaultwarden-cli (story #7943)

Source audit: ohmyrust `audit.mjs` run on 2026-12-06 reported `CLONE_DENSITY`
with one production file at or above the 8-clone threshold in this crypto-heavy
crate.

`audit.mjs` is not installed in this workspace, so the same scope was reproduced
with `rg -c '\.clone\(\)' src --glob '*.rs'`, excluding the test module in
`src/commands.rs` (which starts at `#[cfg(test)] mod tests`). Production counts
before remediation:

| File | Clone sites |
| --- | --- |
| `src/commands.rs` | 40 |
| `src/config.rs` | 6 |
| `src/main.rs` | 1 |

Only `src/commands.rs` crosses the threshold. Review result:

| File | Before | After | Decision |
| --- | --- | --- | --- |
| `src/commands.rs` | 40 | 27 | Reduced, remainder justified |

## Removed sites (14 clones)

- `login`: fallback server and client id now move out of the config with
  `take()` instead of cloning; the access token moves into the config after the
  sync request that borrows it; profile email, organization id, and organization
  key move directly out of the owned sync profile.
- `ensure_valid_token`: the refresh token moves out with `take()` because the
  refresh response overwrites it.
- `build_interpolation_indexes`: `output.id` moves into the ID index instead of
  cloning the owned decrypted output.
- `cipher_env_vars_with_sources`: now consumes the owned `CipherOutput`, moving
  each field value into the env-var tuple. Its caller clones the item name once
  for provenance labels, replacing the seven per-field clones.

## Remaining sites (27 clones) — justified

- `login`: one `client_id.clone()` at the session-config boundary, because the
  owned client id is also needed for keyring storage after the config is saved.
- `unlock`: one organization-ID clone when inserting decrypted org keys into
  `org_crypto_keys`; the encrypted `org_keys` map is borrowed and retained for
  later unlocks, so the destination map must own its key.
- `ensure_valid_token`: three `access_token.clone()` calls return an owned
  token string while the config must retain the token; `take()` would clear the
  stored token on the early-return path.
- ID resolution and folder lookup: five `OrgId`/`CollectionId`/`FolderId`
  clones return owned IDs derived from borrowed sync-response data.
- `resolve_component`: eight owned `String` returns from borrowed
  `CipherOutput` fields, required by interpolation placeholders.
- `cipher_to_env_vars`: seven owned env-var value copies from a borrowed
  `CipherOutput`; the output is shared with JSON/list formatting and cannot be
  consumed.
- Env-var collision tracking: one name clone because the same name is stored in
  both the injected value list and the collision map, plus one item-name clone
  for provenance labels after the owned output is consumed.

## Verification

- `cargo fmt --all` — no drift.
- `just test` — pass.
- `just check` — pass (`cargo fmt --check`, clippy `-D warnings` with pedantic
  and nursery, `cargo audit`, `cargo deny`, tests).
- Disk: `/` free space checked before and after the build; scratch build
  artifacts removed and final free space recorded in tracker story #7943.
