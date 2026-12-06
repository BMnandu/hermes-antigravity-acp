# ACP MUX packaging (strictly opt-in)

Status: **optional preview.** The default product is **Single**:
one user-selected account/environment → unmodified official Google ACP
server (`scripts/install_acp.py`) → Hermes provider. Nothing in the default
install imports, installs, configures, or runs MUX. The optional MUX bundle
is preview code. Review applicable Google terms, authentication boundaries,
and privacy requirements before enabling it.

## Mode selection

There is no account-count auto-detection and no silent switching. The mode
is chosen per Hermes profile by the provider command it points at:

| Mode | Provider command |
| --- | --- |
| Single (default) | `antigravity-acp-official` (installed by `install_acp.py`) |
| MUX (explicit opt-in) | `<bin-dir>/antigravity-acp-mux` |

The existing `HERMES_ANTIGRAVITY_ACP_COMMAND` override remains the supported
activation lever. Installing the MUX bundle changes **nothing** about Single
installs, updates, model selection, sessions, or failure handling.

## Install (opt-in)

From a checkout of this repository:

```sh
python3 scripts/install_mux.py --bin-dir "$HOME/.local/bin" install
```

- Copies exactly three reviewed files (`acp_mux.py`, `antigravity-acp-mux.py`,
  `antigravity-acp-mux`) plus an install manifest.
- If any target path already exists and is not byte-identical to this bundle,
  the installer aborts **fail-closed with zero writes**.
- The installer never writes profiles, env files, account registries, or
  secrets, and never starts a daemon.

## Activate

Point one Hermes profile at the mux launcher and provide the mux contract
explicitly (see the environment table in `scripts/acp_mux.py`, e.g.
`ACP_MUX_ACCOUNTS`, `ACP_MUX_PAR` or `HERMES_ANTIGRAVITY_ACP_PAR`,
`ACP_MUX_DEFAULT_HOME`). The official per-account login flow stays inside
Google's official ACP runtime; the mux never reads credential files or
exchanges tokens.

### Lane selection strategy (`accounts.json` `"strategy"`)

`accounts.json` accepts an optional top-level `"strategy"` field:

- `"priority"` (absent default): new sessions fill the best healthy
  priority tier via round-robin / least-assigned affinity balancing.
- `"lru"`: new assignments and remaps away from a quarantined lane pick
  the healthy lane with the oldest `max(last_selected, cooldown_until)`
  (recorded in the mux state file), with `priority` as tie-breaker. A
  lane that just exited a quota cooldown therefore ranks behind lanes
  that have been idle longer and re-enters rotation automatically once
  the others are used again.

`last_selected` is refreshed only on new assignments and post-quarantine
remaps; `session-owner` routing and healthy `affinity` pin hits never
touch it. `session-owner` routing and affinity pins on healthy lanes are
otherwise unchanged by the strategy. Any other `"strategy"` value
(including an explicit `null`) makes the registry invalid (mux refuses
to start; `doctor` reports `registry-problem=invalid-strategy`).

### Model-aware lane pre-filtering (`ACP_MUX_MODEL`)

When a caller sets `ACP_MUX_MODEL` (passed automatically by both the
Replay and Parked-MCP plugin engines for non-sentinel model selections),
the mux pre-filters healthy lanes using the dynamic per-account
capability cache stored inside `acp-mux-state.json` (`models` and
`models_observed_at`, plus short-lived `excluded_models` on cold lanes):

- **Server-authored capability cache**: Capabilities come strictly from
  the official ACP server's `session/new` / `session/resume` responses,
  `session/set_config_option` responses, and `config_option_update`
  notifications (`configOptions` model groups and `models.availableModels`),
  never from hardcoded model IDs in `accounts.json` or mux code. Partial
  `configOptions`-only responses and `config_option_update` notifications
  update only the `configOptions` surface without wiping cached
  `models.availableModels` tier IDs from `models`.
- **Mixed-tier pre-filtering & conservation**: Healthy lanes whose cached
  `models` list excludes `ACP_MUX_MODEL` (or whose `excluded_models`
  records a recent unsupported rejection) are skipped before spawning the
  official child. Unobserved lanes remain eligible; if only excluded
  lanes remain, the mux falls back to `model-probe` using the stalest
  `models_observed_at` lane so newly enabled models are discovered. When
  multiple healthy lanes support the model, `priority` narrows within an
  equal priority tier to the smallest matching model set (to preserve
  higher-tier lanes for tier-exclusive models), and `lru` breaks idle-time
  ties in favor of the smaller model set.
- **Selective eviction without quarantine**: If an invocation still hits
  an unsupported-model rejection, only that model is evicted from the
  lane's capability cache (`excluded_models` when uncached) and the
  plugin fails over to another eligible lane — without placing the lane
  into quota (`900s`) or crash (`60s`) quarantine.
- **Cold-start cache warm-up (`doctor --refresh-models`)**: Plain `doctor`
  remains strictly read-only. Passing `--refresh-models` (`acp_mux.py
  doctor --refresh-models`, `antigravity-acp-mux.py doctor
  --refresh-models`, or `antigravity-acp-mux doctor --refresh-models`)
  probes each account's `session/new` surface (stopping before any
  prompt) to populate `models` and `models_observed_at` up front while
  keeping output free of account labels or credentials.

### Fleet-wide picker surface (`session/new` widening)

Vendor model entitlements flap per request and per account (the same
account can offer different model lists minutes apart), so a picker fed
by one bound lane flickers. The mux therefore widens the model surfaces
of each `session/new` response (`configOptions` model options and
`models.availableModels`) with the fleet capability union: every model
ID in `models` or in the per-ID `model_names_seen_at` sidecar (with
display names looked up from `model_names`, falling back to ID-only when
unnamed) on any healthy lane whose `models_observed_at` and per-ID
`model_names_seen_at` timestamp are within
`MODEL_CAPABILITY_STALE_SECONDS` (24h). Missing `model_names_seen_at`
entries (pre-migration state files) fail closed as not fresh. Lanes in
cooldown, stale lanes, and per-lane `excluded_models` never contribute
from either `models` or `model_names_seen_at`. Server-authored entries —
ids, names, and the current selection — are relayed untouched; only
missing union members are appended, and surface origin (`configOptions`
vs `models.availableModels`) is preserved so legacy composite tier IDs
are appended only to `models.availableModels` (keeping client selection
routed through `session/set_model` rather than
`session/set_config_option`).

This is the only relayed-message rewrite the mux performs. It changes
what the picker can OFFER; it never changes routing: selecting a model
still flows through the `ACP_MUX_MODEL` pre-filter above (which reads
only `models` and `excluded_models`, never the union or
`model_names_seen_at`), and a model no lane actually serves anymore
fails as model-unsupported, evicting it from `models`, `model_names`,
`model_names_seen_at`, and surface origin metadata (and with it, from
the union).

## Status (doctor)

```sh
python3 scripts/install_mux.py --bin-dir "$HOME/.local/bin" status
```

Reports bundle presence/integrity, the launcher path, launcher/PAR
resolution (`ACP_MUX_PAR` → `HERMES_ANTIGRAVITY_ACP_PAR` → PATH), and the
resolved registry path + existence. Registry **contents**, credentials, and
account identifiers are never read or printed. Unresolved PAR means MUX would
fail closed; Single is unaffected.

## Rollback

```sh
python3 scripts/install_mux.py --bin-dir "$HOME/.local/bin" uninstall
```

Deletes only files recorded in the install manifest (after re-verifying their
hashes; tampered bytes abort with nothing deleted). `antigravity-acp-official`
and every non-bundle file are preserved, so the Single path survives MUX
removal byte-for-byte. After uninstall, restore the profile's provider
command to the official launcher.

## Guarantees (tested in `tests/test_mux_packaging.py`)

1. Fresh/updated Single installs are byte-identical with the MUX bundle absent;
   plugin sources never import the mux.
2. Install refuses foreign bytes fail-closed; install is idempotent.
3. Uninstall removes exactly the manifest set and preserves Single + foreign
   files; tampered bundle files abort deletion.
4. `status` never echoes registry contents or secrets.
5. No deployment, restart, real OAuth, or model inference is implied by any
   command in this document.
