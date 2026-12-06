<p align="center">
  <img src="assets/banner.png" alt="Stick figure in an office tie raising a baseball bat over his head in front of a cracked flat-screen television standing in a field" width="960"/>
</p>

# Tizen 7 Rooter

One-shot, anchor-gated **UEP (Unauthorized Execution Prevention) disabler**
for Samsung Tizen TVs. Point it at a TV on your LAN, read an honest verdict,
confirm, and the kernel's UEP state word flips `1 -> 0` for the current boot —
so unsigned native binaries you stage stop being refused, without touching
flash, bootloaders, or firmware.

**Why "7":** this is the only version the chain has truly tested end to end —
the QN85C `TESTED-HERE` row in the research matrix. Roots for other Tizen
versions exist (upstream's matrix and community reports carry them), but this
tool only prints `COMPATIBLE (tested build)` where the research matrix says
tested; every other row keeps its honest `REPORTED` / `LIKELY` / `BLOCKED`
label. The name is a scope statement, not a limitation of the code.

The research that owns the truth — the exploit chain, the evidence, the
model/firmware matrix, the state-word derivation procedure — lives in
**[xxzyzxx/tizen-os-uep-bypass](https://github.com/xxzyzxx/tizen-os-uep-bypass)**.
This repository *consumes* it: `table.json` is generated from that repo's
`docs/MODELS.md`, the foothold is delegated to a pinned release of
[chris-ritsen/samsung-tv-root](https://github.com/chris-ritsen/samsung-tv-root)
(SVE-2025-50109 is not reimplemented here), and the payload is a 7 KB managed
assembly handed to the TV's own signed `/usr/bin/dotnet`.

The patched payload source ships beside the binaries:
[`payload/src/UepFlip.cs`](payload/src/UepFlip.cs); provenance and the
fix list live in [`docs/PAYLOAD.md`](docs/PAYLOAD.md).

## What it does

- **Phase 1 (read-only):** developer-mode prerequisites wizard, model +
  firmware capture, table lookup, live checks (`/usr/bin/dotnet`, the
  world-rw `/dev/sdp_pqe_fdet` node, kernel/arch), and — for known images —
  the seven-word anchor read. Prints `COMPATIBLE (tested build)`,
  `LIKELY (untested, anchor-gated)`, or `BLOCKED: <reason>` with per-check
  evidence. The only scratch is the probe assembly staged to volatile `/tmp`;
  no TV configuration, flash, or state-word write happens in phase 1.
- **Phase 2 (behind confirmation):** pinned upstream release acquires root;
  the payload is staged; the anchor check runs again; the current word is
  shown; **you** type `FLIP`; the compare-before-write flip runs (`1 -> 0`);
  read-back, exec-wall test, and service health follow; a local log file is
  written for issue reports.
- `--restore` reverses it (`0 -> 1`) with the same triple gate.
- `--ota-block` installs the **TV-side OTA blocker** and its re-arm, without
  touching the state word: OTA update names sink to `127.0.0.1` through a
  bind-mounted hosts override (the image's `/etc` is read-only vdfs, so the
  block lives in `/opt/etc`), plus an `iptables` `T7OTA` chain that drops
  public-DNS/DoT egress (the observed hardcoded `8.8.8.8:53` bypass) and the
  observed OTA endpoint IPs. Re-asserted every 60 s while armed. The block is
  **per-boot enforcement**, not permanent state: after a reboot the hosts
  bind, the iptables rules and the `/run` unit are all RAM and gone until
  root is re-acquired and the carrier re-creates the unit (the unit is
  loaded-but-disabled by design. Verified across an actual reboot (2026-12):
  the carrier re-arms and the loop re-applies the chain and the hosts bind.
  The flip step was a no-op in that test (the word was already `0`), so the
  flip write path itself was not exercised across the reboot; the compare
  gate refuses when the word is already disabled, by design.
- **Verify the hosts layer from the global mount namespace.** The TAP
  dev/root exec shell runs in a *private* mount namespace: `grep /etc/hosts`
  or `getent` from it only see that namespace's copy. The loop binds in the
  global namespace (visible in `/proc/1/mountinfo`); check there.
- `--persist` installs the per-boot re-arm loop (TAP-service pattern: script
  in `/opt/etc`, unit in `/run`) covering **both** the UEP flip and the OTA
  block. `--derive` shows the static derivation path for unknown builds.
- **Coexistence with TAP-service hooks:** if a carrier installs its own
  flip/OTA units (e.g. `tv-ota-block.service`, `tv-uep-flip.service`), the
  mechanisms are idempotent by design: both flip writers only write when the
  word is `1`, and both OTA paths flush-then-refill the same `T7OTA` chain,
  so rules do not duplicate. Units running side by side is expected, not a
  fault; pick one carrier per TV to keep operations simple.

Every write is triple-gated: **anchor match + expected-value compare + human
confirmation**. Only `0` or `1` is ever written to the state word. Never `8`
(that is the verifier's return code, not a word value).

## Quickstart (three steps)

1. **Developer Mode on the TV, this computer's IP allow-listed.**
   Smart Hub > Apps > focus the App/settings entry > enter `12345` > enable
   Developer Mode > enter this computer's LAN IPv4 as the Host PC IP > fully
   power-cycle the TV. The wizard in `root.sh` walks you through it and
   re-probes.
2. **Read the verdict.**
   `sh root.sh --tv <TV_IP> --check-only`
   Needs a channel: a Tizen Tap Service root-exec endpoint (`--tap-url`, PIN
   via `TAP_PIN` env) for full live checks, or the manual channel (commands
   printed, output pasted back).
3. **Execute.**
   `sh root.sh --tv <TV_IP>` — confirm with `FLIP` when asked. Add
   `--persist` to keep it flipped across reboots, `--yes-i-know-untested`
   if the row is `LIKELY`.

## Eligibility in five minutes

See [docs/PREFLIGHT.md](docs/PREFLIGHT.md): the ordered decision tree with
expected outputs and what each failure means. Short version: Tizen 10 is
**BLOCKED** (foothold refused; use the `vddebugmenu` route), Tizen 5.5
without `/usr/bin/dotnet` is **BLOCKED**, everything else is anchor-gated.

| Exit code | Meaning |
| --- | --- |
| 0 | success (or verdict-only success) |
| 2 | incompatible / refused as untested |
| 3 | prerequisite not met |
| 4 | anchor mismatch — this image's word is elsewhere |
| 5 | write refused (compare-before-write or human gate) |

## Honest labels

`TESTED-HERE` and `OWNER-TESTED-UPSTREAM` rows may print
`COMPATIBLE (tested build)`. `REPORTED-COMMUNITY` and `LIKELY-UNTESTED`
rows print `LIKELY (untested, anchor-gated)` and require
`--yes-i-know-untested` in phase 2. The research status string travels with
every artifact. [docs/FAILURE-MODES.md](docs/FAILURE-MODES.md) maps symptom
to cause to next move.

## Table consistency

`table.json` is a generated projection of the research repo's coverage
matrix — one source of truth, no drift:

```sh
sh root.sh --gen-table --models <research-checkout>/docs/MODELS.md
sh root.sh --verify-table   # asserts against the pinned research commit
```

## Requirements

Python 3 (stdlib only, no pip), a TV with Developer Mode, and — for phase 2 —
Samsung `sdb` and network reach to the TV. Upstream foothold release is
pinned to `v0.0.13` and fetched with checksum verification.

## License

MIT. See [LICENSE](LICENSE) and [DISCLAIMER.md](DISCLAIMER.md).

## Disclaimer

> **Read [DISCLAIMER.md](DISCLAIMER.md) first.** RAM-only, volatile, and
> at-your-own-risk. Writing the wrong word can boot-loop a TV.