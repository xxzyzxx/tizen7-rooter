# FAILURE MODES — symptom -> cause -> next move

| Symptom | Cause | Next move |
| --- | --- | --- |
| Foothold requests answer `closed` within a fraction of a second | The sdbd daemon rejects the injection characters (Tizen 10 sets, e.g. M75H daemon `3.8.12_TV_REL`), or a whitelist-only shell swallows the package name | Tizen 10: the foothold is patched; use the `vddebugmenu` route (research repo MODELS.md). Older sets: retry through a direct SDB connection — one QEF1 owner saw `closed` only through the Windows `sdb.exe` while a direct SDB connection ran the injection |
| `preflight`/probe says incompatible, no device error | Exact build not in the research matrix, or a row's status is `BLOCKED` for a named prerequisite | Read the row's notes in `table.json`; `BLOCKED` rows name the failure (no dotnet, foothold refused, no sdbd path, no FDET node) |
| `/usr/bin/dotnet` missing on the TV | Tizen 5.5-generation sets ship without the signed managed host | **BLOCKED** for this chain. The payload has no host to ride on; a separate kernel exploit is out of scope here |
| `/dev/sdp_pqe_fdet` missing or not `0666` | Build lacks the FDET module or ships it restricted | The physical R/W primitive does not exist on this image; the flip route does not apply. Check the research matrix for this prefix |
| `ANCHOR MISMATCH` (exit 4) | The firmware image moved the state word, or the displacement differs (VA-to-physical) | Stop. Do not write. Derive the address per the research repo's STATE-WORD.md (carve the kernel, find the movw/movt pair, adjudicate the displacement), verify read-only, then re-run |
| Flip gate refuses: word reads `0`, expected `1` | The word is already disabled this boot (a previous flip, or the re-arm loop ran first) | Nothing to do: this is correct behavior. `--restore` flips back `0 -> 1`; stop any re-arm loop first or it will re-flip within one loop interval |
| Flip gate refuses: word reads something else (`8`, garbage) | Wrong address, or the page mapped is not the state-word page | Anchor mismatch in disguise: exit 4 path. Re-read the neighborhood; never write an unexpected value |
| TV boot-loops after a write | The wrong word was written, or a verifier-entry patch was applied (public record: Q90T) | Power-cycle: the word is volatile and re-arms to `1` at every boot, so a reboot restores stock. If a persistent carrier (re-arm loop, boot agent) was installed, remove it from `/opt/etc` before the next boot |
| Unsigned binary still EPERM after a successful flip | The flip succeeded but the binary is checked through a path UEP still covers, or the loop re-armed the word mid-session | Re-read the state word; if `1`, the re-arm loop or a reboot re-armed it. If `0`, re-run the exec-wall test; a `closed`/EPERM on a *script* form can be build- and form-dependent (kernel UEP excludes `#!` scripts; `cat script | sh` is a different form) |
| Ads return / DNS blocking stops after rooting | OTA re-asserted control, or the TV bypasses the LAN DNS (observed `8.8.8.8:53`), or the Pi-hole keep-list regressed | Re-check the DNS block rule and the keep-list: a TV kept on the keep-list to re-pair it silently removes ad blocking. Re-apply the DNS block; on the tested device an iptables re-assert loop (60 s) kills the observed DNS bypass |
| OTA update arrives and things break | Full OTA re-arms the word and may reset developer mode / host IP / the carrier service | Defer updates while rooted; check the research matrix before accepting one. A dev-mode/host-IP reset needs the bootstrap re-run — the only known route to full reassertion |
| `LIKELY` verdict blocks phase 2 | Honesty gate: community/untested row | Re-run with `--yes-i-know-untested` once you accept the anchor gate is the only safety net on this build |
| `--persist` says no carrier | The unit lives in `/run` (tmpfs) and is recreated by the carrier on each arm; without a carrier nothing re-runs the loop | The script in `/opt/etc` survives reboots but must be re-run manually, or installed under a carrier (TAP-service pattern) that fires on every arm |
| `--verify-table` reports DRIFT | The research repo's `docs/MODELS.md` moved past the pinned commit | Regenerate: `sh root.sh --gen-table --models <checkout>/docs/MODELS.md`, then commit the new `table.json` |
| `--verify-table` reports SKIPPED | No network to raw.githubusercontent.com at the pinned sha | Re-run online before trusting the table; the skip is explicit, not a pass |
| The re-arm unit crash-loops with `[uep][bash] the file is NOT signed` | Tizen UEP refuses to EXECUTE unsigned script files, so `ExecStart=/bin/sh /opt/etc/.../rearm.sh` can never run on a stock state word | Feed the script through stdin (`/bin/sh -c 'exec /bin/sh < script'`); the tool generates that form. Stdin bodies were always exempt, which is why nothing else tripped it |
| `getent hosts <ota-domain>` returns `0.0.0.0` after the block | The resolver's blocked-answer (Pi-hole answers blocked names with `0.0.0.0`, not NXDOMAIN), or a missing hosts bind | `0.0.0.0` proves a DNS-layer block or none at all. A `127.0.0.1` answer from the TAP exec shell only proves that shell's own namespace copy: the exec shell lives in a **private mount namespace**, so its `/etc/hosts` view is not the TV's. Verify the bind in `/proc/1/mountinfo` (global view) and `iptables -S T7OTA`; do not use `getent` alone as the block check |

## Cautions that are not failures

- The flip is **volatile**: the conservative assumption is that every reboot
  re-arms the word to `1`, and a one-shot flip without a carrier is a
  per-boot event by design. Observed exception (2026-12, tested build):
  after a reboot the word read `0` with the exec wall off (binary-form
  probe, `UEP_WALL_LIFTED`), i.e. the disable survived that reboot. Treat
  volatility as an assumption to re-test per boot, not a guarantee.
- `8` is the verifier's return code, never a word value. Only `0` and `1`
  are ever written to the state word.
- Root access and UEP disable are separate results. A model row that proves
  root does not prove the flip on that build; the status string in every
  artifact says which was proven.

- `You must install or update .NET` when smoke-testing the payload on a PC:
  the host runtime is newer than netcoreapp3.1 (the TV's runtime is exactly
  3.1). Rerun with `DOTNET_ROLL_FORWARD=Major`; the payload is plain P/Invoke
  and rolls forward cleanly.
