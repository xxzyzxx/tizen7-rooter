# PREFLIGHT — is my TV compatible?

A five-minute, ordered decision tree. Run the checks in order; the first
failure is your answer. `root.sh --check-only` automates every step below
that is automatable and prints this evidence itself.

Placeholders: `<TV_IP>` the TV's LAN address, `<HOST_IP>` this computer's LAN
IPv4. Nothing here is secret; the developer-mode PIN lives outside this repo.

## 0. Developer Mode and the host allow-list

| Step | Expected | If it fails |
| --- | --- | --- |
| Smart Hub > Apps > focus App/settings entry > `12345` | Developer Mode toggle appears | Wrong entry point on this model year; look for "Developer Mode" or "Developer Mode Settings" |
| Enable Developer Mode, enter `<HOST_IP>` | Toggle sticks after reboot | Some models need the TV fully power-cycled (unplug ~1 min); standby is not a power cycle |
| `sdb`-era daemon reachable on `<TV_IP>:26101` | Port open after power cycle | Closed: developer mode off, wrong host IP, or the TV never started sdbd. A monitor-class refusal (TCP 26101 refused with dev mode on) is a known BLOCKED shape (upstream issue #4) |

## 1. Model code and exact firmware build

- Model code: rear label, e.g. `QN85QN85CDFXZA`.
- Firmware build string: the update package name / `BUILD_ID` in
  `/etc/tizen-build.conf` (e.g. `T-PTMCAKUC-0090-REL-202603190200`), **not**
  the displayed version in Settings. The displayed version is not the image
  identity; the build string is.
- `root.sh` auto-reads both where the channel allows and asks otherwise.

## 2. Table lookup (`table.json`, from the research repo)

| Match | Verdict path |
| --- | --- |
| Exact build string in a row's builds | that row, exact-build |
| Firmware prefix (`T-PTM*`, `T-NKM*`, …) | that row, family-prefix |
| No row | `LIKELY (untested, anchor-gated)`; `--derive` shows the static derivation path; phase 2 needs `--yes-i-know-untested` |

## 3. Tizen major version

| Tizen | Verdict |
| --- | --- |
| 10 | **BLOCKED** — the SVE-2025-50109 package-name foothold is refused on Tizen 10 sets (M75H daemon rejects the injection characters). Use the `hyperuart_vddebugmenu` route instead (research repo MODELS.md, Tizen 10 rows) |
| 5.5 | Continue to step 4; missing `/usr/bin/dotnet` is **BLOCKED** |
| 6.0 - 9.0 | Continue |

## 4. Live device checks (read-only)

| Check | Expected | Meaning of failure |
| --- | --- | --- |
| `/usr/bin/dotnet` present | exists | The signed managed host the payload rides on is missing (Tizen 5.5 sets). No managed payload => no flip |
| `/dev/sdp_pqe_fdet` present, mode `0666` | `crw-rw-rw-` | The world-rw mmap primitive is absent or permission-restricted on this build; the FDET route does not exist here |
| Kernel/arch matches the row (`armv7l` on PontusM rows) | matches | Wrong platform for this row's state word and addresses |
| Tizen label vs research row | advisory only | Samsung re-releases and re-labels; the anchor read is the physical tie-breaker, not the label |

## 5. Anchor read (known images only)

Rows with a known state-word address (QN85C, QN90B, QN90F in
`table.json`) run the seven-word neighborhood read at
`state_word_physical - 0xC`:

- gate: all six non-state literals match (`+0x00`, `+0x04`, `+0x08`, `+0x10`,
  `+0x14`, `+0x18`);
- report: the state word at `+0xC` (armed `1`, disabled `0`).

| Result | Meaning |
| --- | --- |
| All six match | This image is the one the addresses describe. Flip gate eligible |
| Any mismatch | **ANCHOR MISMATCH (exit 4).** The word moved on this image. Stop. Derive per the research repo's STATE-WORD.md. Never write |
| State word reads `0` | Already disabled this boot; the flip gate then refuses `1 -> 0` (correct behavior, exit 5 in phase 2) |

## 6. Phase 2 gates (only after the verdict)

1. `LIKELY` row without `--yes-i-know-untested` => stops at the verdict.
2. Human confirmation: type `FLIP`.
3. Compare-before-write: the replacement is written only if the word
   currently equals the expected value; anything else aborts without writing.

If all of 0-6 pass, the TV is compatible on this boot. Re-run `--check-only`
after any OTA update: updates can re-arm the word, reset developer mode, or
patch the foothold.