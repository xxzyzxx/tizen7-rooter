# DISCLAIMER — read this first

**This is a hardware-adjacent modification tool for a device you own. Use it at your own risk.**


**The name is a scope statement.** "Tizen 7" names the only version this
chain has truly tested end to end (the QN85C `TESTED-HERE` row). Roots for
other Tizen versions exist elsewhere — the upstream matrix and community
reports carry them — and this tool prints a tested-build claim only where
the research matrix says tested. Every other verdict carries its honest
`REPORTED` / `LIKELY` / `BLOCKED` label instead.
- `tizen7-rooter` writes one 32-bit word in the TV's **RAM** (the kernel UEP
  state word). It never writes flash, eMMC, bootloaders, or firmware. The
  word re-arms to `1` at every reboot, so a power cycle always returns the TV
  to Samsung's stock, armed state.
- **Writing the wrong word can boot-loop the TV.** A related public analysis
  records a Q90T that boot-looped on a verifier-entry kernel patch. The
  compare-before-write guard, the seven-word anchor check, and the human
  confirmation gate are the mitigations; they are not a guarantee that your
  exact image behaves like the tested one.
- Root access and UEP disable are separate results. A row in `table.json`
  that proves root does not prove the UEP flip on that build. Status labels
  (`TESTED-HERE`, `OWNER-TESTED-UPSTREAM`, `REPORTED-COMMUNITY`,
  `LIKELY-UNTESTED`, `BLOCKED`) travel through every artifact this tool
  prints or writes. `LIKELY` never masquerades as tested.
- The chain uses an unpatched Samsung vulnerability (SVE-2025-50109 class)
  and a world-readable kernel debug node. Samsung may patch either at any
  time; an OTA update can re-arm the word, reset developer mode, or remove
  the foothold entirely. Check the research repository before accepting an
  update on a rooted TV.
- Void-warranty and ToS gray zone, at least in some jurisdictions. The MIT
  license and this document give no warranty of any kind.
- The upstream foothold is delegated to a **pinned release** of
  [chris-ritsen/samsung-tv-root](https://github.com/chris-ritsen/samsung-tv-root);
  this repository does not reimplement it and does not claim credit for it.
- The research, the evidence, and the truth about which models work live in
  [xxzyzxx/tizen-os-uep-bypass](https://github.com/xxzyzxx/tizen-os-uep-bypass).
  This repository consumes it; if they disagree, the research repo wins.