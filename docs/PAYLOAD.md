# Payload provenance

The shipped `payload/` trio (UepFlip.dll + deps + runtimeconfig, netcoreapp3.1)
is built from `poc/UepFlip.cs` of the research repo
[`xxzyzxx/tizen-os-uep-bypass`](https://github.com/xxzyzxx/tizen-os-uep-bypass),
with four fixes found by live check-only on a QN85C (Tizen 7, armv7l):

1. `Map()` cast `new IntPtr(Syscall(...))` overflows on armv7l: the Int64
   overload throws when mmap2 returns `-1`, masking the real failure as an
   `OverflowException`. The typed signature below makes the error path a plain
   `IntPtr(-1)`.
2. `MapShared = 2` / `open(Device, 0)`: on this kernel `MAP_SHARED` is `1`,
   and the working primitive (FdetProbe in the same research repo) opens the
   fdet node `O_RDWR` (`2`). With the poc flags mmap2 returns `-1`.
3. Root cause of 1 and 2: an all-`long` `Syscall` P/Invoke signature cannot
   marshal to r0-r6 on armv7l. Replaced with the typed declaration:
   `SyscallMmap2(int number, IntPtr address, UIntPtr length, int protection,
   int flags, int fileDescriptor, uint pageOffset)` returning `IntPtr`,
   called with `IntPtr.Zero`, `new UIntPtr(4096)`,
   `unchecked((uint)(page >> 12))`.
4. `read` prints keys as `page + i*4` but values as `Word(map, offset + i*4)`:
   for a non page-aligned base the keys and the values disagree. `root.sh`
   compensates by re-keying sequentially from the requested base; the payload
   itself should print base-based keys.


The patched source itself is vendored at
[`payload/src/UepFlip.cs`](../payload/src/UepFlip.cs) so the shipped
binaries correspond to public, reviewable source.

Fixes 1-3 are compiled into the shipped trio; fix 4 is compensated on the
tool side. Build copy of the patched source: research session workspace
`C:/tmp/uepflip-build/UepFlip.cs` (diverged from the research repo's
`poc/UepFlip.cs` on purpose; the research repo is read-only for this tool).

Foothold + root are delegated to a pinned upstream release of
`chris-ritsen/samsung-tv-root` (`v0.0.13`); SVE-2025-50109 is not
reimplemented here.