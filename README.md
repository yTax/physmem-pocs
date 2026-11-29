# Single-driver physical R/W POC

Target: one signed driver that loads with HVCI enabled and gives enough
physical memory access to read and write another process on Windows 11 25H2.

Status: working. `ALSysIO64.sys` does the full job, verified 3/3 runs against a
mock target process while HVCI was active.

Test box: Windows 11 Enterprise 25H2 build 26200.9974, VBS running,
`Win32_DeviceGuard.SecurityServicesRunning = 1` (memory integrity), 16 GB RAM.

## Driver

- File: `ALSysIO64.sys` (Core Temp / ALCPU, 2.0.11.0)
- SHA256: `119c48b79735fda0ecd973d77d9bdc6b329960caed09b38ab454236ca039d280`
- Authenticode: valid, `CN=ALCPU (Arthur Liberman)`, valid 2017-06-23 to 2019-12-31
- Device: `\\.\ALSysIO`
- Read: `DeviceIoControl(0x9C402618)`, input `{u64 pa; u32 size; u32 pad}`,
  output buffer of `size` bytes
- Write: `DeviceIoControl(0x9C40261C)`, input `{u64 pa; u32 size; u8 data[4]}`

Reads are stable at 4 KB and across physical addresses above 4 GB. Reads of
unmapped pages return zeros instead of failing, so every read has to be
validated by content, not by IOCTL status.

## Method

The cheat never touches CR3 or page tables.

`NtQuerySystemInformation(SystemSuperfetchInformation = 79, class 6)` returns
one entry per PFN. `MMPFN_ID.VirtualAddress` is the virtual address currently
mapped at that PFN, and `PageFrameIndex << 12` is its physical address. Scanning
the PFN ranges from class 17 gives a VA to PA map for the target working set.
The driver then reads and writes those physical addresses directly.

Consequences:

- no `DirectoryTableBase` offset, no KPROCESS layout dependency, no per-build
  tables
- works on 25H2 specifically because no page-table page is ever mapped through
  the driver
- the driver is the only kernel component involved

`EPROCESS` discovery through the handle table (`SystemExtendedHandleInformation`)
is still in the POC as a sanity check but is not required by the read/write
path.

## Verified run

```
driver ok
mock started pid=11976
game state va=2496af40000
eprocess va=ffffa6092ce240c0
state magic=47414d45 health=100 x=10.0 y=20.0 z=30.0 yaw=90.0
after write health=1337
exit 0
```

Three consecutive runs, each with a fresh mock process and a fresh VA.

## What does not work

`SIVX64.sys` 5.85 (`0x10` / `0x14`):

- enables `SeLoadDriverPrivilege` in-process, opens `\\.\SIVDRIVER`, does
  single and bulk physical reads and writes
- finds the target `EPROCESS` through the handle table, resolves its physical
  page through the PFN database, reads `ImageFileName` at `+0x338`
- fails on the `DirectoryTableBase` page itself: `MmMapIoSpace` in the driver
  cannot map that physical page, with `0x10`, `0x14`, and both cache flags.
  Translation stops at the first page-table page.

`ArgusMonitor.sys`:

- single-shot 4-byte reads work on some physical pages
- the map/write path only covers physical memory above 2 GB in 128 KB slots
- it cannot read the same page-table pages either, and it degrades after
  roughly a thousand single-shot reads

Neither is a single-driver answer.

## Build

MSVC:

```
build.bat
```

MinGW:

```
sh build.sh
```

## Run

Elevated PowerShell, with `mock_game.exe`, `mock_cheat.exe` and
`ALSysIO64.sys` in the same directory:

```
powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1
```

`run.ps1` installs the driver service, runs the cheat, and always stops and
deletes the service afterwards. To do it by hand:

```
sc create ALSysIO64 type= kernel binPath= "<dir>\ALSysIO64.sys"
sc start ALSysIO64
mock_cheat.exe
sc stop ALSysIO64
sc delete ALSysIO64
```

## Files

- `mock_cheat.cpp` — single-driver cheat: PFN VA to PA plus physical R/W
- `mock_game.cpp`, `mock_game.h` — mock target; prints its state VA and writes
  it to `mock_state.txt`
- `siv_poc.cpp` — SIV client used to measure the SIV limits above
- `run.ps1` — load, run, clean up
- `experiments/siv_mock.cpp` — earlier SIV-based mock cheat, blocked on the
  CR3 page
- `experiments/argus_mock.cpp` — Argus variant

## Cleanup

`run.ps1` removes the service on exit. Check with:

```
sc query ALSysIO64
```

`FAILED 1060` means the service is gone. No driver files are committed to the
repository.
