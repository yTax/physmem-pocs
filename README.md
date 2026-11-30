# byovd-research

Notes from looking at signed Windows drivers that hand out physical memory
access, and what actually works on current builds.

Three drivers and a few dead ends. Everything here ran on my own machine
against a mock process; no game, no anti-cheat, no third-party target.

## Findings

`SIVX64.sys` (SIV 5.85) does physical reads and writes - single and bulk, no
privilege check beyond `SeLoadDriverPrivilege` - but it can't map the page that
holds `DirectoryTableBase`. Translation stops there. `0x10`, `0x14`, both cache
flags, same result.

`ArgusMonitor.sys` reads single dwords fine. Its map only covers physical
memory above 2 GB in 128 KB slots, and it degrades after roughly a thousand
reads. Not a translation driver.

`ALSysIO64.sys` (Core Temp 2.0.11.0) is good for data pages: 4 KB reads at
about a microsecond, and its version sits above the blocklist cap of
`2.0.10.x`, so it still loads with HVCI on. Page tables are out, same
`MmMapIoSpace` reason.

The superfetch route - `NtQuerySystemInformation` class 6, PFN to VA - was
tried and dropped. Image pages aren't in the map, and duplicate entries make a
lookup land on the wrong page often enough to matter. Content validation
covers the simple case, not a foundation.

What did work is in
[kernel-memory-lab](https://github.com/yTax/kernel-memory-lab): a driver that
maps `\Device\PhysicalMemory` with `ZwMapViewOfSection`, plus the system CR3
from the low boot stub.

## What's in here

| file | what it is |
|---|---|
| `siv_poc.cpp` | client for `SIVX64.sys`, physical read/write and diagnostics |
| `mock_cheat.cpp` | the PFN database approach: VA to PA, then physical R/W |
| `mock_game.cpp` | target process with a known state page |
| `experiments/siv_mock.cpp` | earlier attempt that hits the `MmMapIoSpace` wall |
| `experiments/argus_mock.cpp` | Argus variant, same wall |
| `run.ps1` | loads the driver, runs the PoC, removes the service |

## Drivers

- `ALSysIO64.sys` - SHA256 `119c48b7…39d280`, ALCPU, 2.0.11.0
- `SIVX64.sys` - SHA256 `33903e8f…77478`, Ray Hinchliffe / SIV 5.85
- `ArgusMonitor.sys` - SHA256 `df9b2892…3f1126`

Nothing binary is committed. The scripts expect the `.sys` files next to the
executables.

## Build

```
build.bat          # MSVC
sh build.sh        # MinGW
```

## Run

Elevated, with `mock_game.exe`, `mock_cheat.exe` and `ALSysIO64.sys` in the same
folder:

```
powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1
```

The script installs the service, runs the PoC, then stops and deletes the
service. `sc query ALSysIO64` should return `FAILED 1060` afterwards. If it
doesn't, the service didn't come out.

## Notes

- Reads of unmapped physical pages return zeros instead of failing, so every
  read has to be checked by content, not by IOCTL status.
- Don't unload a driver after touching its device object. That's what the
  bugcheck was.
- A wildcard service cleanup once took out a chunk of Windows. Exact service
  names only.
