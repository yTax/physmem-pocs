# physmem-pocs

PoCs for signed Windows drivers that expose physical memory access. Used to
measure what each driver can actually do on current builds of Windows 11.

All of it runs locally against a mock process. No game or third-party target is
involved, and no binary is committed â€” drop the `.sys` files next to the
executables.

## Drivers

| driver | read | write | page tables | notes |
|---|---|---|---|---|
| `SIVX64.sys` 5.85 | yes | yes | no | mapping fails on the `DirectoryTableBase` page |
| `ArgusMonitor.sys` | yes | partial | no | map is 2 GB+ in 128 KB slots; degrades after ~1k reads |
| `ALSysIO64.sys` 2.0.11.0 | yes | yes | no | 4 KB reads at ~1 Âµs; still loads with HVCI |

The page-table column is the one that matters. `MmMapIoSpace` cannot map
page-table pages on modern Windows, so all three stop at the same place. A
working translation layer needs `ZwMapViewOfSection`; that code lives in
[physmem](https://github.com/yTax/physmem).

## Contents

| file | |
|---|---|
| `siv_poc.cpp` | `SIVX64.sys` client: physical read/write, bulk reads, diagnostics |
| `mock_cheat.cpp` | PFN database VA-to-PA plus physical R/W |
| `mock_game.cpp` | target process with a known state page |
| `experiments/siv_mock.cpp` | SIV variant, blocked on the CR3 page |
| `experiments/argus_mock.cpp` | Argus variant, same block |
| `run.ps1` | load driver, run PoC, remove service |

## Hashes

```
ALSysIO64.sys     119c48b79735fda0ecd973d77d9bdc6b329960caed09b38ab454236ca039d280
SIVX64.sys        33903e8fa9f0a2acaa4784d645e309b0bd780693824b6c2c5fef257238c77478
ArgusMonitor.sys  df9b2892498c68805fdc0fabb369f8bcf011e784898cb32fdc5d85f6123f1126
```

## Build

```
build.bat          # MSVC
sh build.sh        # MinGW
```

## Run

Elevated, with `mock_game.exe`, `mock_cheat.exe` and `ALSysIO64.sys` in the
same folder:

```
powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1
```

The script creates the service, runs the PoC, then stops and deletes the
service. `sc query ALSysIO64` should return `FAILED 1060` afterwards.

## Notes

- The PFN database approach (`NtQuerySystemInformation` class 6) does not hold
  up on 25H2. Image pages are absent from the map and duplicate VA entries
  cause wrong translations. It works for private pages with content
  validation, which is what `mock_cheat.cpp` relies on.
- Reads of unmapped physical pages return zeros instead of failing.
- Exact service names only. A wildcard cleanup took out a chunk of Windows.

## Test rig

`mock_game.exe` allocates a `GameState` struct, writes its address and PID to
`mock_state.txt`, then loops. `mock_cheat.exe` reads that file, attaches to the
PID, resolves the state page and reads or writes `health`.

`run.ps1` wraps the same flow: create the service, start it, run the PoC, stop
and delete the service.
