# byovd-research

Notes from a few weeks of poking at signed Windows drivers that hand userland
raw physical memory access - the "bring your own vulnerable driver" technique.

Three drivers, a handful of dead ends, and one approach that actually held up.
Everything here is client-side research against my own machine and a mock
process. No game, no anti-cheat, no third-party target.

## What's in here

| folder | what it is |
|---|---|
| `siv_poc.cpp` | client for `SIVX64.sys` 5.85 - physical read/write, privilege setup, bulk reads, diagnostics |
| `mock_cheat.cpp` | the closest thing to a working PoC: PFN database VA-to-PA + physical R/W |
| `mock_game.cpp` | target process with a known state page, so results can be checked |
| `experiments/siv_mock.cpp` | earlier attempt that hits the `MmMapIoSpace` wall |
| `experiments/argus_mock.cpp` | Argus variant, same wall |
| `run.ps1` | loads the driver, runs the PoC, removes the service |

## What worked, what didn't

**SIVX64 5.85** does everything a physical-memory driver should - single and
bulk reads, writes, no privilege check beyond `SeLoadDriverPrivilege` - until
it has to touch the page-table page that holds `DirectoryTableBase`. `0x10`,
`0x14`, both cache flags: the mapping fails. It can find the process and read
its `EPROCESS`, but it can't walk from there.

**ArgusMonitor.sys** reads four bytes at a time fine, but its map is limited to
physical memory above 2 GB in 128 KB slots and it degrades after roughly a
thousand reads. Not a translation driver.

**ALSysIO64.sys** (Core Temp, 2.0.11.0) does the job for data pages. It reads
4 KB at a time at about a microsecond per call, and its version sits above the
one Microsoft's blocklist caps at `2.0.10.x`, so it still loads with HVCI on.
What it can't do is page tables - same `MmMapIoSpace` story.

The superfetch route (`NtQuerySystemInformation` class 6, PFN to VA) looked
promising: no CR3, no offsets. It works for private pages and falls apart for
image pages, which simply aren't in the map, and duplicate entries can make a
lookup land on another process's memory. Validation by content covers the
simple case; it's not a foundation.

The thing that did work: a driver that maps `\Device\PhysicalMemory` with
`ZwMapViewOfSection`, plus the system CR3 from the low boot stub. That's in
[`kernel-memory-lab`](https://github.com/yTax/kernel-memory-lab).

## Driver notes

- `ALSysIO64.sys` - SHA256 `119c48b7…39d280`, ALCPU, v2.0.11.0
- `SIVX64.sys` - SHA256 `33903e8f…77478`, Ray Hinchliffe / SIV 5.85
- `ArgusMonitor.sys` - SHA256 `df9b2892…3f1126`
- `DirectIo64.sys` - SHA256 `b147a26d…41b4a`, PassMark

Nothing binary is committed. The scripts expect you to drop the `.sys` files
next to the executables yourself.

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

`run.ps1` installs the service, runs the PoC, and always stops and deletes the
service afterwards. Check with `sc query ALSysIO64` - `FAILED 1060` means it's
gone.

## Notes to self

- physical reads of unmapped pages return zeros instead of failing, so every
  read has to be validated by content
- never unload a driver whose device object you have touched
- a wildcard service cleanup once took out half of Windows. exact names only
