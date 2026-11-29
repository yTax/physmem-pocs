SIV_POC - SIVX64.sys physical R/W + VA translation POC
made by https://ytax.cc ; https://oguser.com/clarke

files
  siv_poc.cpp   source
  siv_poc.exe   static x64 build (MinGW)
  SIVX64.sys    the SIV 5.85 driver, WHQL signed

driver source
  http://www.rh-software.com/zip/siv_v5.85.zip
  sha256       33903e8fa9f0a2acaa4784d645e309b0bd780693824b6c2c5fef257238c77478
  sha1         5702d2ff261f0460a347e2a98752563633825842
  authentihash fee16e6386b2626f401714257afd6a2cd92bf0b00e6458240908fa5937fb2554

build
  cl /nologo /O2 /EHsc siv_poc.cpp /link advapi32.lib psapi.lib
  g++ -O2 -static -o siv_poc.exe siv_poc.cpp -lpsapi -ladvapi32

run (elevated admin)
  siv_poc.exe --diag
  siv_poc.exe --bulk
  siv_poc.exe notepad.exe --mods
  siv_poc.exe notepad.exe 0x7ff6... 64
  siv_poc.exe notepad.exe 0x7ff6... --write 0x12345678

notes
  - the exe creates/starts SIVDRIVER from SIVX64.sys next to it
  - enable_privilege() flips SeLoadDriverPrivilege in-process; without it the
    driver's CREATE handler returns error 5, even as SYSTEM
  - 0x10/0x13 reads cap at 0x4000 per IOCTL on the tested Win11 box
  - 0x14 read path: header 0x30, entries 0x18, flags 0x8000, width 4 at +4.
    16 KB per IOCTL, tested 20/20 at fixed physical addresses.
  - 0x14 write path: flags 0x2 (bit 0x8000 clear), same header/entry layout.
  - full-RAM EPROCESS scan is still unreliable: fixed-address bulk reads pass,
    unique-page scanning fails after ~280 4 MB chunks (driver mapping cache).
    use the bulk read for targeted pages after getting the target CR3 elsewhere.
  - cleanup: sc stop SIVDRIVER && sc delete SIVDRIVER

mock demo
  mock_game.exe                  fake game state at a printed VA; prints health changes
  mock_cheat.exe                 starts mock, loads SIV, handle table + Superfetch
  status on the test box (25H2 26200): the handle-table EPROCESS, Superfetch page,
  +0x28 CR3 and ImageFileName 0x338 are all correct. SIV's MmMapIoSpace fails on
  the CR3 physical page itself even with 0x10/0x14 and both cache flags. no
  per-customer offset needed; 0x28 is stable.
  Argus reads that page via single-shot, but its map/write path is only 2-4GB and
  1k+ single-shot page reads hit a driver limit, so it's not the single driver.
  single-driver candidates with unrestricted high phys R/W: WDTKernel (needs Dell
  INF/PnP install), AsUpIO/AsIo3, MsIo64, DirectIo64. the EPROCESS/CR3/Superfetch
  code is driver-agnostic; swap the R/W layer.

tested alternative (works, different limits)
  ArgusMonitor.sys
  sha256 df9b2892498c68805fdc0fabb369f8bcf011e784898cb32fdc5d85f6123f1126
