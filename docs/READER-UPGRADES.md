# Reader upgrades and the predecessor safeguard

Each installed game keeps its own copy of the in-game reader,
`fakelib2/libSceAmpr.sprx`. When a newer `Blackwire.elf` embeds a different
reader, the resident swaps it inside each game folder the next time that game
is played or set up. Game files are kept and nothing is sent again.

The swap only happens when the reader already in the game folder is
recognized **by its exact size and SHA-256**. Recognized readers are compiled
into `pu_previous_match()` in
[`src/blackwire/library/preload_bundle.c`](../src/blackwire/library/preload_bundle.c).
An unrecognized reader is refused with `reader_upgrade_predecessor_unknown`,
and the only fix is uninstalling and reinstalling that game. The same list
also authorizes Uninstall to remove an older reader.

## Rule: pin the old reader before shipping a new one

Any change that alters the reader bytes (anything under `src/blackwire/reader/`,
`src/blackwire/streamreader/` used by the reader, or `tools/build/reader*.py`)
must, in the same commit:

1. Take the reader the console games currently have. `GET /health` on the
   running resident (`http://<PS5>:5918/health`) reports it as `readerSha256`;
   the matching file is `build/<build-name>/reader/libSceAmpr.sprx`.
2. Add a `static const struct pb_pin` with that exact size and SHA-256 and
   list it in `known[]` in `pu_previous_match()`.
3. Add positive and negative checks for it in
   `tests/dashboard/lifecycle/test_preload_bundle_upgrade.c` (exact size
   matches; size ±1 and a flipped hash byte do not).
4. Keep a copy of the old reader in `build/backups/readers/` (ignored by git).
5. Add a row to the table below.

Changes that only touch the resident or dashboard do not change the reader
and need no pin. To check, compare the new build's
`build/<name>/reader/libSceAmpr.sprx` SHA-256 with the current `readerSha256`.

After loading a build with a new reader, keep games closed while it loads,
then press Play on each game once; the first launch performs the swap.

## Pinned fork readers

| Pin | Size (bytes) | SHA-256 | Installed by |
| --- | --- | --- | --- |
| `pu_fw8_fork1` | 889,232 | `3f68bee76f507878cd3e083a8b49ebb39932dd5f360329321bbc5614178e87e2` | fw 8.00 fork, commits `27c52ee`..`8818a3f` (builds fw8-dev-34..36) |
| `pu_fw8_fork2` | 889,616 | `3fe0a7a45df0e3175370f6578aed690c3064365e2948bd42ace3e527f14e5f75` | adaptive read-ahead, commit `9cb544f` (builds fw8-dev-37..39, fw8-rel-37) |
| `pu_fw8_fork3` | 889,616 | `1888488bde2623e7cc892a1f0d0c461d58f810c506d9fc3ff6638be3798ca2be` | `=` allowed in file names, commit `a14cdf1` (builds fw8-dev-40..41, fw8-rel-40) |
| `pu_fw8_fork4` | 889,616 | `b3f262561efd5698168f1108bfa94a8cd1e71f64fbef105e634741ee4f174aeb` | 4 MiB exFAT/PFS directory limit (build fw8-dev-42) |
| `pu_fw8_fork5` | 892,848 | `45c6f40487e57dc9df099dc6ec8bead3b1ac1f8e524664a3e158dd581dfa957b` | fragmented exFAT allocations (build fw8-dev-43) |
| `pu_fw8_fork6` | 893,056 | `eecbe4509f1fb8a77598119f1824ccb86f39b660f59144e53bf2ab1598c04896` | 262,144 exFAT entries (build fw8-dev-44) |
| `pu_fw8_fork7` | 893,024 | `f37f98d276b9f340b16dd6eed442249617376b73532ba78460eaf915844cf4d5` | separate exFAT metadata caches (build fw8-dev-45) |
| `pu_fw8_fork8` | 893,024 | `b24bf67b00c8f577f31e8c846a571679a84e953cec6dcd4baf5d938382266046` | 262,144 files per game (builds fw8-dev-46..50) |
| `pu_fw8_fork9` | 893,760 | `d24abcdd1b831372fc8a93c318e8eeef7b83bdadfcb8a612b8db14dcf379e995` | pool-backed buffers, pool not yet published (build fw8-dev-51) |
| `pu_fw8_fork10` | 893,968 | `43a2cf473f7a8a92ee7505485239bed4c241a0d4d81cc8245a8bf6b3803ec3ad` | large reader buffers from the published AMPR pool (builds fw8-dev-52..55) |
| `pu_fw8_fork11` | 893,920 | `09e21540e332f8aa6c13ae1a3bd7a1827066419d3d1cb248daafc1e5f3fe2d41` | pool-backed projection tables (build fw8-dev-56) |

Older upstream readers (beta.1/beta.2 and earlier development builds) are
already pinned in the same list. Backups of the fork readers are in
`build/backups/readers/`.

## Reader currently shipped (pin this before the next reader change)

| Size (bytes) | SHA-256 | Shipped by |
| --- | --- | --- |
| 894,592 | `06c8d2713ba5c701617d9e581c66c36d183ffc5d4bb54a86e9459acc6dfdb590` | pool-backed projection and container tables, branch `exfat-fragmented` (fw8-dev-57..58, fw8-rel-58) |

Very large games (Astro Bot: 166,727 files) need tens of MiB inside the
reader to load. fw8-dev-52 moved the map copies and lookup tables into AMPR's
static internal pool (fw8-dev-51 only allocated from it and found it not yet
published; the game's small startup heap had failed with `[BWREAD_INIT1]
phase=3 ... input=1 op=4`). A failed large pool allocation logs
`[BWREAD_MEM1]`.

fw8-dev-56 also moves the projection check's tables (manifest lookup slots and
the rebuilt companion rows, map, digests and receipt) to the same pool through
`streamreader/large_alloc.h`, enabled only for the reader build by
`BW_READER_LARGE_ALLOC`. Before this, a projected large game started from the
dashboard was refused with `[BWREAD_INIT1] phase=3 ... input=4 op=13`.

fw8-dev-57 does the same for the in-game image open: the container itself
(1.4 MiB), the exFAT namespace walk's name slots and extents, fragment and run
tables, PFS extent/name tables and the per-file container tokens. Before this
the first game read failed with `[BWREAD_FAIL1] kind=source ... stage=17`
(container) and the game stopped with SIGBUS.

Its backup is `build/backups/readers/libSceAmpr-fw8-57-06c8d271.sprx`. Move
this row into the pinned table, as `pu_fw8_fork12`, in the commit that next
changes the reader.
