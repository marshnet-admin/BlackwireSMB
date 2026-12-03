# exFAT reader development

Standalone `v0.3.0-beta.1` includes this experimental read-only exFAT adapter; follow the [beta test instructions](BETA-TESTING.md). Existing `v0.2.0-preview.1` and SendLog downloads are unchanged and do not contain this adapter. Native Dashboard development is separate. The development results below remain attributed to their original exact artifacts.

## Why

The command supplied in issue #2 produces PFS/PFSC-wrapped exFAT with MkPFS 0.0.9 and 1.1.0 in disposable reproductions. The released reader rejects that inner filesystem. The reporter's diagnostic summary enumerates 52 images and rejects 51 during format validation; the summary alone does not prove that every rejected image uses exFAT.

The new adapter uses the existing PFSC decoder, immutable SMB generation checks and per-file manifest bindings. It does not mount or extract the image on the console, write to the share, or require a PC server process. The on-disk reference is the [Microsoft exFAT specification](https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification).

## Admitted layout

- Clean exFAT revision 1.00 volumes, one FAT, bounded sector/cluster geometry and fully initialized files (`ValidDataLength == DataLength`).
- Contiguous directory and file allocations, either with a matching FAT chain or with NoFatChain set.
- Up to 262,144 files and directories per image, and up to 262,144 files per game (`BW_MANIFEST_MAX_FILES`; `blackwire.files` may then reach `BW_MANIFEST_MAX_BYTES`, 40 MiB + 8 MiB of records).
- Fragmented (FAT-linked, non-contiguous) file and directory allocations, up to 1,048,576 runs per image in total. The root directory, allocation bitmap and up-case table must still be contiguous. TexFAT, unknown critical entries and other layouts refuse.
- Bare exFAT, PFSC containing exFAT, and the supported one-file PFS wrappers. Diagnostic format labels are `exfat`, `pfsc_exfat` and `nested_exfat`.
- UTF-16 filenames converted to validated UTF-8 paths, with the image's checked Unicode up-case table used for name hashing, case-insensitive lookup and sibling-collision checks.

Both boot checksums, geometry, FAT chains, allocation bits, up-case checksum, entry-set/name checksums, path limits, cycles and overlapping allocations are checked. The existing 32-byte file tokens and 64 MiB payload-cache budget remain unchanged. A fixed 128 KiB Unicode map is added to the container workspace; temporary namespace metadata is bounded and released after walking.

### Metadata caches

Directory, FAT and allocation-bitmap reads use separate page caches (64 KiB, 64 KiB and 16 KiB). They interleave for every entry, so a single shared page made each entry cost several source reads; on a 6,000-file synthetic image, opening dropped from 18,435 to 143 source reads (PFSC: 23,415 reads and 568 MB decoded, down to 226 and 6.7 MB). The in-game reader must open the image within its 20-second home-startup window, which large FAT-linked images previously exceeded.

### Fragmented allocations

When the image is opened, the namespace walk follows every FAT chain once. Each fragmented allocation is stored as a run list (8 bytes per run) keyed by its first cluster, which is the existing file-token inode, so tokens keep their 32-byte form. Reads look up the first cluster; contiguous files miss the table and keep the single contiguous read, while fragmented reads are split at run boundaries. Later walks must reproduce exactly the recorded runs. Every run is checked against the allocation bitmap and included in the overlap check, so cross-linked, cyclic or escaping chains still refuse.

Contiguous images allocate nothing extra. A fragmented image keeps its run table until `bw_container_close`, which every owner calls before freeing a container (`bw_container_smb_close` does so itself). Diagnostic builds log `container-fragmented allocations=<n> runs=<n>` when an image has any.

## PC checks

Run from Linux/WSL with LLVM 18:

```sh
python3 tests/compressed/check_exfat.py --output build/exfat-check-01
python3 tests/compressed/check_synthetic.py --output build/stream-check-01
python3 tools/build.py --build --host-tests --allow-source-changes --name exfat-build-01 --sdk /opt/ps5-payload-sdk
```

Use absent output directories. These scripts do not contact a console. The ordinary host build now includes the exFAT and compressed streaming suites.

Recorded development results:

- Both MkPFS versions' default outputs now pass the actual reader in disposable tests. All five fixture files and all 1,180,029 bytes match their independent originals; PFS controls also pass.
- Independent exFAT fixtures pass five supported variants and refuse sixteen malformed/unsupported cases under AddressSanitizer and UndefinedBehaviorSanitizer. Every supported fixture compares all six files and all 2,097,545 bytes.
- Thirteen actual-reader PFS/exFAT transport cases pass 18,188 checks, including positive short reads, cancellation recovery, cached-read generation checks and transport cleanup.
- A separate MkPFS 0.0.9 Red Dead Redemption image has all 173 files checked, with 535 sampled/sequence ranges and 46,018,942 compared bytes. Removing repeated FAT-chain traversal reduces the same comparison from 72,426 to 3,579 physical-read callbacks (658,756,117 to 67,285,635 requested bytes).
- A separate MkPFS 0.0.9 Need for Speed Unbound image has all 297 files checked, with 904 ranges and 56,099,677 compared bytes. These real-image comparisons are sampled file data plus the first 16 MiB of the largest file, not exhaustive image-byte checks.
- The optimized standalone SDK build passes 162 commands with unchanged source hashes from beginning to end. No native frontend or native asset bundle is included.

Host request counts and elapsed times do not establish PS5 gameplay loading times. Console discovery, setup and gameplay must be recorded separately for the exact ELF and reader hashes.

## Separate step-7 issue

Adding exFAT alone does not repair step 7. The released preview still expects a particular optional five-file pack at `/data/shadowmount/fakelib`; these are not missing PS5 system files. A separate [development installer repair](RUNTIME-BUNDLE-DEVELOPMENT.md) now installs the embedded reader without accessing the global pack. Its missing-folder reproduction and upgrade/removal checks are recorded separately from the exFAT console test. The reporter's firmware 10.01 and Kstuff combination remain unqualified.
