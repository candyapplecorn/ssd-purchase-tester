# Offline External SSD Purchase Tester (macOS)

A lightweight, offline macOS utility for safely checking an external USB SSD in **2–4 minutes** before buying it in person (e.g., Facebook Marketplace / Craigslist).

It wraps standard, open-source storage tools (`fio`, `smartmontools`, `diskutil`, `ioreg`, `system_profiler`) in a single Python script with a double-clickable macOS `.command` launcher.

---

## Safety First (For Sellers & Buyers)

Because the drive still belongs to the seller during a pre-purchase test, this tool is strictly **non-destructive**:

- **Never formats, erases, or repartitions** the drive.
- **Never modifies firmware** or system security settings.
- **Never reads, lists, or touches existing files** on the drive.
- **Only writes temporary test files** inside a uniquely named hidden folder (`.ssd_purchase_test_<timestamp>/`) after explicit confirmation, then **deletes only the files it created** when finished (or immediately if cancelled with `Ctrl+C`).
- **Automatically blocks internal disks and disk images** and re-verifies that the target external volume is still mounted between every chunk so an accidental disconnect can never spill writes onto the laptop's internal SSD.

---

## What It Tests (5 Stages, ~2–4 Minutes)

1. **Device Identification (`diskutil` + `ioreg` + `system_profiler`)**
   - Reads manufacturer, product name, USB Vendor/Product ID, serial number (if exposed), reported physical capacity, filesystem, available space, and negotiated USB link speed (e.g., `10 Gb/s` vs `480 Mb/s`).
   - Compares against expected capacity (defaults to 2 TB / ~1.82 TiB and Samsung T7 Shield USB descriptors, customizable via CLI flags).
2. **Health Diagnostics (`smartctl`)**
   - Attempts to read SMART / NVMe health counters (health status, percentage used, power-on hours, bytes written, power cycles, temperature, errors).
   - **Note on macOS + USB NVMe SSDs:** macOS does not natively pass NVMe SMART commands through most USB-to-NVMe bridges (including the Samsung T7 Shield). When unavailable, the tool reports `UNAVAILABLE` right away instead of hanging or assuming counters are zero.
3. **Sequential Write Test (`fio`)**
   - Writes **12 GiB** of non-compressible pseudorandom data in `1 GiB` chunks using direct/uncached I/O (`--direct=1` / macOS `F_NOCACHE`) and `--fsync_on_close=1`.
   - Automatically reduces the total size if a slow cable (e.g., USB 2.0 `480 Mb/s`) is detected so the test still finishes within ~5 minutes.
4. **Sequential Read & Data Integrity Verification (`fio` + SHA-256 header check)**
   - Reads back every byte uncached and verifies every 4 MiB block's `crc32c` checksum plus a per-chunk SHA-256 header fingerprint to detect data corruption, I/O errors, unexpected disconnects, or counterfeit flash wrap-around.
5. **Cleanup & Purchase Assessment**
   - Removes its temporary test folder and prints a clear summary rated:
     - **GREEN** — Basic purchase checks passed.
     - **YELLOW** — Inconclusive or warrants investigation (e.g., USB 2.0 cable limiting speed, lower-than-expected throughput, or non-matching USB descriptors).
     - **RED** — Serious problem detected (data corruption, I/O error, unexpected disconnect, wrong capacity, or failing SMART).
   - Saves a timestamped `.txt` and `.json` report locally in `reports/`.

---

## Honest Limitations

- **A 12 GiB test cannot prove the full 2 TB capacity** or guarantee long-term reliability. It is designed to quickly catch dead drives, flaky controllers/ports, slow cables, obvious counterfeits, and immediate corruption in a parking lot.
- **Matching USB/model strings do not conclusively prove authenticity**, as firmware descriptors can be spoofed.
- **Unavailable SMART data is never treated as "0 hours / unused"** — it is explicitly reported as unverified.
- For full-capacity verification *after* purchasing the drive, an optional separate launcher (`SSD Full Capacity Test (F3).command`) wraps `f3write` / `f3read` (takes ~1.5–3 hours on a 2 TB drive and requires an empty or backed-up volume).

---

## Requirements & Usage (macOS / Apple Silicon)

### 1. Install dependencies (one time, while online)

```bash
brew install fio smartmontools f3
```

### 2. Run the tester (works 100% offline)

- **Easiest:** Plug in the external SSD and double-click **`SSD Purchase Tester.command`**.
- **Or from Terminal:**

```bash
./ssd_purchase_tester.py
```

Optional flags:

```bash
./ssd_purchase_tester.py --size-gib 8        # Test 8 GiB instead of 12 GiB
./ssd_purchase_tester.py --expected-tb 0     # Disable the 2 TB capacity check (any size drive)
./ssd_purchase_tester.py --no-t7-check       # Disable Samsung T7 Shield USB descriptor check
./ssd_purchase_tester.py --check-deps        # Verify all offline dependencies are installed
./ssd_purchase_tester.py --list-drives       # List detected external physical volumes
```

### 3. Run the automated test suite

```bash
python3 test_ssd_tester.py
```

---

## Files in This Repository

| File | Purpose |
| --- | --- |
| `ssd_purchase_tester.py` | Main offline orchestration script (Python 3 standard library only) |
| `SSD Purchase Tester.command` | Double-clickable macOS Terminal launcher |
| `SSD Full Capacity Test (F3).command` | Optional post-purchase full-capacity verifier using `f3write` / `f3read` |
| `OFFLINE_GUIDE.txt` | Short printable / offline parking-lot cheat sheet |
| `test_ssd_tester.py` | Unit & sandbox integration tests |
