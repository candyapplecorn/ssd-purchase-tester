#!/bin/zsh
set -u

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

PYTHON_BIN="/opt/homebrew/bin/python3"
F3WRITE_BIN="/opt/homebrew/bin/f3write"
F3READ_BIN="/opt/homebrew/bin/f3read"
HELPER_DIR="$(cd "$(dirname "$0")" && pwd)"

clear
echo "=========================================================================="
echo "  OPTIONAL POST-PURCHASE FULL-CAPACITY TEST (F3)"
echo "=========================================================================="
echo ""
echo "WARNING: Do NOT run this in the parking lot!"
echo "  - F3 fills ALL remaining free space on the drive with 1 GB .h2w files"
echo "    and reads every byte back to verify true 2 TB flash capacity."
echo "  - On a 2 TB SSD over 10 Gbps USB-C, this takes ~1.5 to 3 hours."
echo "  - ONLY run this AFTER purchasing the SSD, on an EMPTY or BACKED-UP volume."
echo ""

if [[ ! -x "$F3WRITE_BIN" || ! -x "$F3READ_BIN" ]]; then
  echo "ERROR: f3write / f3read not found in /opt/homebrew/bin."
  read -r "?Press Enter to close..."
  exit 1
fi

TARGET_MOUNT=$("$PYTHON_BIN" - "$HELPER_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import ssd_purchase_tester as t

vols, notes = t.discover_external_volumes()
for n in notes:
    print(f"Note: {n}", file=sys.stderr)
if not vols:
    print("No mounted external physical volumes found.", file=sys.stderr)
    sys.exit(1)

for idx, v in enumerate(vols, 1):
    print(f"  [{idx}] {v.volume_name} ({v.mount_point}) | /dev/{v.whole_disk_id} | "
          f"Size: {t.fmt_bytes_both(v.physical_bytes)} | Free: {t.fmt_bytes_both(v.free_bytes)}",
          file=sys.stderr)

sys.stderr.write(f"\nSelect external drive [1-{len(vols)}] or Q to cancel: ")
sys.stderr.flush()
choice = input().strip().lower()
if not choice.isdigit() or not (1 <= int(choice) <= len(vols)):
    sys.exit(2)

chosen = vols[int(choice) - 1]
t.revalidate_target_volume(chosen)
print(chosen.mount_point)
PY
)

SEL_RC=$?
if [[ $SEL_RC -ne 0 || -z "$TARGET_MOUNT" ]]; then
  echo "Cancelled."
  read -r "?Press Enter to close..."
  exit 0
fi

TEST_SUBDIR="$TARGET_MOUNT/.f3_full_capacity_test_$(date +%Y%m%d_%H%M%S)"
echo ""
echo "Selected external volume: $TARGET_MOUNT"
echo "Temporary F3 directory:   $TEST_SUBDIR"
echo ""
echo "Confirm that this drive is EMPTY or BACKED UP and that you own it."
read -r "CONFIRM?Type FULL-TEST to begin full-capacity F3 verification: "

if [[ "$CONFIRM" != "FULL-TEST" ]]; then
  echo "Aborted (confirmation did not match FULL-TEST)."
  read -r "?Press Enter to close..."
  exit 0
fi

mkdir -p "$TEST_SUBDIR" || { echo "Failed to create $TEST_SUBDIR"; read -r "?Press Enter to close..."; exit 1; }

echo ""
echo "[1/3] Running f3write (filling free space with verifiable .h2w files)..."
"$F3WRITE_BIN" --show-progress=1 "$TEST_SUBDIR"
W_RC=$?

if [[ $W_RC -ne 0 ]]; then
  echo ""
  echo "ERROR: f3write exited with code $W_RC."
else
  echo ""
  echo "[2/3] Running f3read (verifying every written sector)..."
  "$F3READ_BIN" --show-progress=1 "$TEST_SUBDIR"
  R_RC=$?
  echo ""
  if [[ $R_RC -eq 0 ]]; then
    echo "F3 read verification finished (check 'Data OK' vs 'Corrupted/Changed/Overwritten' above)."
  else
    echo "WARNING: f3read exited with code $R_RC."
  fi
fi

echo ""
read -r "DEL_ANS?[3/3] Delete temporary .h2w files in $TEST_SUBDIR now? [y/N]: "
if [[ "${DEL_ANS:l}" == "y" || "${DEL_ANS:l}" == "yes" ]]; then
  rm -f "$TEST_SUBDIR"/*.h2w && rmdir "$TEST_SUBDIR" && echo "Cleanup complete." || echo "Cleanup warning: check $TEST_SUBDIR manually."
else
  echo "Left temporary files in $TEST_SUBDIR for manual inspection."
fi

echo ""
read -r "?Press Enter to close this window..."
