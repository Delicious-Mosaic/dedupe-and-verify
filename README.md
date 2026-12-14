# dedupe-and-verify
Local dedupe script and verify

#How to use verify

bash verify-dedup.sh \
    "/mnt/storage/quarantine" \
    "/mnt/storage/keep"

bash verify-dedup.sh \
    --manifest "/path/to/previous-report/verified.jsonl" \
    --manifest "/path/to/older-report/verified.jsonl" \
    "/mnt/storage/quarantine" \
    "/mnt/storage/keep"

bash verify-dedup.sh \
    --exclude-dir "TemporaryFiles" \
    --exclude-dir "Staging" \
    --exclude-dir "Downloads-Incomplete" \
    "/mnt/storage/quarantine" \
    "/mnt/storage/keep"

| Result | Meaning | Delete quarantine? |
|---|---|---|
| `PASS` — exit 0 | Every quarantine file has an eligible byte-identical retained copy. | Yes, subject to the conditions below |
| `FAIL` — exit 1 | At least one file lacks an eligible retained copy. | **No** |
| `INCOMPLETE` — exit 2 | Verification encountered an error or unsafe historical keeper. | **No** |
| Interrupted or unexpected termination | Verification did not complete successfully. | **No** |


#Dedupe Script

bash ./Duplicate_remover_v5.7.5.sh \
  --apply \
  --acknowledge-smb-metadata \
  --hash-workers 4 \
  --compare-workers 4 \
  --expected-fstype cifs \
  --expected-source '//10.10.10.10/workingfolder' \
  '/mnt/truenas-media/'

bash ./Duplicate_remover_v5.7.5.sh --apply --hash-workers 4 --compare-workers 4 --expected-fstype ext4 --expected-source '/dev/nvme0n1p2' "$HOME/Backups"

findmnt --target "$HOME/Backups" --nofsroot -o SOURCE,FSTYPE


scan_root="$HOME/Backups"

if fs_type=$(findmnt --noheadings --output FSTYPE --target "$scan_root") &&
   fs_source=$(findmnt --noheadings --nofsroot --output SOURCE --target "$scan_root"); then
  bash ./Duplicate_remover_v5.7.5.sh \
    --apply \
    --expected-fstype "$fs_type" \
    --expected-source "$fs_source" \
    "$scan_root"
fi

MIT License

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
