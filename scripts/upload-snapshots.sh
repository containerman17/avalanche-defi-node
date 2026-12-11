#!/bin/bash
# Uploads a running archive node's chain data to an S3 bucket (R2): sealed log sections
# and the committed state base. Run by a timer; safe to run at any time, one run at a time.
#  1. every sealed log section (.wal + .idx, db dir and archive dir) not in the bucket yet
#     goes to <NET>/history/sections/ (never the open log)
#  2. the committed base goes to <NET>/base-<H>/ unless that dir has DONE: MANIFEST, top,
#     basetime (when present), node-gas.txt (gas of the last 1024 blocks), base, SHA256SUMS,
#     then DONE last. A fold during the upload
#     or a node that falls behind discards the dir; the next run retries.
#  3. complete bases beyond the newest KEEP_BASES are deleted
#  4. MANIFEST.txt (bucket root) and sections/SHA256SUMS get a line per new object
# Every object is checked after upload: sha256 of a full download equals the local sha256.
# Credentials: CRED file with R2_ENDPOINT, R2_BUCKET, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY.
set -euo pipefail

DB=${DB:-/mnt/vol/db}
AR=${AR:-/mnt/vol/archive}
WORK=${WORK:-/mnt/vol/upload-r2}
CRED=${CRED:-$HOME/.config/defi-node/r2.env}
NET=${NET:-mainnet}
KEEP_BASES=${KEEP_BASES:-3}
MAX_AGE=${MAX_AGE:-30} # node lastAcceptedAgeSeconds limit while the base uploads
HEALTH=${HEALTH:-http://127.0.0.1:9660/health}
SECNAME='^log-[0-9]{20}\.(wal|idx)$'

mkdir -p "$WORK"
exec 9>"$WORK/lock"
log() { echo "$(date -u '+%F %T UTC') $*" | tee -a "$WORK/upload.log" >&2; }
flock -n 9 || { log "SKIP another run holds the lock"; exit 0; }

set -a
. "$CRED"
set +a
export RCLONE_CONFIG=/dev/null RCLONE_CONFIG_R_TYPE=s3 RCLONE_CONFIG_R_PROVIDER=Cloudflare \
  RCLONE_CONFIG_R_ENDPOINT="$R2_ENDPOINT" RCLONE_CONFIG_R_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID" \
  RCLONE_CONFIG_R_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"
B=r:$R2_BUCKET
SEC=$B/$NET/history/sections
# one PUT per file up to 4G (R2's single PUT limit is 5 GiB); bigger files go multipart.
# rclone 1.60 fails on R2 (501 on HEAD ?versionId= after a PUT); 1.76 works.
# --s3-no-check-bucket: an object-only token may not touch the bucket.
RCLONE=${RCLONE:-$(command -v ~/bin/rclone || command -v rclone)}
RC=("$RCLONE" -q --s3-no-check-bucket --s3-upload-cutoff 4G --s3-chunk-size 64M)

# sha256 of a local file, read with O_DIRECT so the node's page cache stays
lsha() { dd if="$1" iflag=direct bs=16M status=none | sha256sum | cut -c1-64; }
# sha256 of a remote object, by a full download
rsha() { "${RC[@]}" cat "$1" | sha256sum | cut -c1-64; }
age() { curl -s -m 5 "$HEALTH" | grep -o '"lastAcceptedAgeSeconds":[0-9.]*' | cut -d: -f2 || true; }
behind() { local a; a=$(age); [[ -z $a ]] || awk -v a="$a" -v m="$MAX_AGE" 'BEGIN{exit !(a > m)}'; }
today() { date -u +%F; }
num() { echo $((10#$1)); }

# the bucket's index files, edited locally and published when changed (empty on a new bucket)
"${RC[@]}" cat "$B/MANIFEST.txt" >"$WORK/MANIFEST.txt" 2>/dev/null || true
"${RC[@]}" cat "$SEC/SHA256SUMS" >"$WORK/SHA256SUMS" 2>/dev/null || true
[[ -s $WORK/MANIFEST.txt ]] || echo "# MANIFEST (updated -). Columns: key size_bytes sha256 date_utc what" >"$WORK/MANIFEST.txt"
cp "$WORK/MANIFEST.txt" "$WORK/MANIFEST.txt.old"
cp "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.old"
publish() {
  if ! cmp -s "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.old"; then
    "${RC[@]}" copyto "$WORK/SHA256SUMS" "$SEC/SHA256SUMS"
    [[ $(rsha "$SEC/SHA256SUMS") == $(lsha "$WORK/SHA256SUMS") ]] || { log "FAIL sections/SHA256SUMS sha differs after upload"; exit 1; }
    cp "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.old"
    log "PUT sections/SHA256SUMS $(wc -l <"$WORK/SHA256SUMS") lines"
  fi
  if ! cmp -s "$WORK/MANIFEST.txt" "$WORK/MANIFEST.txt.old"; then
    sed -i "1s|updated [^)]*)|updated $(date -u '+%F %H:%M') UTC)|" "$WORK/MANIFEST.txt"
    "${RC[@]}" copyto "$WORK/MANIFEST.txt" "$B/MANIFEST.txt"
    [[ $(rsha "$B/MANIFEST.txt") == $(lsha "$WORK/MANIFEST.txt") ]] || { log "FAIL MANIFEST.txt sha differs after upload"; exit 1; }
    cp "$WORK/MANIFEST.txt" "$WORK/MANIFEST.txt.old"
    log "PUT MANIFEST.txt $(wc -l <"$WORK/MANIFEST.txt") lines"
  fi
}

# put: upload a local file, check the full-download sha256, print the sha
put() {
  local f=$1 key=$2 s r t0=$SECONDS
  s=$(lsha "$f")
  "${RC[@]}" copyto "$f" "$key"
  r=$(rsha "$key")
  if [[ $r != "$s" ]]; then
    log "FAIL $key sha256 $r, local $s: object deleted"
    "${RC[@]}" deletefile "$key" || true
    return 1
  fi
  log "PUT $key $(stat -c %s "$f") B sha256 $s $((SECONDS - t0)) s"
  echo "$s"
}

# ---- 1. sealed sections ----
open=$(cd "$DB" && ls | grep -E '^log-[0-9]{20}\.wal$' | sort | tail -1)
[[ -n $open ]] || { log "FAIL no open log in $DB"; exit 1; }
declare -A path
for d in "$AR" "$DB"; do # db last: a section in both dirs is read from the db dir
  [[ -d $d ]] || continue
  for w in "$d"/log-*.wal; do
    n=${w##*/}
    [[ $n =~ $SECNAME && $n != "$open" && -e ${w%.wal}.idx ]] || continue
    path[$n]=$w
  done
done
mapfile -t names < <(printf '%s\n' "${!path[@]}" "$open" | sort)
declare -A last # last block of each section: the next section's first - 1
for ((i = 0; i + 1 < ${#names[@]}; i++)); do
  b=${names[i + 1]#log-}
  last[${names[i]}]=$(($(num "${b%.wal}") - 1))
done
up=0
for n in $(printf '%s\n' "${!path[@]}" | sort); do
  w=${path[$n]}
  first=$(num "${n:4:20}")
  for f in "${w%.wal}.idx" "$w"; do
    k=${f##*/}
    grep -q "  $k\$" "$WORK/SHA256SUMS" && continue
    s=$(put "$f" "$SEC/$k") || exit 1
    echo "$s  $k" >>"$WORK/SHA256SUMS"
    echo "$NET/history/sections/$k $(stat -c %s "$f") $s $(today) sealed log section (v2 records + .idx) blocks $first..${last[$n]}; use as --archive-dir" >>"$WORK/MANIFEST.txt"
    up=$((up + 1))
  done
done
log "SECTIONS ${#path[@]} sealed local, $up files uploaded, open log $open"
publish

# ---- 2. base ----
mstate() { stat -c '%s %i %Y' "$DB/MANIFEST"; od -An -tx1 "$DB/MANIFEST" | tr -d ' \n'; }
m0=$(mstate)
if [[ ${m0%% *} != 12 ]]; then
  log "SKIP base: a fold is in progress (MANIFEST ${m0%% *} B)"
else
  H=$(od -An -t u8 -N8 "$DB/MANIFEST" | tr -d ' ')
  BD=$B/$NET/base-$H
  base=$DB/base-$(printf %020d "$H").bin
  top=$DB/top-$(printf %020d "$H").bin
  bt=$DB/basetime-$(printf %020d "$H")
  if "${RC[@]}" lsf "$BD/DONE" | grep -q DONE; then
    log "BASE $H complete in the bucket"
  elif behind; then
    log "SKIP base $H: node lastAcceptedAgeSeconds $(age) over $MAX_AGE"
  else
    discard() {
      log "DISCARD base $H upload: $1; $BD deleted, the next run retries"
      "${RC[@]}" purge "$BD" 2>/dev/null || true
      exit 0
    }
    b0=$(stat -c '%s %i %Y' "$base")
    log "BASE $H upload start: $(stat -c %s "$base") B, node age $(age) s"
    sm=$(put "$DB/MANIFEST" "$BD/MANIFEST") || exit 1
    st=$(put "$top" "$BD/${top##*/}") || exit 1
    sbt=
    if [[ -e $bt ]]; then sbt=$(put "$bt" "$BD/${bt##*/}") || exit 1; fi
    # a fresh node seeds its gas clock from the gas of the blocks just below H (node-gas.txt
    # in the db dir, written by the node): without it, start stops with "cannot seed the gas clock"
    awk -v h="$H" '$1 > h - 1024 && $1 <= h' "$DB/node-gas.txt" >"$WORK/node-gas.txt"
    [[ $(tail -1 "$WORK/node-gas.txt" | cut -d' ' -f1) == "$H" ]] || discard "node-gas.txt has no line for $H"
    sg=$(put "$WORK/node-gas.txt" "$BD/node-gas.txt") || exit 1
    # the base: one O_DIRECT read feeds the upload and the local sha256. rcat buffers chunk x
    # concurrency in RAM: 16M x 32 = 512 MB, under the unit's MemoryMax (64M x 16 hit it and
    # crawled); R2 is slow per stream, so many streams. 16M parts allow 160 GB.
    t0=$SECONDS
    rm -f "$WORK/base.sha"
    set -m
    (dd if="$base" iflag=direct bs=16M status=none | tee >(sha256sum | cut -c1-64 >"$WORK/base.sha") |
      "${RC[@]}" rcat --s3-chunk-size 16M --s3-upload-concurrency 32 "$BD/${base##*/}") &
    job=$!
    set +m
    why=
    while kill -0 "$job" 2>/dev/null; do
      sleep 10
      if behind; then why="node lastAcceptedAgeSeconds $(age) over $MAX_AGE"; fi
      if [[ $(mstate) != "$m0" ]]; then why="MANIFEST changed (fold started or committed)"; fi
      if [[ -n $why ]]; then
        kill -- -"$job" 2>/dev/null || true
        wait "$job" || true
        discard "$why"
      fi
    done
    wait "$job" || discard "upload pipeline failed"
    for _ in 1 2 3 4 5 6; do [[ -s $WORK/base.sha ]] && break; sleep 1; done
    sb=$(cat "$WORK/base.sha")
    [[ ${#sb} == 64 ]] || discard "no local sha256 of the base"
    dt=$((SECONDS - t0))
    [[ $(mstate) == "$m0" && $(stat -c '%s %i %Y' "$base") == "$b0" ]] || discard "MANIFEST or base changed during the upload"
    log "PUT $BD/${base##*/} ${b0%% *} B sha256 $sb $dt s = $((${b0%% *} / 1000000 / (dt > 0 ? dt : 1))) MB/s"
    t0=$SECONDS
    r=$(rsha "$BD/${base##*/}")
    [[ $r == "$sb" ]] || discard "base sha256 by download $r differs from $sb"
    log "CHECK $BD/${base##*/} full download sha256 equal ($((SECONDS - t0)) s)"
    printf '%s  %s\n' "$sm" MANIFEST "$st" "${top##*/}" "$sb" "${base##*/}" "$sg" node-gas.txt >"$WORK/base.sums"
    [[ -z $sbt ]] || printf '%s  %s\n' "$sbt" "${bt##*/}" >>"$WORK/base.sums"
    ss=$(put "$WORK/base.sums" "$BD/SHA256SUMS") || exit 1
    echo "base $H complete $(date -u '+%F %T UTC'); SHA256SUMS sha256 $ss" >"$WORK/base.done"
    sd=$(put "$WORK/base.done" "$BD/DONE") || exit 1
    what="$NET store base at block $H (DONE = complete); download every file but DONE into an empty --db dir"
    {
      echo "$NET/base-$H/DONE $(stat -c %s "$WORK/base.done") $sd $(today) $what"
      echo "$NET/base-$H/MANIFEST 12 $sm $(today) $what"
      echo "$NET/base-$H/SHA256SUMS $(stat -c %s "$WORK/base.sums") $ss $(today) $what"
      echo "$NET/base-$H/${base##*/} ${b0%% *} $sb $(today) $what"
      echo "$NET/base-$H/${top##*/} $(stat -c %s "$top") $st $(today) $what"
      echo "$NET/base-$H/node-gas.txt $(stat -c %s "$WORK/node-gas.txt") $sg $(today) $what"
      [[ -z $sbt ]] || echo "$NET/base-$H/${bt##*/} $(stat -c %s "$bt") $sbt $(today) $what"
    } >>"$WORK/MANIFEST.txt"
    log "BASE $H complete"
    publish
  fi
fi

# ---- 3. keep the newest KEEP_BASES complete bases ----
mapfile -t dirs < <("${RC[@]}" lsf --dirs-only "$B/$NET/" | grep -E '^base-[0-9]+/$' | tr -d / | sort -t- -k2 -n)
done_=()
for d in "${dirs[@]}"; do "${RC[@]}" lsf "$B/$NET/$d/DONE" | grep -q DONE && done_+=("$d"); done
nd=${#done_[@]}
newest=${done_[@]: -1}
keep=" ${done_[*]:$((nd > KEEP_BASES ? nd - KEEP_BASES : 0))} "
for d in "${dirs[@]}"; do
  [[ $keep == *" $d "* ]] && continue
  # a partial dir above the newest complete base may be a run that will resume: kept
  [[ -n $newest && $(num "${d#base-}") -lt $(num "${newest#base-}") ]] || continue
  # purge logs a harmless GetBucketVersioning 403 with an object-only token
  "${RC[@]}" purge "$B/$NET/${d:?}" 2>/dev/null
  sed -i "\|^$NET/$d/|d" "$WORK/MANIFEST.txt"
  log "DELETED bucket $NET/$d"
done
publish
log "DONE run"
