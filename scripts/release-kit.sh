#!/bin/sh
# Packages the Docker Compose install kit (deploy/compose) for one release.
#
#   scripts/release-kit.sh <version> <image-ref> <out-dir>
#
#   <version>    X.Y.Z, without the leading v (the git tag is vX.Y.Z)
#   <image-ref>  the image this kit runs, pinned by version AND digest: <name>:<version>@sha256:<64 hex>
#   <out-dir>    where suveren-as-compose-<version>.tar.gz and SHA256SUMS are written (created if missing)
#
# The archive holds exactly the files of deploy/compose as committed at HEAD (git archive: no untracked file, no
# .env, no secrets), under one top folder suveren-as-compose-<version>/, plus image.ref (one line: <image-ref>).
# install.sh offers image.ref as the default answer for the image, and .env.example names the same image.
# The archive is built with fixed owner, order and time (the commit time), so the same commit and image give the
# same bytes. Needs git, GNU tar, gzip and sha256sum (the Linux runner has them).
set -eu

[ $# -eq 3 ] || { echo "usage: $0 <version> <image-ref> <out-dir>" >&2; exit 2; }
VERSION=$1; IMAGE_REF=$2; OUT=$3

printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "version must be X.Y.Z, got: $VERSION" >&2; exit 1; }
printf '%s' "$IMAGE_REF" | grep -Eq "^[a-z0-9./_-]+:$(printf '%s' "$VERSION" | sed 's/\./\\./g')@sha256:[0-9a-f]{64}\$" \
  || { echo "image ref must be <name>:$VERSION@sha256:<digest>, got: $IMAGE_REF" >&2; exit 1; }
tar --version 2>/dev/null | grep -q 'GNU tar' || { echo "GNU tar is needed (for a reproducible archive)" >&2; exit 1; }

cd "$(git rev-parse --show-toplevel)"
NAME="suveren-as-compose-$VERSION"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

# Committed files only, with their committed modes (install.sh and backup/backup.sh stay executable).
git -c tar.umask=0022 archive --format=tar --prefix="$NAME/" HEAD:deploy/compose | tar -x -C "$WORK"
DIR="$WORK/$NAME"
[ -x "$DIR/install.sh" ] && [ -f "$DIR/compose.yaml" ] || { echo "deploy/compose at HEAD has no install.sh or compose.yaml" >&2; exit 1; }

printf '%s\n' "$IMAGE_REF" > "$DIR/image.ref"
chmod 0644 "$DIR/image.ref"
# .env.example names the released image instead of the placeholder (exactly one AS_IMAGE= line must be there).
[ "$(grep -c '^AS_IMAGE=' "$DIR/.env.example")" = 1 ] || { echo ".env.example must have exactly one AS_IMAGE= line" >&2; exit 1; }
sed -i "s|^AS_IMAGE=.*|AS_IMAGE=$IMAGE_REF|" "$DIR/.env.example"

MTIME="@$(git log -1 --format=%ct HEAD)"
ARCHIVE="$NAME.tar.gz"
tar --sort=name --mtime="$MTIME" --owner=0 --group=0 --numeric-owner --format=gnu \
    -C "$WORK" -cf - "$NAME" | gzip -9 -n > "$OUT/$ARCHIVE"
(cd "$OUT" && sha256sum "$ARCHIVE" > SHA256SUMS)

echo "kit: $OUT/$ARCHIVE"
tar -tzvf "$OUT/$ARCHIVE"
cat "$OUT/SHA256SUMS"
