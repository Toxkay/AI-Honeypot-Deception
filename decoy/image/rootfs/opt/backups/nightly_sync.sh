#!/usr/bin/env bash
set -euo pipefail

# Nightly ERP mirror sync and S3 archive script for alex-app01.corp.vessara.com
# Maintainer: yadel (IT / DevOps)

SOURCE_HOST="alex-db01.corp.vessara.com"
BACKUP_HOST="alex-bak01.corp.vessara.com"
DATA_DIR="/opt/portal/data"
BACKUP_DIR="/opt/backups"
S3_BUCKET="vessara-backups-alex"
S3_PREFIX="nightly/alex-app01/"
AWS_REGION="eu-central-1"
LOG_FILE="${BACKUP_DIR}/nightly_sync.log"
DRY_RUN="${1:-}"

timestamp() {
    date -u +"%Y-%m-%dT%H:%M:%SZ"
}

log() {
    printf "%s [nightly_sync] %s\n" "$(timestamp)" "$1" | tee -a "${LOG_FILE}"
}

if [[ "${DRY_RUN}" == "--dry-run" ]]; then
    log "Dry run requested: source=${SOURCE_HOST} target=${DATA_DIR} s3=s3://${S3_BUCKET}/${S3_PREFIX} (${AWS_REGION})"
    exit 0
fi

log "Starting mirror pull from ${SOURCE_HOST}"
rsync -az "deploy@${SOURCE_HOST}:/var/exports/portal_snapshot.db" "${BACKUP_DIR}/portal_snapshot.db.incoming"
sha256sum "${BACKUP_DIR}/portal_snapshot.db.incoming" >> "${LOG_FILE}"

install -o root -g portal -m 0440 "${BACKUP_DIR}/portal_snapshot.db.incoming" "${DATA_DIR}/portal.db"
rm -f "${BACKUP_DIR}/portal_snapshot.db.incoming"

SYNC_TS="$(timestamp)"
printf '{"last_sync_at": "%s", "source_host": "%s", "status": "ok"}\n' "${SYNC_TS}" "${SOURCE_HOST}" > "${DATA_DIR}/sync_status.json"
chmod 0644 "${DATA_DIR}/sync_status.json"

log "Uploading nightly archive to s3://${S3_BUCKET}/${S3_PREFIX} (${AWS_REGION}) and ${BACKUP_HOST}"
aws s3 cp "${DATA_DIR}/sync_status.json" "s3://${S3_BUCKET}/${S3_PREFIX}sync_status.json" --region "${AWS_REGION}"
rsync -az "${BACKUP_DIR}/" "backup@${BACKUP_HOST}:/srv/archive/alex-app01/"

systemctl is-active --quiet portal
log "Mirror sync completed cleanly at ${SYNC_TS}"
