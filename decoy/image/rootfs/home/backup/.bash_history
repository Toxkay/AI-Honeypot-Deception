ls -lh /opt/backups
tail -n 20 /opt/backups/nightly_sync.log
sha256sum /opt/backups/manifest-2026-12-02.txt
rsync -av --dry-run /opt/backups/ backup@alex-bak01.corp.vessara.com:/srv/archive/alex-app01/
df -h /opt/backups
