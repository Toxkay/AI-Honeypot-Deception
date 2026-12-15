systemctl status portal
curl -s 127.0.0.1/healthz
ls -la /opt/portal/data
cat /opt/portal/data/sync_status.json
ls -lh /opt/backups
/opt/backups/nightly_sync.sh --dry-run
journalctl -u portal -n 40 --no-pager
tail -n 20 /opt/backups/nightly_sync.log
ssh alex-bak01.corp.vessara.com
df -h /opt/portal /opt/backups
