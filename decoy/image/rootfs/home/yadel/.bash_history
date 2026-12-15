systemctl status portal
cat /opt/backups/nightly_sync.sh
aws s3 ls s3://vessara-backups-alex/nightly/alex-app01/ --region eu-central-1
cat /home/yadel/vsp-2026-01-notes.txt
ssh alex-db01.corp.vessara.com
journalctl -u portal --since yesterday --no-pager
