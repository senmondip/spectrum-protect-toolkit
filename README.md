# spectrum-protect-toolkit

Administrative reporting scripts for IBM Spectrum Protect (TSM) servers.

The scripts wrap `dsmadmc` queries and turn the raw output into readable audit reports covering schedule associations, storage pool utilisation, and node activity messages. Each script connects to a Spectrum Protect server using an administrative ID with query authority and writes plain text or CSV to stdout.

## Scripts

| Script | Purpose |
| --- | --- |
| `tsm-schedule-audit` | Lists nodes that have no schedule association, and schedules with no nodes attached. |
| `tsm-storage-pool-report` | Reports storage pool utilisation against migration thresholds and identifies volumes that are reclamation candidates. |
| `tsm-node-activity` | Summarises ANR activity log messages by severity for each node over a given time window. |

## Requirements

- IBM Spectrum Protect (TSM) server 8.1 or later
- Spectrum Protect administrative client (`dsmadmc`) installed and configured on the host running the scripts
- An administrative ID with at least analyst or operator authority
- Bash 4.2 or later
- `awk`, `sed`, and `column` from coreutils/util-linux

## Usage

Set the administrative credentials in the environment, then run a script:

```sh
export TSM_SERVER=SPSERVER1
export TSM_ID=reportadmin
export TSM_PASSWORD=...

./tsm-schedule-audit
./tsm-storage-pool-report --domain PROD
./tsm-node-activity --days 7 --severity E,W
```

Common options:

| Option | Applies to | Description |
| --- | --- | --- |
| `--server NAME` | all | Server stanza from `dsm.opt`, overriding `TSM_SERVER`. |
| `--domain NAME` | schedule-audit, node-activity | Restrict output to a single policy domain. |
| `--days N` | node-activity | Activity log window in days. Default 1. |
| `--severity LIST` | node-activity | Comma-separated ANR severity codes to include. |
| `--csv` | all | Emit CSV instead of the aligned text report. |

Passing `--help` to any script prints its full option list. All scripts exit non-zero if `dsmadmc` returns an error, so they can be scheduled from cron and monitored on exit status.

The scripts are generalised from production data-protection work and contain no customer data or site specifics.
