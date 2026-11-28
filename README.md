# Security Log Investigator

COMP H2702 · Scripting for Cybersecurity · Scenario A

A firewall records which connections it allows or blocks. An authentication log records sign-ins and account locks. This Python tool reads both logs and groups events by source IP so an analyst can see which activity deserves a closer look. It runs offline on the synthetic dataset supplied for the module.

## Run on Windows

Clone or download the repository. If you downloaded a ZIP, extract it. Open the folder containing `investigator.py` in VS Code and open a PowerShell terminal there.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe investigator.py
```

The first command creates a Python 3.14 environment for the project. The second runs the investigation using that environment. The script uses only the standard library. If you usually start Python with `python`, use `python -m venv .venv` for the first command. On Linux or macOS, use `python3 -m venv .venv` and `.venv/bin/python investigator.py`.

The code supports Python 3.10 or newer. It has been run on Windows with Python 3.14 and on Linux with Python 3.12.14.

## Inputs

| File | What it contains |
| --- | --- |
| `data/firewall.log` | Firewall actions, source and destination addresses, protocols, destination ports and byte counts |
| `data/authentication.log` | Sign-ins, failures, account locks and logouts with the source IP, username and host |
| `data/suspicious_ips.txt` | The teaching watchlist to compare with the sources in both logs |
| `settings.json` | Thresholds for blocked events, failed logins and distinct blocked ports |

The original dataset description is in [data/DATASET_README.txt](data/DATASET_README.txt). Run `investigator.py --help` through the environment's Python interpreter to see options for other input, settings and output paths.

## Read the results

A normal run prints a summary and writes four files in `output/`.

| File | What to look for |
| --- | --- |
| `investigation.txt` | Summary counts, top sources and ranked findings |
| `investigation.json` | Full rankings, per-source evidence and input quality counts |
| `findings.csv` | One row for each source selected for review |
| `rejected_lines.csv` | Original file, line number, text and reason for each rejected record |

With the supplied data you should see **892 valid firewall events** (522 allowed and 370 blocked) and **514 valid authentication events**. The script records 12 malformed lines separately and counts one blank line in each log. There are 3 high, 4 medium and 2 low findings. The [examples folder](examples/) contains output from a reference run.

For example, `198.51.100.23` appears in 46 failed login records and five account-lock records. All five locks involve `admin` on `vpn01`. An analyst could check the times and whether a scheduled job was using an old password. The counts alone cannot establish who made the attempts.

## How priorities work

The default thresholds in `settings.json` are 20 blocked events, 10 failed logins and 5 distinct blocked destination ports. Each threshold includes the boundary value and applies to one source IP over the full dataset.

| Priority | When it applies |
| --- | --- |
| High | Failed logins reach their threshold, and either blocked events also reach theirs or the source has an account-lock event |
| Medium | Any threshold is reached or an account lock occurs, and the source falls below the high rule |
| Low | A watchlisted source appears in a valid event and falls below both higher rules |

One IP address can represent several people. A failure and a success from the same address may involve different accounts or hosts. Reviewing their timestamps and usernames helps interpret the finding.

## Run the checks

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

All 20 tests should pass. To see how the script handles a missing input folder, run the following command with a folder name that does not exist.

```powershell
.\.venv\Scripts\python.exe investigator.py --data-dir folder_that_does_not_exist
```

The program reports the missing file and exits with code 1. A malformed line inside a readable log has a different outcome. The script records that line and continues analysing the remaining events.

## Walk through the code

Start with `main()` in [investigator.py](investigator.py) to see the order of operations. Follow `load_log()` for an example of reading and validating input, then `build_findings()` to see how Python applies the priority rules.

- [Workflow diagram](docs/workflow.png)
- [Step-by-step walkthrough](docs/STEP_BY_STEP.md)
- [Module techniques and requirements](docs/REQUIREMENTS_MAPPING.md)
- [Demonstration plan](docs/VIDEO_PLAN.md)
