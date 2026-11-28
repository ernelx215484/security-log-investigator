# Learn the Security Log Investigator

Work through one stage at a time. Run this working baseline, then study and modify it. Keep the supplied data unchanged and understand each function before explaining its choices.

## 1 Set up the project on Windows

**What to do:** Clone or download the repository. If you downloaded a ZIP, extract it first. In VS Code choose File > Open Folder and select the folder that contains `investigator.py`. Choose Terminal > New Terminal to open PowerShell in that folder.

```powershell
py --version
py -m venv .venv
.\.venv\Scripts\python.exe investigator.py
```

**Why:** Python runs the `.py` file. The virtual environment follows your earlier environment work. Calling its interpreter directly avoids PowerShell activation restrictions. No extra packages are needed.

**Expected:** A summary appears and four files are written in `output`. If `py` is not recognised, try `python --version` and `python -m venv .venv`. If neither works, install Python 3 and reopen VS Code. Extract the ZIP before running commands.

**Check your understanding:** What is the difference between `data`, `output` and `.venv`? Input, generated results and the Python environment.

## 2 Understand one input record

Open `data/firewall.log` and find the first line:

```text
2026-10-12 08:00:00 BLOCKED src=203.0.113.55 dst=10.0.0.12 proto=TCP port=22 bytes=0
```

| Field | Meaning |
| --- | --- |
| Date and time | When the event was recorded; the file provides no timezone |
| BLOCKED | Firewall action for this event |
| src | Source address recorded in the log |
| dst | Destination address recorded in the log |
| proto | Recorded transport protocol |
| port | Destination port number |
| bytes | Recorded byte count |

**Why:** A parser is only correct if it understands the format. The addresses are synthetic documentation addresses, not targets to contact. Port 22 is commonly associated with SSH, but this log does not verify the application.

Open `authentication.log`. Here `LOGIN_FAILED`, `user`, `src`, `host` and `method` describe an authentication event. `LOGOUT` is valid and is counted separately. `UNKNOWN` is unsupported and is retained in the rejected-record report.

**Expected:** You can explain the difference between a blocked network connection and a failed login. They are different observations; matching IPs alone do not prove one caused the other.

## 3 Follow the program entry point

**What to read:** The bottom of `investigator.py`, then `main()`.

```python
if __name__ == "__main__":
    raise SystemExit(main())
```

**Why:** Direct execution runs `main()`, which coordinates the work. Tests can import the functions without running the whole investigation. Return 0 means completion; return 1 means failure.

`argparse` reads optional paths. `Path(__file__).resolve().parent` finds the script folder, so default input paths work even if the terminal started elsewhere.

**Expected:** `--help` lists `--data-dir`, `--output-dir` and `--settings`.

## 4 Read logs safely

**What to read:** `load_log()`.

`with open(..., encoding="utf-8")` opens and automatically closes the file. `enumerate(file, start=1)` reads numbered lines. `strip()` removes surrounding whitespace.

- Blank line: increase the blank count and `continue`.
- Valid line: append the dictionary from `parse_line()` to the events list.
- Invalid line: catch `ValueError` and store the filename, line number, reason and original text.

**Why:** One damaged record should not discard hundreds of useful records. Line numbers let an analyst locate the problem again. This develops Week 4's line-by-line log reading into a more reliable workflow.

**Expected:** Firewall quality is 892 valid, 7 rejected and 1 blank. Authentication quality is 514 valid, 5 rejected and 1 blank. The valid, rejected and blank counts account for every line of each log.

**Important distinction:** Missing files are different from bad lines. A missing required file stops the run clearly; a bad individual record is recorded and skipped.

## 5 Turn text into validated dictionaries

**What to read:** `parse_line()`.

The first regular expression separates timestamp, event type and remaining fields. `re.fullmatch()` requires the whole supplied text to fit the expected pattern. Each `key=value` token is checked and placed in a dictionary.

Validation then checks:

1. The timestamp describes a real date and time using `datetime.strptime()`.
2. The event type belongs to the supported types for this log.
3. The fields are exactly those documented for this log, without duplicates or empty values.
4. Source and destination addresses are valid IPv4 values using `IPv4Address`.
5. Firewall protocol is TCP or UDP; port and bytes are whole numbers; port is 1 to 65535.

**Why:** Regex can extract `999.0.0.1` even though it is not a valid IPv4 address. Extracting text and validating its meaning are different jobs. `int()` converts port text so numeric comparisons and sorting work properly.

**Expected:** The first line becomes a dictionary containing `event: BLOCKED`, `src: 203.0.113.55`, `port: 22` and the other fields. Port and bytes are integers, not strings.

**Check:** Find firewall line 754 in `rejected_lines.csv`. It contains `port=notaport`, so including it in numeric port analysis would be incorrect.

## 6 Count and rank activity

**What to read:** `count_values()`, `rank_counts()`, `analyse_firewall()` and `analyse_authentication()`.

The counting pattern comes from Week 4:

```python
counts = {}
for event in events:
    value = event[field]
    if value not in counts:
        counts[value] = 0
    counts[value] += 1
```

**Why:** A dictionary connects each IP or username to its running count. The same function works for several fields because `field` is a parameter.

Lists hold events and filtered events. For example, the blocked list keeps only records whose event is `BLOCKED`. `len()` gives the total. `rank_counts()` sorts largest counts first. Its `lambda` is a short function that produces the sorting key: negative count first, original value second. The second part makes equal counts reproducible.

**Expected:** Firewall totals are 522 allowed and 370 blocked, from 202 unique source addresses. The top blocked source is `203.0.113.55` with 78. The top failed-login source is `198.51.100.23` with 46. Admin has 52 failed-login events across sources.

## 7 Correlate evidence and check the watchlist

**What to read:** `load_watchlist()` and `correlate_sources()`.

The watchlist loader validates IPs, skips blank/comment lines and prevents duplicates. The correlation function creates one dictionary entry per source IP and updates its firewall counts, authentication counts, blocked ports, targeted usernames and first/last timestamps.

**Why:** Separate summaries may hide that one source appears in both logs. Lists of distinct blocked ports help distinguish repeated attempts at one port from broader multi-port activity. The watchlist adds context but is not live reputation evidence.

**Expected:** Seven of the eight watchlist addresses appear in the valid logs. `192.0.2.44` is absent. `203.0.113.90` has 20 blocked events across 20 distinct ports. Repeated events on one port count as one distinct port.

**Limit:** The program groups by source IP over the full period. It does not map firewall destination IPs to authentication hostnames or establish event sequences. Shared IPs can represent several users or devices.

## 8 Understand the priority rules

**What to read:** `settings.json` and `build_findings()`.

The thresholds are 20 blocked events, 10 failed logins and 5 distinct blocked destination ports. `load_settings()` uses `json.load()` and checks that all three values are positive whole numbers within the documented range.

HIGH requires repeated failed logins plus repeated blocks or at least one account lock. MEDIUM requires any one count threshold or account-lock evidence when HIGH is not met. LOW is an observed watchlist match with no stronger rule.

**Why:** Rules should be understandable and configurable. These thresholds help prioritise this teaching dataset; they have not been calibrated against a production baseline. They apply to the whole period, not per minute.

**Expected:** 9 findings: 3 HIGH, 4 MEDIUM and 2 LOW. `198.51.100.23` ranks first because it has 46 failed logins and five lock events. Two internal sources also reach the distinct-port rule, illustrating why an alert needs investigation.

**Learning experiment:** Copy `settings.json` to `settings_demo.json`, change only `failed_login_threshold` to 50, and run with `--settings settings_demo.json --output-dir threshold_demo`. Predict which HIGH findings disappear before running. Keep the baseline settings unchanged and explain that changing a priority does not change the underlying event counts.

## 9 Read the saved reports

**What to read:** `generate_report()`, `format_summary()` and `save_reports()`.

- TXT and console use the same formatter. Frequency tables show five rows each.
- JSON keeps complete frequency lists, quality information and findings.
- `csv.DictWriter` writes a header and one row per source finding.
- A second CSV records rejected lines for review.

**Why:** An analyst needs a readable summary, while another script may need structured data. Writing CSV builds on Week 4's CSV-reading concepts; reading settings and writing JSON extend its structured-data work.

**Expected:** Four output files. Nine data rows appear in findings CSV, and twelve data rows in rejected-lines CSV, plus their headers.

**Check:** Open the JSON file and locate `authentication`, `event_counts` and `LOGIN_FAILED`. The value should be 163. This is reading nested dictionaries, as in your structured-data and API exercises.

## 10 Test error handling

Run:

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe investigator.py --data-dir folder_that_does_not_exist
```

**Why:** A successful normal run alone does not show reliability. Tests include hand-calculated small datasets, invalid fields, rule boundaries and realistic file failures. The missing-folder command is a simple demonstration without changing the originals.

**Expected:** `Ran 20 tests` followed by `OK`. The missing-folder command prints `ERROR:` with a path problem and no traceback. Run the normal command again to return to the successful baseline.

All 20 tests passed with Python 3.14 on Windows and 3.12.14 on Linux. The permission test simulates an unreadable input with `PermissionError`.

## 11 Explain the security findings

Use observation, interpretation and next check:

| Observation | Cautious interpretation | Next analyst check |
| --- | --- | --- |
| 78 blocks to port 22 and 20 admin failures from 203.0.113.55 | Consistent with repeated attempts at an SSH-associated port and account guessing | Review destination hosts, service identity and matching account timestamps |
| 46 failures across four usernames and five locks from 198.51.100.23 | Possible guessing or a broken automated process; locks may affect availability | Check admin on vpn01 and whether this source is expected |
| 20 blocked ports from 203.0.113.90 | Consistent with probing across services | Examine timing, destination distribution and approved testing records |
| 17 failures and one success from 203.0.113.77 | Worth investigating; not evidence by itself of a successful guessing sequence | Compare account, host and timestamps in the raw records |

Do not call every blocked source an attacker. Do not say a port proves the service. Do not describe a watchlist match as an external reputation verdict. Slow attacks below the thresholds can be missed; normal activity across a long period can trigger false positives.

## Questions you should be able to answer

- Why use a dictionary for counts and a list for events?
- What does `continue` do when a blank line is found?
- Why do we validate an address after using regex?
- Why are missing files handled differently from individual bad records?
- What do your HIGH rules actually mean, and why might they be wrong?
- Why does a success from the same IP not prove compromise?
- Why are CSV and JSON both useful?
- What changes when a threshold changes, and what stays the same?
- Which limitations would you improve next? A time window, stronger session/host correlation and baseline tuning are reasonable answers.
