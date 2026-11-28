# Approximately five minute demonstration

Practise with your own words. This is a timing guide, not a claim that a video has already been made.

| Time | Show | Explain |
| --- | --- | --- |
| 0:00-0:45 | Title and project folder | Scenario A; the problem is turning many firewall and authentication records into a useful investigation summary |
| 0:45-1:45 | Dataset README, one line from each log, settings and workflow diagram | Synthetic offline input; parsing and validation; counts; source correlation; priorities; saved reports |
| 1:45-3:30 | Run `investigator.py`; show quality totals, rankings and output files | 892 valid firewall records and 514 valid authentication records; malformed lines are recorded and skipped; show JSON/CSV evidence |
| 3:30-4:30 | Findings for 198.51.100.23 and 203.0.113.55 or 203.0.113.90 | Explain observed counts, priority rules and plausible alternative explanations; no proof of compromise |
| 4:30-5:00 | Missing-folder error command; return to normal command | Error handling avoids a traceback; a limitation is whole-period thresholds rather than a sliding time window |

## Commands to have ready

```powershell
.\.venv\Scripts\python.exe investigator.py
.\.venv\Scripts\python.exe investigator.py --data-dir folder_that_does_not_exist
.\.venv\Scripts\python.exe investigator.py
```

Have `output/rejected_lines.csv` and `output/findings.csv` open in VS Code so you can show them without spending time navigating. Increase the terminal font size so text is readable. Do not scroll through every source line or explain every test in five minutes.

## Explanation prompts

Opening: This project analyses the supplied firewall and authentication logs. Its purpose is to help an analyst decide what to inspect first, rather than manually reading every line.

Validation: Regex separates the fields, then date, address and numeric checks validate their meaning. Twelve invalid records are recorded with line numbers. Blank lines are counted separately.

Findings: One source has 46 failed logins and five account-lock events. Another has 78 blocked events to port 22 and 20 failed admin logins. These are useful investigation leads, but approved testing or broken automation could also explain some activity.

Limitation: The rules aggregate across the full period and correlate only by source IP. A future improvement would add time windows and account/host relationships. A success from the same source is not automatically a proven compromise.

Closing: The outputs are saved in readable text and structured CSV/JSON. The repository README explains how to reproduce the run.

## Link checks

Use the hosting and school sharing settings recommended in the brief. Confirm that the intended lecturer audience can open the video without asking you for permission, that it plays correctly, and that your voice and output are clear. Add the working link to the report cover and Section 7. Check both GitHub and video again in the exported PDF. An organisation-only video may require school authentication; that is different from a permission request.
