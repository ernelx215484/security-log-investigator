# Brief and module mapping

This table links the requirements for Scenario A to the code and the output you can inspect.

## Common requirements

| Requirement | Implementation | How to demonstrate |
| --- | --- | --- |
| Input | `load_log`, `load_watchlist`, `load_settings` read supplied files/settings | Show `data` and the normal run |
| Lists and dictionaries | Event lists, field dictionaries, frequency dictionaries and correlated source dictionaries | Explain `count_values` and `correlate_sources` |
| Decisions | `if/elif/else` in validation and priority assignment | Explain one HIGH rule and one rejected line |
| Repetition | Loops over log lines, events, source dictionaries and CSV rows | Walk through the counting loop |
| At least three meaningful functions | Separate parsing, loading, analysis, correlation and reporting functions | Explain responsibilities without pasting the whole file |
| File handling | Input reading and TXT/CSV/JSON writing | Open saved files |
| Error handling | Per-line `ValueError`; run-level I/O, decoding and settings failures | Missing-folder command and rejected lines |
| Structured output | Labelled console, full JSON and evidence CSV | Show output with captions |
| Security relevance | Ranked findings, reasons, observations and limitations | Explain two observations and false positives |
| Documentation | Docstrings, targeted comments, README and learning guide | Follow README from a clean copy |

## Scenario A

| Required outcome | Implementation or evidence |
| --- | --- |
| Parse both supplied logs | `parse_line` plus two `load_log` calls; no hard-coded dataset results in main program |
| Continue past malformed records | 12 rejected lines recorded, 1,406 valid events retained |
| Firewall totals and unique sources | 892 valid, 522 allowed, 370 blocked, 202 source IPs |
| Top blocked sources and ports | Ranked blocked sources; all-event and blocked-only port tables |
| Login success, failure and locks | 313 successes, 163 failures, 5 locks, plus 33 logouts |
| Most frequent failed sources/usernames | Ranked frequency lists in console/TXT and complete lists in JSON |
| Separate parsing, analysis and reports | Dedicated functions; `main` coordinates them |
| Saved summary and readable console | Four output files and shared TXT/console formatting |
| At least two security observations | SSH-associated repeated blocks, login failures/locks, and multi-port probing discussed |
| Relevant extensions | Source correlation, supplied watchlist, configurable priorities, data-quality audit and tests |

## Connections to verified module material

| Module material | Application |
| --- | --- |
| Earlier virtual-environment setup | Reproducible environment instructions; no third-party packages needed |
| Week 4 text reading and regex | Line-by-line log parsing and field extraction, with stronger validation |
| Week 4 counting and dictionaries | Reusable frequency counts by IP, user and port |
| Week 4 unique IPs | Duplicate prevention for lists of IPs, users and port numbers |
| Week 4 CSV | Structured CSV export using `DictWriter`; tests reopen CSV with `DictReader` |
| Week 4 JSON | `json.load` for settings, nested dictionaries and `json.dump` for full output |
| Week 5 evidence interpretation | Distinguish what an observation shows from what it does not prove |
| Week 5 error handling | Clear handling of failure conditions rather than assuming every operation succeeds |
| Week 6 reusable wrapper principle | Keep detailed operations behind functions with clear inputs and returned results |
| Week 6 JSON and selected fields | Return useful structured information rather than unfiltered raw input |

The project uses the supplied logs offline. The networking and API labs informed error handling and the way records are passed between functions.
