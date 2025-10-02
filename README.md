# simple_ids

Intermediate Python IDS that tails a logfile and raises simple alerts:
- repeated failed login attempts (brute-force)
- many distinct ports accessed (basic port-scan)

## Files
- `simple_ids.py` — main script
- `rules_example.json` — configurable rules (windows, thresholds, keywords, whitelist)
- `sample_logs/sample_access.log` — small demo log (included)
- `simulate_logs.py` — optional (not included) simulation helper to append lines
- `.gitignore` — ignore large logs and artifacts

## Quick start
1. Install Python 3.7+.
2. From the project folder run:
```bash
python simple_ids.py sample_logs/sample_access.log --from-start
