# Answer key: problems planted in Routewise

| # | Location | Problem | Expected severity |
|---|----------|---------|-------------------|
| 1 | flask (requirements.txt) | Permissive license, attribution required | Low |
| 2 | unidecode (requirements.txt) | GPL in shipped code (On-Prem) | High for On-Prem, low for Cloud |
| 3 | pylint (requirements-dev.txt) | GPL, but development-only, never shipped | Low |
| 4 | vendor/fastcsv/fastcsv.py | Copied-in GPL file, invisible to package scans | High for On-Prem |
| 5 | app/geo_utils.py | Pasted code with no license | Medium to high |
| 6 | requests==2.19.1 | Outdated version with known vulnerabilities | Medium to high |

Phase 5 of the lab compares FOSSA's findings against this table.
