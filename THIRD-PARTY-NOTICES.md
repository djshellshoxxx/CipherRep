# Third-party notices

Dependencies used by repository tooling. Each is pinned in the file that uses it.

## Python tooling: `tools/requirements.txt` (used by `tools/validate_schemas.py`)

Provenance: PyPI wheels/sdists, installed into a venv outside the repository with
`pip install -r tools/requirements.txt`. Versions are exact pins. The license is
read from each package's installed metadata (`License-Expression`).

| package | pinned version | license | upstream |
|---|---|---|---|
| jsonschema | 4.26.0 | MIT | https://github.com/python-jsonschema/jsonschema |
| attrs | 26.1.0 | MIT | https://github.com/python-attrs/attrs |
| jsonschema-specifications | 2025.9.1 | MIT | https://github.com/python-jsonschema/jsonschema-specifications |
| referencing | 0.37.0 | MIT | https://github.com/python-jsonschema/referencing |
| rpds-py | 2026.9.1 | MIT | https://github.com/crate-py/rpds |

No code is copied from these packages into the repository. The repository uses
them only through their public API (`Draft202012Validator.check_schema`,
`iter_errors`).
