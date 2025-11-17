
# Tests

## Tamper tests
- Flipped any byte in data file and ensure vault unlocking fails.
- Tried a wrong master password and ensure unlock fails.
- Ensured logs never contain secrets.

## Input validation / sanitization
- Passed a path containing `\0` via `--vault`/`--log`; expect `invalid path`.
- Used excessively long data or log paths and expect `invalid path`.
- Attempted to add/update/get/delete with empty user or site and expect `site and user required`.
- Attempted to import malformed JSON and ensure parsing fails.

## Memory-handling checks
- Tried to get the list of entries and confirm that after output, the process does not keep the secret alive.
- Inspected `secure_string` object lifetime in debugger to ensure `wipe()` executes on destruction.

## Logging / auditing
- After running workflows, inspected the log file and verify structured JSON entries (`ts`, `event`, `outcome`) are present and no secrets or master passwords appear.
- Ensureed every initialization, unlock, add/update/delete/save failure emits a log entry.
