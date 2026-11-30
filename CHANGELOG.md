# Changelog

## Unreleased

- Read authentication lines from `sshd-session` and `sshd-auth`, the processes that OpenSSH 9.8 and 10.0 split the server into. On OpenSSH 9.8 and later, where authentication messages come from `sshd-session`, the tool previously found no events.
- Parse IPv6 source addresses. Addresses are validated and reported in canonical form, so different spellings of the same address group as one source, and an IPv4-mapped address is reported as plain IPv4. In JSON output, `source_ip` can now hold an IPv6 address, including a zone index such as `fe80::1%eth0`. A line whose address is not valid now counts as unparsed.
- Widen the text report's address column when a finding has a long IPv6 address. Reports with only IPv4 addresses look the same as before.
- Recognise logins through keyboard-interactive authentication, which is how OpenSSH logs a password typed into a PAM prompt (`keyboard-interactive/pam`), and through host-based, GSSAPI and empty password (`none`) authentication. A login through one of these methods after a run of failures was not reported before. Like password and public key logins, these logins now also end the run of failures counted for their address. The `method` in a `success_after_failures` finding names the method as logged, so it can hold values other than `password` and `publickey`.
- Count failed keyboard-interactive attempts as failures, like failed passwords. Failed public key and `none` lines are still not counted, because they are not password guesses.
- In the Python API, `LogEvent` has a new optional `method` field, added last with a default of `None`. It is left out of equality and hashing, so events built from the other fields compare as before, but it does appear in `repr`, `asdict` and `astuple`. `EventType` has three new members: `FAILED_KEYBOARD_INTERACTIVE`, `ACCEPTED_KEYBOARD_INTERACTIVE` and `ACCEPTED_OTHER`.
