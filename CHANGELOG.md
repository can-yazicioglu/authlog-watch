# Changelog

## Unreleased

- Read authentication lines from `sshd-session` and `sshd-auth`, the processes that OpenSSH 9.8 and 10.0 split the server into. On OpenSSH 9.8 and later, where authentication messages come from `sshd-session`, the tool previously found no events.
- Parse IPv6 source addresses. Addresses are validated and reported in canonical form, so different spellings of the same address group as one source, and an IPv4-mapped address is reported as plain IPv4. In JSON output, `source_ip` can now hold an IPv6 address, including a zone index such as `fe80::1%eth0`. A line whose address is not valid now counts as unparsed.
- Widen the text report's address column when a finding has a long IPv6 address. Reports with only IPv4 addresses look the same as before.
