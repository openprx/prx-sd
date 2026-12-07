# Scan screen. Every message is preceded by a comment that says where it
# appears and declares each variable as `$name (Number)` or `$name (Text)`.

## Signature database (contract A33, message M1 of P008 design 16.7)

# Scan screen, under the result: the data directory is not trusted for this
# user, so the scan used only the built-in rules and hashes.
scan-hash-db-not-used-untrusted-dir = This scan used only the built-in rules and hashes: the data directory is not trusted for this user, so its signatures were not used.

# Scan screen, under the result: the signature database failed the
# ownership check, so the scan used only the built-in hashes.
scan-hash-db-not-used-untrusted-db = This scan used only the built-in hashes: the signature database failed the ownership check.
