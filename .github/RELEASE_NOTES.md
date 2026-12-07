<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.5.6

Whodis now checks DNSSEC signature inception and expiration when validating
answers, DNSKEY sets, and delegation records. It skips signatures outside
their validity window and can still accept a current, valid signature.

This release also updates the Go toolchain and networking dependencies used
to build the packages.
