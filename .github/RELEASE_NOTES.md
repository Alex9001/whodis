<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.5.7

The Windows GUI uninstaller now removes only files listed in the installation
package and prunes empty application directories. Unrelated files in the same
directory, including a separately installed Whodis CLI, survive uninstall.

If you use v2.5.6, run the v2.5.7 setup directly over the existing installation.
It replaces the old uninstaller in place. Running the v2.5.6 uninstaller first
can delete unrelated files in the installation directory (issue #18).

This release also hardens the Go engine, CLI, audit store, desktop GUI, and
packaging pipeline:

- Enforces `NetworkPolicy` on automatically discovered DNS servers, binds
  local DNSSEC validation to label boundaries and the original question, and
  fixes zone-transfer socket/goroutine cleanup, IXFR ordering, DoT SNI, DoQ
  stream cancellation, DNSCrypt certificate expiry checks, RDAP/RWhois/WHOIS
  validation, and OTX/webhook credential redirect guards.
- Adds atomic no-replace file publication, private temporary output modes,
  bounded regular-file snapshot/policy reads, stricter DNS policy matching,
  improved `check --against` scope compatibility, and JSON-RPC ID/concurrency
  limits with CSV/TSV formula neutralization.
- Fixes Qt desktop context-menu/dialog lifetime hazards, bundles the private
  helper in local macOS CMake installs, hardens engine binary discovery and
  stalled-helper timeouts, fixes batch retry/failure/detail state, and renders
  stack details strictly as plain text.
- Adds isolated Windows installer/uninstaller regression tests for fresh
  installs and v2.5.6 upgrades, tightens installer checksum checks, validates
  Linux AppImage `$ORIGIN` paths, and improves license collection and SBOM
  bundling.
