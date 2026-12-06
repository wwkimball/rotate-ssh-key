# SSH Key Rotation Toolkit - Changelog

## v1.3.12 - 2026-12-06

### Fixed

- Type SSH key selection, transaction responses, and inventory results.

### Added

- Share Pyright and Pylance checks through `pyproject.toml`.

## v1.3.11 - 2026-12-06

### Fixed

- Resolve Pylint findings in the client, worker, and tests.

### Added

- Run Pylint in the local quality checks and pre-commit hook.

## v1.3.10 - 2026-12-06

### Added

- Add pip installation and a `rotate-ssh-key` command.
- Add lint, type, coverage, dependency, and package checks.

### Changed

- Move the launcher, worker, and integration test into a standalone repository.

## v1.3.9 - 2026-12-05

### Added

- Documented manual SSH key rotation, verification, and rollback on unsupported hosts.

### Fixed

- Corrected the Puppet revocation format, deployment order, and verification steps.

## v1.3.8 - 2026-12-02

### Added

- Recorded the separate DNS and NTP migration follow-up and Ubuntu SSH preflight.

### Fixed

- Recognize epoch-numbered legacy revocation files found on production.

## v1.3.7 - 2026-12-01

### Fixed

- Require verified new-key access and old-key rejection before committing.
- Restore transaction files and reload the prior configuration after failed reload or missing acknowledgment.
- Preserve host-key verification and report timeout, rejection, and recovery states.
- Validate Puppet revocation configuration and order its input before the daemon config.
- Align module fixtures with the requested removal of deprecated ServerKeyBits.

### Added

- Stream public keys over SSH and maintain per-user revocation sources.
- Report effective SSH settings and legacy artifacts in read-only inventory.
- Verify reload, disconnect rollback, legacy cleanup, reruns, and password recovery in Docker.
- Pass all 773 module unit examples under Puppet 5.5.22.

## v1.3.6 - 2026-12-01

### Added

- Documented SSH rotation and Puppet safety findings and current control flow.
- Reproduced discarded remote script input and false success with local mocks.
- Recorded host and workstation findings from the three latest live-run logs.
- Matched the captured agent fingerprint to the new key shown on all four hosts.
- Recorded recovery, rollback, and Docker test acceptance criteria.

### Fixed (Critical)

- RevokedKeys NOT being honored by sshd on any host
  - Root cause 1: revocation function not authenticating with new key after adding it
  - Root cause 2: SSH timeout too short (3 seconds), causing timeouts before sshd processed changes
  - Root cause 3: sshd_config modifications contained syntax errors and didn't persist
  - Solution: Use new key for authentication in revocation function; authenticate AFTER adding new key
  - Increased SSH timeouts from 3 to 7 seconds (per host-state-recovery skill requirement)
  - Fixed sshd_config sed commands to use correct macOS syntax (-i.bak instead of -i.tmp)
  - Properly validate sshd_config before and after modifications
  - Validate that new key works before attempting revocation setup
  - Revocation entries now consistently written to unified file
  - sshd now reloads successfully after RevokedKeys directive added

- Script timeout constraint violation
  - Corrected all SSH/SCP commands to use `timeout 7` per skill
  - Script was using timeout 3 everywhere, too short for sshd to process changes
  - Per host-state-recovery skill: 7-second timeout is mandatory

- Revocation function interface
  - Updated remote_add_key_revocation to accept new_key_file parameter
  - Function now uses new key for authentication instead of old key
  - Allows safe revocation testing (old key remains until verified revoked)

## v1.3.5 - 2026-11-30

### Fixed (Critical)

- SSH key authentication rejected on all hosts
  - Root cause: RevokedKeys glob pattern misconfigured in sshd_config
  - sshd was rejecting all keys during revocation check
  - Solution: Consolidated timestamp-named files into single file
  - Removed broken glob patterns; sshd_config uses fixed path
  - Added validation of revocation file format before sshd config changes
  - Implemented automatic rollback if validation fails
  - All non-Puppet hosts now authenticating with ED25519 keys ✓

- Revocation key creation improved
  - Deduplicates entries from multiple script runs
  - Uses single consolidated file instead of timestamp-named files
  - Proper error handling and sshd service detection
  - Validates sshd config syntax before reload
  - Backups sshd_config before changes; rolls back on failure

### Added

- Puppet-managed host detection
  - Checks for /etc/puppet/puppet.conf on target hosts
  - Skips Puppet-managed hosts during rotation
  - Prevents conflicts with Puppet configuration management
  - Users directed to manage SSH keys through Puppet Hiera instead

- Documentation in ssh-rotate-docs/
  - PUPPET_REVOCATION.md: Hiera YAML configuration for key revocation
  - AGENTS.md: AI assistant guidelines for project documentation standards

## v1.3.4 - 2026-11-30

### Fixed (Critical)

- Potential key rotation lockout bug
  - Root cause: Script removed OLD key BEFORE adding NEW key to authorized_keys
  - If connection failed mid-process, user would be locked out
  - Solution: Reordered operations - ADD new key FIRST, then remove old key
  - Prevents lockouts if script is interrupted during rotation

- New key authentication test failing
  - Disabled SSH password prompts during verification (PasswordAuthentication=no)
  - Added retry logic with 1-second delays (3 attempts) for delayed sshd pickup
  - Made test resilient to banner/MOTD messages interfering with output parsing

## v1.3.3 - 2026-11-30

### Fixed

- SSH key argument passing (critical bug)
