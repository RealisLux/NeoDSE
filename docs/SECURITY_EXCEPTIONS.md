# Security analyzer exceptions

This register is the authority for source-level security analyzer suppressions. A
suppression is accepted only when its identifier appears exactly once in production Go
or C source and once in this file. The quality test rejects missing, duplicated, or
stale entries. The register also records accepted advisories in build tools and
vendored components. Re-evaluate entries when the cited data flow, dependencies or
advisory scope changes.

## Active exceptions

### EXC-TOTP-RANDOM-NONCE

In `internal/auth/totp.go`, gosec `G407` flags the empty nonce passed to
`Seal`. Go's `cipher.NewGCMWithRandomNonce` requires a zero-length nonce
argument. It generates a fresh 96-bit nonce internally and prepends it to
the ciphertext. `TestTOTPEnrollment` checks that successive enrollments
use distinct nonces and that decryption rejects tampering and a changed
account ID. Revisit this exception if the AEAD constructor changes.

### EXC-SHARED-CONFIG-DIRECTORY

Controller bootstrap creates a missing configuration directory with mode `0711` so the controller and proxy service accounts can traverse it. Each service reads its own root-owned `0640` configuration. Both controller listener certificates are public. Their separate private keys are readable only by root and the controller group. This exception covers gosec `G301` in `internal/server/bootstrap.go`. The certificate replacement tests check key and certificate modes.

### EXC-VNC-AUTH-SOCKET-GROUP

- Rule: gosec `G302`
- Scope: `internal/agent/vnc_auth.go`, local authentication socket mode
- Rationale: the socket is intentionally `0660`, owned by `neodse-agent:neodse-ipc`; Weston invokes the unprivileged PAM helper as `neodse-ui`, which requires group write access. The agent additionally authenticates every peer with Linux `SO_PEERCRED`, accepts only the exact `neodse-ui` UID, bounds requests, and consumes random stream-bound credentials once.
- Regression evidence: `TestVNCAuthConnectionRejectsWrongUIDAndConsumesCredential` verifies kernel-credential enforcement and one-use consumption; package quality tests verify the dedicated group membership and PAM helper path.

### EXC-CEC-LINUX-ABI

- Rule: gosec `G103`
- Scope: `internal/cec/device_linux.go`, Linux CEC ioctl binding
- Rationale: the Linux CEC userspace ABI requires pointers to fixed-layout values. NeoDSE passes only its own bounded `cec_caps`, `cec_log_addrs`, `cec_msg`, and `uint16` storage to fixed CEC ioctl numbers; no request-controlled pointer or size is used.
- Regression evidence: `TestLinuxABILayout` verifies every ABI structure size and ioctl number on supported architectures; protocol tests inspect the exact bounded messages.

### EXC-AGENT-AUDIO-COMMAND

- Rule: gosec `G204`
- Scope: `internal/agent/hardware.go`, `playSound`
- Rationale: the executable is fixed to `/usr/bin/aplay`. The selected packaged sound path comes from three constants and follows `--`. Verified WAV uploads are streamed on standard input.
- Regression evidence: `TestHardwareHelpersRejectUnknownCommandsBeforeExecution`, `TestWAV` and `TestManagedDisplaySettings` cover invalid commands, corrupt clips and unauthorized sound assignments.

### EXC-AGENT-SERIAL-DEVICE

- Rule: gosec `G304`
- Scope: `internal/agent/serial_linux.go`, `openSerialPort`
- Rationale: the agent builds a path under `/dev/` from a validated serial device name in the signed settings. Only numbered `ttyUSB`, `ttyACM`, `ttyS` and `ttyAMA` names are allowed.
- Regression evidence: `TestSerialPortRejectsInvalidConfigurationAndNonTTY` rejects ordinary files and verifies failed opens release descriptors; real-tty tests verify command framing, write/read deadlines, shutdown cancellation, and exclusive-access cleanup.

### EXC-PROVISIONING-COMMAND

- Rule: gosec `G204`
- Scope: `internal/provisioning/system.go`, `Run`
- Rationale: the executable path comes only from a two-entry in-process allowlist of absolute paths; unknown names are rejected before process creation.
- Regression evidence: `TestRunRejectsUnlistedExecutable`; provisioning parsers validate every value before it becomes an argument.

### EXC-PROXY-AUTHORIZED-DIAL

- Rule: gosec `G704`
- Scope: `internal/proxy/handler.go`, `forwardHTTP`
- Rationale: SQLite policy authorization occurs before forwarding. The custom transport resolves once, rejects every prohibited address, and dials the approved IP directly, preventing DNS rebinding between validation and connection.
- Regression evidence: `TestSafeDialRejectsLocalAndMalformedDestinations`, `TestAuthorizeFailsClosedOnInvalidBackendResponses`, and `TestHTTPRedirectIsReturnedToClient`.

[All guides](../README.md#documentation)
