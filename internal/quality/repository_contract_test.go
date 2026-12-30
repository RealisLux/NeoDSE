// File purpose: Enforces source headers, registered analyzer exceptions, and the persistence, service, SELinux, workflow and package contracts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package quality

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var goSuppressionIDPattern = regexp.MustCompile(`#nosec\s+\S+\s+--\s+(EXC-[A-Z0-9-]+):`)
var cSuppressionIDPattern = regexp.MustCompile(`cppcheck-suppress\s+\S+\s+--\s+(EXC-[A-Z0-9-]+):`)
var suppressionHeadingPattern = regexp.MustCompile(`(?m)^### (EXC-[A-Z0-9-]+)$`)

// walkSources supplies checkout-relative paths in slash form to each contract.
func walkSources(t *testing.T, dir string, check func(string, []byte), extensions ...string) {
	t.Helper()
	root := os.DirFS(repositoryRoot(t))
	err := fs.WalkDir(root, dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !slices.Contains(extensions, filepath.Ext(path)) {
			return err
		}
		source, err := fs.ReadFile(root, path)
		if err == nil {
			check(path, source)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func walkGo(t *testing.T, check func(string, []byte)) {
	t.Helper()
	for _, dir := range []string{"cmd", "internal"} {
		walkSources(t, dir, check, ".go")
	}
}

func TestGoFilesUseCanonicalHeader(t *testing.T) {
	walkGo(t, func(path string, source []byte) {
		if !hasCanonicalHeader(source) {
			t.Errorf("%s: invalid Go source header", path)
		}
	})
}

func TestCFilesUseCanonicalHeader(t *testing.T) {
	walkSources(t, "ui", func(path string, source []byte) {
		if !hasCanonicalCHeader(source) {
			t.Errorf("%s: invalid C source header", path)
		}
	}, ".c", ".h")
}

// TestSecuritySuppressionsAreRegistered rejects anonymous, duplicate, and stale analyzer exceptions.
func TestSecuritySuppressionsAreRegistered(t *testing.T) {
	root := repositoryRoot(t)
	sourceIDs := make(map[string]int)
	countIDs := func(path string, source []byte, marker string, pattern *regexp.Regexp) {
		matches := pattern.FindAllSubmatch(source, -1)
		if bytes.Count(source, []byte(marker)) != len(matches) {
			t.Errorf("%s: every %s needs a registered EXC identifier", path, marker)
		}
		for _, match := range matches {
			sourceIDs[string(match[1])]++
		}
	}
	walkGo(t, func(path string, source []byte) {
		if !strings.HasSuffix(path, "_test.go") {
			countIDs(path, source, "#nosec", goSuppressionIDPattern)
		}
	})
	walkSources(t, "ui", func(path string, source []byte) {
		countIDs(path, source, "cppcheck-suppress", cSuppressionIDPattern)
	}, ".c", ".h")
	documentation, err := os.ReadFile(filepath.Join(root, "docs", "SECURITY_EXCEPTIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	documentedIDs := make(map[string]int)
	for _, match := range suppressionHeadingPattern.FindAllSubmatch(documentation, -1) {
		documentedIDs[string(match[1])]++
	}
	for id, count := range sourceIDs {
		if count != 1 || documentedIDs[id] != 1 {
			t.Errorf("%s: source occurrences=%d registry entries=%d, want exactly one of each", id, count, documentedIDs[id])
		}
	}
	for id, count := range documentedIDs {
		if count != 1 || sourceIDs[id] != 1 {
			t.Errorf("%s: registry entries=%d source occurrences=%d, want exactly one of each", id, count, sourceIDs[id])
		}
	}
}

// TestClientPersistenceContract limits client persistence to enrollment and the display settings cache.
func TestClientPersistenceContract(t *testing.T) {
	root := repositoryRoot(t)
	forbidden := []string{"os.WriteFile(", "os.Create(", "os.OpenFile(", "os.Rename(", "os.Mkdir(", "os.MkdirAll(", "os.Remove(", "os.Chmod("}
	walkSources(t, "internal/agent", func(path string, source []byte) {
		// Provisioning installs configuration. VNC authentication owns its /run socket.
		if strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "provision.go" || filepath.Base(path) == "vnc_auth.go" {
			return
		}
		for _, operation := range forbidden {
			if filepath.Base(path) == "cache.go" && (operation == "os.Mkdir(" || operation == "os.Remove(") {
				continue
			}
			// The serial boundary opens an existing tty without creating or
			// truncating files, and rejects non-ttys before exchanging data.
			if filepath.Base(path) == "serial_linux.go" && operation == "os.OpenFile(" {
				for _, flag := range []string{"os.O_CREATE", "os.O_TRUNC", "os.O_APPEND"} {
					if strings.Contains(string(source), flag) {
						t.Errorf("serial device open must not use persistence flag %s", flag)
					}
				}
				continue
			}
			if strings.Contains(string(source), operation) {
				t.Errorf("%s: runtime client persistence operation %s is forbidden", path, operation)
			}
		}
	}, ".go")
	for _, marker := range []string{"Type=notify", "NotifyAccess=main", "StateDirectory=neodse-agent", "StateDirectoryMode=0700", "ProtectSystem=strict"} {
		requireFileText(t, root, "systemd/neodse-agent.service", marker)
	}
	requireFileText(t, root, "systemd/neodse-weston.service", "After=neodse-agent.service")
	requireFileText(t, root, "ui/browser.c", "webkit_network_session_new_ephemeral()")
	for _, value := range []string{
		"Environment=XDG_CACHE_HOME=/run/neodse-ui/cache",
		"Environment=XDG_CONFIG_HOME=/run/neodse-ui/config",
		"Environment=XDG_DATA_HOME=/run/neodse-ui/data",
		"ReadWritePaths=/run/neodse",
	} {
		requireFileText(t, root, "systemd/neodse-ui.service", value)
	}
	for _, value := range []string{
		"gtk_widget_set_can_target(box, FALSE)",
		"gtk_widget_set_can_target(label, FALSE)",
	} {
		requireFileText(t, root, "ui/overlays.c", value)
	}
	requireFileText(t, root, "ui/browser.c", "gtk_widget_set_focusable(GTK_WIDGET(view), TRUE)")
	requireFileText(t, root, "ui/playlist.c", "gtk_widget_grab_focus(view)")
}

// TestControllerPersistenceContract keeps SQL ownership inside the concrete store package.
func TestControllerPersistenceContract(t *testing.T) {
	walkGo(t, func(path string, source []byte) {
		if strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "internal/store/") {
			return
		}
		if bytes.Contains(source, []byte(`"database/sql"`)) || bytes.Contains(source, []byte(`"github.com/ncruces/go-sqlite3`)) {
			t.Errorf("%s: durable SQL access must be owned by internal/store", path)
		}
	})
}

// TestControllerUnitProtectsDatabaseKey keeps the unlock socket directory and the
// memory protections for the unsealed database key in the controller unit.
func TestControllerUnitProtectsDatabaseKey(t *testing.T) {
	root := repositoryRoot(t)
	requireFileText(t, root, "internal/server/unlock.go", `"/run/neodse-server/unlock.sock"`)
	for _, marker := range []string{
		"RuntimeDirectory=neodse-server", "RuntimeDirectoryMode=0700", "MemorySwapMax=0", "LimitCORE=0",
	} {
		requireFileText(t, root, "systemd/neodse-server.service", marker)
	}
}

func TestDiagnosticsReaderContract(t *testing.T) {
	root := repositoryRoot(t)
	for _, unit := range []string{"neodse-diagnostics.socket", "neodse-diagnostics@.service"} {
		requireFileText(t, root, "packaging/nfpm-client.yaml", "dst: /usr/lib/systemd/system/"+unit)
	}
	for _, line := range []string{"SocketUser=neodse-agent", "SocketMode=0600", "Accept=yes", "MaxConnections=2"} {
		requireFileText(t, root, "systemd/neodse-diagnostics.socket", "\n"+line+"\n")
	}
	for _, line := range []string{"ExecStart=/usr/bin/neodse-agent journal-stream", "DynamicUser=yes", "SupplementaryGroups=systemd-journal", "NoNewPrivileges=true", "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX", "RuntimeMaxSec=315", "LimitCORE=0"} {
		requireFileText(t, root, "systemd/neodse-diagnostics@.service", "\n"+line+"\n")
	}
	unit, err := os.ReadFile(filepath.Join(root, "systemd/neodse-agent.service"))
	if err != nil || bytes.Contains(unit, []byte("systemd-journal")) {
		t.Fatal("agent must stay outside the journal group", err)
	}
}

// TestConfinedServiceCoreLimits keeps SELinux-confined services from needing
// process:setrlimit to lower the hard core limit during credential protection.
func TestConfinedServiceCoreLimits(t *testing.T) {
	root := repositoryRoot(t)
	for _, service := range []string{"server", "proxy"} {
		requireFileText(t, root, "systemd/neodse-"+service+".service", "\nLimitCORE=0\n")
	}
}

// TestAutomationFilesParseAndUseCurrentRunner verifies YAML syntax and the supported runner baseline.
func TestAutomationFilesParseAndUseCurrentRunner(t *testing.T) {
	root := repositoryRoot(t)
	paths := []string{filepath.Join(root, ".github", "dependabot.yml")}
	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, workflows...)
	for _, path := range paths {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var document any
		if err := yaml.Unmarshal(source, &document); err != nil {
			relative, _ := filepath.Rel(root, path)
			t.Errorf("%s: invalid YAML: %v", relative, err)
		}
		if strings.Contains(path, filepath.Join(".github", "workflows")) {
			text := string(source)
			relative, _ := filepath.Rel(root, path)
			for _, unsupported := range []string{"ubuntu-latest", "ubuntu-24.04"} {
				if strings.Contains(text, unsupported) {
					t.Errorf("%s: unsupported runner label %q", relative, unsupported)
				}
			}
			if !strings.Contains(text, "ubuntu-26.04") {
				t.Errorf("%s: Ubuntu 26.04 runner baseline is missing", relative)
			}
		}
	}
}

// TestProxyLoggingPackagingContract keeps request summaries on the standard service logger.
func TestProxyLoggingPackagingContract(t *testing.T) {
	root := repositoryRoot(t)
	requireFileText(t, root, "internal/proxy/proxy.go", `p.verboseLog("proxy request", attributes...)`)
	for _, relative := range []string{
		"internal/proxy/proxy.go", "internal/proxy/app.go", "internal/proxy/handler.go",
		"systemd/neodse-proxy.service", "selinux/neodse.te", "selinux/neodse.fc",
		"packaging/nfpm-server-deb.yaml", "packaging/nfpm-server-rpm.yaml", "scripts/postinstall-server.sh",
	} {
		source, err := os.ReadFile(filepath.Join(root, relative))
		if err != nil {
			t.Fatal(err)
		}
		text := string(source)
		for _, forbidden := range []string{`"log/syslog"`, "/dev/log", "rsyslog", "logrotate"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s: project-managed proxy log dependency %q", relative, forbidden)
			}
		}
	}
}

// TestSELinuxRuntimeContract keeps confined service access aligned with accepted configuration.
func TestSELinuxRuntimeContract(t *testing.T) {
	root := repositoryRoot(t)
	for _, marker := range []string{
		`gen_context(system_u:object_r:neodse_server_exec_t,s0)`,
		`gen_context(system_u:object_r:neodse_proxy_exec_t,s0)`,
		`/etc/neodse(/.*)?`,
		`/var/lib/neodse(/.*)?`,
		// The two EL releases use different canonical runtime paths.
		"\n/run/neodse-server(/.*)?",
		"\n/var/run/neodse-server(/.*)?",
	} {
		requireFileText(t, root, "selinux/neodse.fc", marker)
	}
	for _, marker := range []string{
		"allow init_t neodse_server_t:process2 nnp_transition;",
		"allow init_t neodse_proxy_t:process2 nnp_transition;",
		"allow neodse_server_t http_port_t:tcp_socket name_bind;",
		"allow neodse_server_t squid_port_t:tcp_socket name_connect;",
		"manage_files_pattern(neodse_server_t, neodse_server_var_lib_t, neodse_server_var_lib_t)",
		"manage_sock_files_pattern(neodse_server_t, neodse_server_runtime_t, neodse_server_runtime_t)",
		"allow unconfined_t neodse_server_t:unix_stream_socket connectto;",
		"corenet_tcp_bind_all_unreserved_ports(neodse_proxy_t)",
		"corenet_tcp_connect_all_ports(neodse_proxy_t)",
		"read_files_pattern(neodse_proxy_t, cert_t, cert_t)",
		"sysnet_read_config(neodse_proxy_t)",
		// The Go runtime reads the cgroup CPU limit at startup.
		"fs_read_cgroup_files(neodse_server_t)",
		"fs_read_cgroup_files(neodse_proxy_t)",
	} {
		requireFileText(t, root, "selinux/neodse.te", marker)
	}
	source, err := os.ReadFile(filepath.Join(root, "selinux/neodse.te"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(source), "corenet_tcp_bind_all_unreserved_ports(neodse_server_t)") {
		t.Error("selinux/neodse.te: the controller must only bind HTTP ports")
	}
	// The controller serves TLS but never verifies peers against system roots.
	if strings.Contains(string(source), "neodse_server_t, cert_t") || strings.Contains(string(source), "neodse_server_t cert_t") {
		t.Error("selinux/neodse.te: the controller must not read the system certificate store")
	}
}

// TestReleaseWorkflowPreservesTargetAndPublicationContract guards the supported package matrix and publication gates.
func TestReleaseWorkflowPreservesTargetAndPublicationContract(t *testing.T) {
	root := repositoryRoot(t)
	source, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"needs: [release-policy, quality-gate, codeql]", "needs: [release-policy, packages, quality-gate, codeql]",
		"uses: ./.github/workflows/codeql.yml", "needs.codeql.result == 'success'",
		`git rev-parse --verify "${GITHUB_REF}^{commit}"`,
		`release_branch=dev`, `refs/remotes/origin/${release_branch}^{commit}`, `.verification.verified == true`, "bash scripts/publish-release.sh",
		"pattern: package-*", "format: spdx-json", "SYFT_SOURCE_NAME", "severity-cutoff: high",
		"output-format: json", ".vulnerabilities.json", "actions/attest-build-provenance@",
		"SHA256SUMS",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("release workflow is missing %q", required)
		}
	}
	for _, forbidden := range []string{"actions/attest@", "sbom-path:", "dir:release-sbom"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("release workflow must not publish SBOM attestations: %q", forbidden)
		}
	}
	requireFileText(t, root, ".github/workflows/codeql.yml", "workflow_call:")
	requireFileText(t, root, ".github/workflows/codeql.yml", "if: github.event.repository.private == false")
}

// TestPackagedAddressFamilies permits dual-stack WSS and confines content egress to IPv4.
func TestPackagedAddressFamilies(t *testing.T) {
	root := repositoryRoot(t)
	for _, name := range []string{"agent", "server"} {
		requireFileText(t, root, "systemd/neodse-"+name+".service", "AF_INET AF_INET6")
	}
	requireFileText(t, root, "internal/proxy/network.go", `LookupNetIP(ctx, "ip4", host)`)
}

// TestWestonVNCProfileKeepsRemoteAccessExplicit guards the loopback-only,
// authenticated, display-only capture surface.
func TestWestonVNCProfileKeepsRemoteAccessExplicit(t *testing.T) {
	root := repositoryRoot(t)
	for _, marker := range []string{
		"--backend=drm,vnc", "--port=5900", "--vnc-tls-key=%d/vnc.key",
		"--vnc-tls-cert=/var/lib/neodse-vnc/server.crt", "LoadCredential=vnc.key:/var/lib/neodse-vnc/server.key",
		"--address=127.0.0.1", "--config=/run/neodse/weston.ini", "RuntimeDirectoryMode=0750",
		"RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK",
	} {
		requireFileText(t, root, "systemd/neodse-weston.service", marker)
	}
	service, err := os.ReadFile(filepath.Join(root, "systemd/neodse-weston.service"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(service), "--disable-transport-layer-security") {
		t.Fatal("Weston must require transport encryption")
	}
	manifest, err := os.ReadFile(filepath.Join(root, "packaging/nfpm-client.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "build/neodse-vnc-auth") {
		t.Fatal("client package must ship the pam_exec helper")
	}
	if !strings.Contains(string(manifest), "scripts/neodse-drm-connected.sh") {
		t.Fatal("client package must ship the DRM connection probe")
	}
	if !strings.Contains(string(manifest), "dst: /usr/lib/udev/rules.d/71-neodse-display-hotplug.rules") {
		t.Fatal("client package must start the compositor when a display is connected after boot")
	}
	for _, marker := range []string{
		`ACTION=="change", SUBSYSTEM=="drm"`, `ENV{HOTPLUG}=="1"`,
		"systemctl --quiet is-enabled neodse-weston.service", "systemctl --no-block start neodse-weston.service",
	} {
		requireFileText(t, root, "udev/71-neodse-display-hotplug.rules", marker)
	}
	for _, marker := range []string{
		"pam_exec.so quiet expose_authtok /usr/lib/neodse/neodse-vnc-auth",
		"account required pam_exec.so quiet /usr/lib/neodse/neodse-vnc-auth",
	} {
		requireFileText(t, root, "pam/weston-remote-access", marker)
	}
	for _, marker := range []string{"127.0.0.1:5900", "stream is one-way"} {
		requireFileText(t, root, "docs/CONFIGURATION.md", marker)
	}
	for _, marker := range []string{
		"Type=notify", "NotifyAccess=main", "--modules=systemd-notify.so",
		"PAMName=login", "ExecStart=/usr/bin/weston", "--socket=wayland-0",
		"ReadWritePaths=/run/user", "Environment=WAYLAND_DISPLAY=wayland-0",
		"Environment=XDG_SESSION_CLASS=user", "Environment=XDG_SESSION_TYPE=wayland",
		"NoNewPrivileges=true", "LimitCORE=0", "Restart=on-failure", "RestartSec=15s",
		"Wants=neodse-ui.service", "ExecCondition=/usr/lib/neodse/neodse-drm-connected",
	} {
		requireFileText(t, root, "systemd/neodse-weston.service", marker)
	}
	for _, marker := range []string{
		"PartOf=neodse-weston.service", "ReadWritePaths=/run/user", "Environment=WAYLAND_DISPLAY=wayland-0",
		"ExecStart=/usr/lib/neodse/neodse-session-environment",
		"RuntimeDirectory=neodse-ui", "RuntimeDirectoryMode=0700",
		"Environment=XDG_SESSION_TYPE=wayland",
		"ExecCondition=/usr/bin/systemctl is-active --quiet neodse-weston.service", "RestartSec=15s",
	} {
		requireFileText(t, root, "systemd/neodse-ui.service", marker)
	}
	for _, marker := range []string{"d /run/neodse 0750 neodse-ui neodse-ipc -", "d /run/neodse-vnc-auth 0750 neodse-agent neodse-ipc -"} {
		requireFileText(t, root, "config/neodse.conf", marker)
	}
	agentUnit, err := os.ReadFile(filepath.Join(root, "systemd/neodse-agent.service"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(agentUnit), "Wants=neodse-ui.service") || strings.Contains(string(agentUnit), "neodse-ui.service\n") {
		t.Fatal("headless agent startup must not request the UI")
	}
	unit, err := os.ReadFile(filepath.Join(root, "systemd/neodse-weston.service"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(unit), "ExecStartPost=") {
		t.Fatal("post-start commands must not open a second PAM session on Weston's virtual terminal")
	}
	rendererUnit, err := os.ReadFile(filepath.Join(root, "systemd/neodse-ui.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{string(unit), string(rendererUnit)} {
		for _, forbidden := range []string{"Environment=XDG_RUNTIME_DIR=", "/run/neodse/wayland-0", "/usr/bin/env XDG_RUNTIME_DIR="} {
			if strings.Contains(service, forbidden) {
				t.Fatalf("display services must reuse the PAM runtime directory, found %q", forbidden)
			}
		}
	}
	for _, forbidden := range []string{"PAMName=", "TTYPath=", "/run/neodse-ui/session.env"} {
		if strings.Contains(string(rendererUnit), forbidden) {
			t.Fatalf("renderer must reuse the compositor session without %s", forbidden)
		}
	}
	if strings.Contains(string(unit), "Upholds=neodse-ui.service") {
		t.Fatal("Upholds starts the UI without honoring its retry delay")
	}
	if strings.Contains(string(unit), "Restart=always") {
		t.Fatal("Restart=always retries a skipped ExecCondition")
	}
}

// TestRendererServicesHaveFiniteResourceLimits guards hostile-content containment.
func TestRendererServicesHaveFiniteResourceLimits(t *testing.T) {
	root := repositoryRoot(t)
	for relative, markers := range map[string][]string{
		"systemd/neodse-ui.service": {
			"MemoryHigh=60%", "MemoryMax=70%", "TasksMax=512", "OOMPolicy=stop",
			"RuntimeDirectoryPreserve=yes",
			"MemoryDenyWriteExecute= and RestrictNamespaces= must remain unset",
			"and RestrictSUIDSGID= must remain unset",
			"DevicePolicy=closed", "DeviceAllow=char-drm rw",
		},
		"systemd/neodse-weston.service": {
			"MemoryHigh=10%", "MemoryMax=15%", "TasksMax=128", "OOMPolicy=stop",
			"RuntimeDirectoryPreserve=yes",
			"MemoryDenyWriteExecute= must remain unset",
		},
	} {
		for _, marker := range markers {
			requireFileText(t, root, relative, marker)
		}
	}
	for relative, forbidden := range map[string][]string{
		// Each of these breaks JavaScriptCore or WebKit's bubblewrap sandbox,
		// or hides the GPU from GTK and WebKit.
		"systemd/neodse-ui.service": {
			"MemoryDenyWriteExecute=", "RestrictNamespaces=", "ProtectHostname=",
			"ProtectKernelTunables=", "ProtectKernelLogs=", "ProcSubset=", "RestrictSUIDSGID=",
			"PrivateDevices=",
		},
		"systemd/neodse-weston.service": {"MemoryDenyWriteExecute="},
	} {
		source, err := os.ReadFile(filepath.Join(root, relative))
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(source), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, directive := range forbidden {
				if strings.HasPrefix(trimmed, directive) {
					t.Errorf("%s: incompatible directive %q is enabled", relative, directive)
				}
			}
		}
	}
}

// requireFileText reports when a security contract marker disappears from a file.
func requireFileText(t *testing.T, root, relative, required string) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join(root, relative))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), required) {
		t.Errorf("%s: required security contract %q is missing", relative, required)
	}
}

// repositoryRoot resolves the checkout without relying on the test process working directory.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate quality test source")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
}

// hasCanonicalHeader verifies the shared metadata block after any Go build constraint.
func hasCanonicalHeader(source []byte) bool {
	text := string(source)
	if strings.HasPrefix(text, "//go:build ") {
		_, remainder, found := strings.Cut(text, "\n\n")
		if !found {
			return false
		}
		text = remainder
	}
	lines := strings.SplitN(text, "\n", 6)
	return len(lines) == 6 &&
		strings.HasPrefix(lines[0], "// File purpose: ") &&
		strings.TrimSpace(strings.TrimPrefix(lines[0], "// File purpose: ")) != "" &&
		lines[1] == "// Copyright (c) 2026 RealisLux" &&
		lines[2] == "// SPDX-License-Identifier: MIT" &&
		lines[3] == "// Project: https://github.com/RealisLux/NeoDSE" &&
		lines[4] == ""
}

// hasCanonicalCHeader verifies the shared C block header and its multiline purpose.
func hasCanonicalCHeader(source []byte) bool {
	lines := strings.SplitN(string(source), "\n", 16)
	if len(lines) < 8 || lines[0] != "/*" ||
		!strings.HasPrefix(lines[1], " * File purpose: ") ||
		strings.TrimSpace(strings.TrimPrefix(lines[1], " * File purpose: ")) == "" {
		return false
	}
	copyrightIndex := -1
	for index := 2; index < len(lines); index++ {
		if lines[index] == " * Copyright (c) 2026 RealisLux" {
			copyrightIndex = index
			break
		}
		if !strings.HasPrefix(lines[index], " * ") || strings.TrimSpace(lines[index]) == "*" {
			return false
		}
	}
	return copyrightIndex >= 2 && copyrightIndex+4 < len(lines) &&
		lines[copyrightIndex+1] == " * SPDX-License-Identifier: MIT" &&
		lines[copyrightIndex+2] == " * Project: https://github.com/RealisLux/NeoDSE" &&
		lines[copyrightIndex+3] == " */" &&
		lines[copyrightIndex+4] == ""
}

// TestPreinstallServiceGroups checks reuse and rejection before account or PAM changes.
func TestPreinstallServiceGroups(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required for package script checks")
	}
	const groups = `neodse-ipc:x:901:neodse-agent
neodse-agent:x:902:neodse-agent
neodse-server:x:903:
neodse-proxy:x:904:neodse-proxy`
	const users = `neodse-ui:x:901:901::/nonexistent:/usr/sbin/nologin
neodse-agent:x:902:902::/nonexistent:/usr/sbin/nologin
neodse-server:x:903:903::/var/lib/neodse:/usr/sbin/nologin
neodse-proxy:x:904:904::/nonexistent:/usr/sbin/nologin`
	check := func(pkg, scenario, groupRecords, userRecords string, reject bool) {
		t.Run(pkg+"/"+scenario, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `
getent() {
    local records=$GROUP_RECORDS
    [[ $1 != passwd ]] || records=$USER_RECORDS
    if [[ $# == 1 ]]; then
        printf '%s\n' "$records"
        [[ $SCENARIO != "$1-enumeration-fails" ]]
        return
    fi
    [[ $SCENARIO != "$1-lookup-fails" ]] || return 1
    grep "^$2:" <<< "$records" || return 2
}
id() {
    [[ $SCENARIO != id-fails ]] || return 1
    case "$2" in
        neodse-agent) echo "neodse-agent neodse-ipc video audio dialout" ;;
        neodse-ui) echo "neodse-ipc video" ;;
        *) echo "$2" ;;
    esac
}
# No mutating command may reach the host.
dpkg-divert() { echo "change PAM"; }
groupadd() { echo "change group"; return 99; }
useradd() { echo "change account"; return 99; }
usermod() {
    echo "change membership $*"
    [[ $3 != neodse-agent || $2 == neodse-ipc ]] || return 99
    [[ $SCENARIO != usermod-fails || $2 != video ]]
}
source "$1"
`, "preinstall-test", filepath.Join(repositoryRoot(t), "scripts", "preinstall-"+pkg+".sh"))
			cmd.Env = append(os.Environ(), "SCENARIO="+scenario, "GROUP_RECORDS="+groupRecords, "USER_RECORDS="+userRecords)
			output, err := cmd.CombinedOutput()
			if (err != nil) != reject {
				t.Fatalf("preinstall: %v\n%s", err, output)
			}
			if reject && scenario != "usermod-fails" {
				if strings.Contains(string(output), "change ") || !strings.Contains(string(output), "before retrying") {
					t.Fatalf("want an actionable rejection before host changes:\n%s", output)
				}
			}
		})
	}
	for _, pkg := range []string{"agent", "server"} {
		check(pkg, "reinstall", groups, users, false)
		for _, scenario := range []string{"group-lookup-fails", "passwd-lookup-fails", "group-enumeration-fails", "passwd-enumeration-fails", "id-fails"} {
			check(pkg, scenario, groups, users, true)
		}
	}
	for gid, pkg := range map[string]string{"901": "agent", "902": "agent", "903": "server", "904": "server"} {
		check(pkg, "member-"+gid, strings.Replace(groups, ":"+gid+":", ":"+gid+":other,", 1), users, true)
		check(pkg, "primary-"+gid, groups, users+"\nother:x:1000:"+gid+"::/home/other:/bin/bash", true)
		check(pkg, "duplicate-"+gid, groups+"\nother:x:"+gid+":", users, true)
	}
	check("agent", "missing-ipc", "neodse-agent:x:902:other", users, true)
	check("server", "missing-server", "neodse-proxy:x:904:other", users, true)
	// Shared hardware groups may be missing, but joining an existing one must succeed.
	const video = groups + "\nvideo:x:44:other,neodse-ui"
	check("agent", "missing-render", video, users, false)
	check("agent", "usermod-fails", video, users, true)
}

// TestPackageActivation leaves enrollment and administrator disablement intact on reinstall.
func TestPackageActivation(t *testing.T) {
	for _, pkg := range []string{"agent", "server"} {
		source, err := os.ReadFile(filepath.Join(repositoryRoot(t), "scripts", "postinstall-"+pkg+".sh"))
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		script := filepath.Join(dir, "install.sh")
		isolated := strings.NewReplacer("/run/systemd/system", dir, "/usr/lib/neodse/neodse-vnc-tls", "setup_tls", "/usr/share/selinux/packages", dir, "/etc/neodse", dir).Replace(string(source))
		if err = os.WriteFile(script, []byte(isolated), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range []string{"configure", "configure 1.0", "1", "2"} {
			command := exec.Command("bash", "-c", `
install() { return 0; }
systemd-tmpfiles() { return 0; }
setup_tls() { return 0; }
systemctl() { echo "systemctl $*"; }
source "$1" $2
`, "package-test", script, args)
			out, err := command.CombinedOutput()
			calls := ""
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "systemctl ") {
					calls += line + "\n"
				}
			}
			want := "systemctl daemon-reload\n"
			if pkg == "agent" && args == "configure" {
				want += "systemctl enable neodse-weston.service\nsystemctl --no-block start neodse-weston.service\n"
			}
			if err != nil || calls != want {
				t.Fatalf("%s %s: %v\n%s", pkg, args, err, out)
			}
		}
	}
}

// TestRPMStagingExtractsBuiltPackage exercises real nFPM RPMs and rejects corrupt payloads.
func TestRPMStagingExtractsBuiltPackage(t *testing.T) {
	if _, err := exec.LookPath("bsdtar"); err != nil {
		t.Skip("bsdtar is required for RPM staging checks")
	}
	root := repositoryRoot(t)
	nfpm := filepath.Join(root, "build", "tools", "nfpm")
	if _, err := os.Stat(nfpm); err != nil {
		t.Skip("build the pinned nFPM with make packaging-tools for RPM staging checks")
	}
	dir := t.TempDir()
	payload := []byte("package content\n")
	if err := os.WriteFile(filepath.Join(dir, "payload"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	config := "name: staging-test\narch: amd64\nplatform: linux\nversion: 1.0.0\ncontents:\n  - src: payload\n    dst: /usr/share/staging-test/payload\n"
	if err := os.WriteFile(filepath.Join(dir, "nfpm.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(dir, "fixture.rpm")
	build := exec.Command(nfpm, "package", "--config", "nfpm.yaml", "--packager", "rpm", "--target", pkg)
	build.Dir = dir
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, output)
	}
	data, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "truncated", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			input := filepath.Join(dir, mode+".rpm")
			content := data
			if mode == "truncated" {
				content = data[:len(data)/2]
			}
			if mode == "corrupt" {
				content = []byte("invalid archive")
			}
			if err := os.WriteFile(input, content, 0o600); err != nil {
				t.Fatal(err)
			}
			destination := filepath.Join(dir, mode)
			cmd := exec.Command("bash", filepath.Join(root, "scripts", "stage-package-sbom.sh"), destination, input)
			output, err := cmd.CombinedOutput()
			if mode != "valid" {
				if err == nil {
					t.Fatal("invalid RPM extraction succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("RPM staging failed: %v\n%s", err, output)
			}
			extracted, err := os.ReadFile(filepath.Join(destination, "valid.rpm", "payload", "usr", "share", "staging-test", "payload"))
			if err != nil || string(extracted) != string(payload) {
				t.Fatalf("incorrect payload: %q, %v", extracted, err)
			}
			copied, err := os.ReadFile(filepath.Join(destination, "valid.rpm", "valid.rpm"))
			if err != nil || string(copied) != string(data) {
				t.Fatal("staging changed the RPM archive")
			}
		})
	}
}

// TestClientFilesArePackagedAsConfiguration checks the packaged output and exit helpers.
func TestClientFilesArePackagedAsConfiguration(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb is required for client configuration checks")
	}
	root := repositoryRoot(t)
	nfpm := filepath.Join(root, "build", "tools", "nfpm")
	if _, err := os.Stat(nfpm); err != nil {
		t.Skip("build the pinned nFPM with make packaging-tools for client configuration checks")
	}
	source, err := os.ReadFile(filepath.Join(root, "packaging", "nfpm-client.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Depends  []string         `yaml:"depends"`
		Contents []map[string]any `yaml:"contents"`
	}
	if err := yaml.Unmarshal(source, &manifest); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(manifest.Depends, "sudo") || bytes.Contains(source, []byte("/etc/sudoers.d/")) {
		t.Fatal("client must not depend on sudo or install a sudoers grant")
	}
	for _, settings := range []struct {
		path string
		mode os.FileMode
	}{
		{"/usr/lib/neodse/neodse-weston-config", 0o755},
		{"/usr/lib/neodse/neodse-power-action", 0o755},
	} {
		t.Run(settings.path, func(t *testing.T) {
			var entry map[string]any
			for _, candidate := range manifest.Contents {
				if candidate["dst"] == settings.path {
					entry = candidate
				}
			}
			if entry == nil {
				t.Fatalf("client package has no file at %s", settings.path)
			}
			entry["src"] = filepath.Join(root, entry["src"].(string))
			fixture := map[string]any{
				"name": "neodse-config-test", "arch": "amd64", "platform": "linux", "version": "1.0.0",
				"maintainer": "NeoDSE maintainers", "contents": []map[string]any{entry},
			}
			data, err := yaml.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			config := filepath.Join(dir, "nfpm.yaml")
			if err := os.WriteFile(config, data, 0o600); err != nil {
				t.Fatal(err)
			}
			pkg := filepath.Join(dir, "config.deb")
			build := exec.Command(nfpm, "package", "--config", config, "--packager", "deb", "--target", pkg)
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build configuration package: %v\n%s", err, output)
			}
			control := filepath.Join(dir, "control")
			if output, err := exec.Command("dpkg-deb", "--control", pkg, control).CombinedOutput(); err != nil {
				t.Fatalf("extract configuration metadata: %v\n%s", err, output)
			}
			conffiles, err := os.ReadFile(filepath.Join(control, "conffiles"))
			if (err != nil && !os.IsNotExist(err)) || len(bytes.TrimSpace(conffiles)) != 0 {
				t.Fatalf("helper must be a package executable: %q, %v", conffiles, err)
			}
			// Inspect the archive directly. Unprivileged extraction changes
			// ownership and may inherit a restrictive ACL from the test directory.
			payload, err := exec.Command("dpkg-deb", "--fsys-tarfile", pkg).Output()
			if err != nil {
				t.Fatal(err)
			}
			archive := tar.NewReader(bytes.NewReader(payload))
			for {
				header, err := archive.Next()
				if err != nil {
					t.Fatalf("locate packaged %s: %v", settings.path, err)
				}
				if filepath.Clean("/"+header.Name) != settings.path {
					continue
				}
				if header.Typeflag != tar.TypeReg || header.Uid != 0 || header.Gid != 0 || header.Mode != int64(settings.mode) {
					t.Fatalf("want root:root mode %04o for %s, got %+v", settings.mode, settings.path, header)
				}
				break
			}
		})
	}
}
