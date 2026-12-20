package main

import (
	"os/exec"
	"strings"
	"testing"
)

const testFP = "sha256:2672ade1eaa489c80b605c85f38b7d3983c4ae997f7fd15120b855e761c7f344"

func TestParseFingerprint(t *testing.T) {
	sum := fingerprintChecksum(testFP)
	other := "sha256:" + strings.Repeat("ab", 32)

	tests := []struct {
		name    string
		content string
		want    string
		wantErr string
	}{
		{
			name:    "comment line with checksum",
			content: "# TunnelCert:" + testFP + "\n$Conf{XferMethod} = 'rsyncd';\n$Conf{ClientComment} = 'TunnelCert:" + sum + "';\n",
			want:    testFP,
		},
		{
			name:    "comment line without sha256: prefix",
			content: "#TunnelCert:" + strings.ToUpper(testFP[7:]) + "\n",
			wantErr: "not found",
		},
		{
			name:    "comment line, upper case, checksum among text",
			content: "  #  TunnelCert:sha256:" + strings.ToUpper(testFP[7:]) + "  \n$Conf{ClientComment} = 'Laptop TunnelCert:" + sum + " office';\n",
			want:    testFP,
		},
		{
			name:    "comment line without checksum",
			content: "# TunnelCert:" + testFP + "\n",
			want:    testFP,
		},
		{
			name:    "wrong checksum",
			content: "# TunnelCert:" + testFP + "\n$Conf{ClientComment} = 'TunnelCert:00000000';\n",
			wantErr: "does not match",
		},
		{
			name:    "checksum without comment line",
			content: "$Conf{ClientComment} = 'TunnelCert:" + sum + "';\n",
			wantErr: "line is missing",
		},
		{
			name:    "legacy format",
			content: "$Conf{ClientComment} = 'TunnelCert:" + testFP + "';\n",
			want:    testFP,
		},
		{
			name:    "legacy and comment line agree",
			content: "# TunnelCert:" + testFP + "\n$Conf{ClientComment} = \"TunnelCert:" + testFP + "\";\n",
			want:    testFP,
		},
		{
			name:    "legacy and comment line differ",
			content: "# TunnelCert:" + testFP + "\n$Conf{ClientComment} = 'TunnelCert:" + other + "';\n",
			wantErr: "differs",
		},
		{
			name:    "two different comment lines",
			content: "# TunnelCert:" + testFP + "\n# TunnelCert:" + other + "\n",
			wantErr: "more than one",
		},
		{
			name:    "truncated fingerprint on comment line is ignored",
			content: "# TunnelCert:sha256:abcd\n",
			wantErr: "not found",
		},
		{
			name:    "nothing",
			content: "$Conf{ClientComment} = '';\n",
			wantErr: "not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseFingerprint(tt.content, "host.pl")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v (fp %q)", tt.wantErr, err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// The shell scripts compute the checksum with gzip's CRC32 trailer; it must
// match the server's computation.
func TestChecksumMatchesShell(t *testing.T) {
	out, err := exec.Command("bash", "-c", `. ../../scripts/tunnelcert-lib.sh && tunnelcert_checksum "$1"`, "bash", testFP).Output()
	if err != nil {
		t.Skipf("shell helper not runnable: %v", err)
	}
	if got, want := strings.TrimSpace(string(out)), fingerprintChecksum(testFP); got != want {
		t.Fatalf("shell checksum %q, Go checksum %q", got, want)
	}
}
