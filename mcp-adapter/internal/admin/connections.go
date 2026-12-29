package admin

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const applianceConfigDir = "/home/mcp-gateway/.config/mcp-gateway"

// These are fixed appliance unit prerequisites, not user-supplied paths.
// Never read credential contents or fingerprint secrets.
type connectionPrerequisite struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Source string `json:"source"`
}

func privateConfigState(path string) string {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "Missing"
	}
	if err != nil {
		return "Unknown / inaccessible"
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Mode().Perm() != 0600 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return "Invalid private file metadata"
	}
	return "Present; contents not verified"
}
func executableState(path string) string {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return "Missing"
	}
	if err != nil {
		return "Unknown / inaccessible"
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "Not a regular executable"
	}
	return "Present; execution not verified"
}
func connectionPrerequisites(ctx context.Context, dir string) []connectionPrerequisite {
	entries := []connectionPrerequisite{}
	for _, item := range []struct{ name, file string }{
		{"ChatGPT MCP bearer token", "tunnel-mcp.token"},
		{"OpenAI tunnel configuration", "tunnel.env"},
		{"Gemini MCP bearer token", "gemini-mcp.token"},
		{"Cloudflare tunnel token", "cloudflared.token"},
	} {
		path := filepath.Join(dir, item.file)
		entries = append(entries, connectionPrerequisite{item.name, privateConfigState(path), path})
	}
	for _, item := range []struct{ name, path string }{
		{"OpenAI tunnel executable", "/usr/local/bin/openai-tunnel-client"},
		{"Cloudflare executable", "/usr/local/bin/cloudflared"},
	} {
		entries = append(entries, connectionPrerequisite{item.name, executableState(item.path), item.path})
	}
	return append(entries, adbPrerequisites(ctx)...)
}

func adbPrerequisites(ctx context.Context) []connectionPrerequisite {
	entries := make([]connectionPrerequisite, 0, 2)
	adbPath, err := exec.LookPath("adb")
	if err != nil {
		entries = append(entries, connectionPrerequisite{"ADB host executable", "Not found in Admin service PATH", "adb"})
	} else {
		entries = append(entries, connectionPrerequisite{"ADB host executable", executableState(adbPath), adbPath})
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	state := "Unavailable / not verified"
	if conn, err := (&net.Dialer{}).DialContext(probe, "tcp", "127.0.0.1:5037"); err == nil {
		conn.Close()
		state = "TCP reachable; daemon identity not verified"
	}
	entries = append(entries, connectionPrerequisite{"ADB local socket", state, "127.0.0.1:5037"})
	return entries
}

// Guide steps are gates on local observations only, never proof that a
// particular daemon, its architecture, or a connected device is trusted.
func adbGuidePhase(entries []connectionPrerequisite) string {
	if len(entries) != 2 || entries[0].Name != "ADB host executable" || entries[0].State != "Present; execution not verified" {
		return "missing"
	}
	if entries[1].Name != "ADB local socket" || entries[1].State != "TCP reachable; daemon identity not verified" {
		return "start"
	}
	return "review"
}
