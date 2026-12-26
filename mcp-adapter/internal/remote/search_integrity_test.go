package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPOSIXSearchPreservesFramingAndRejectsFailedProducer(t *testing.T) {
	transport := localSSHShim(t)
	root := t.TempDir()
	name := "with:12:colon\nnewline.txt"
	text := "  needle:42:tail  "
	if err := os.WriteFile(filepath.Join(root, name), []byte(text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := transport.Search(context.Background(), localTarget(), root, root, "needle", false, 100, time.Second)
	if err != nil || len(got) != 1 || got[0].File != name || got[0].Line != 1 || got[0].Text != text {
		t.Errorf("incorrect framed result: %+v %v", got, err)
	}
	if got, err := transport.Search(context.Background(), localTarget(), root, root, "[", true, 100, time.Second); ErrorCode(err) != "SSH_FAILED" || len(got) != 0 {
		t.Errorf("invalid regex accepted: %+v %v", got, err)
	}
	if got, err := transport.Search(context.Background(), localTarget(), root, root, "absent", false, 100, time.Second); err != nil || len(got) != 0 {
		t.Errorf("no matches: %+v %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(root, name), []byte(text+"\n"+text+"\n"+text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{1, 3, 100} {
		matches, err := transport.Search(context.Background(), localTarget(), root, root, "needle", false, limit, time.Second)
		expected := min(3, limit)
		if err != nil || len(matches) != expected {
			t.Fatalf("cap %d: %+v %v", limit, matches, err)
		}
		for j, match := range matches {
			if match.File != name || match.Line != j+1 || match.Text != text {
				t.Errorf("cap %d malformed match %+v", limit, match)
			}
		}
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "grep"), []byte("#!/bin/sh\nprintf '%s\\0001:needle\\n' "+shellQuote(filepath.Join(root, name))+"\nexit 2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := transport.Search(context.Background(), localTarget(), root, root, "needle", false, 100, time.Second); ErrorCode(err) != "SSH_FAILED" || len(got) != 0 {
		t.Errorf("partial failed producer accepted: %+v %v", got, err)
	}
}

func TestWindowsSearchPreservesEmptyTextAndRejectsInvalidRecords(t *testing.T) {
	transport := localSSHShim(t)
	target := localTarget()
	target.Platform = "windows"
	valid := base64.StdEncoding.EncodeToString([]byte(`C:\fixture\sub\valid.txt`))
	out := base64.StdEncoding.EncodeToString([]byte(`C:\outside\file.txt`))
	text := base64.StdEncoding.EncodeToString([]byte("  needle:42:tail  "))
	cases := []struct {
		name, payload string
		limit         int
		wantErr       bool
		wantText      string
	}{
		{"empty text", valid + "\t1\t\r\n", 100, false, ""},
		{"spaces", valid + "\t1\t" + text + "\r\n", 100, false, "  needle:42:tail  "},
		{"unterminated", valid + "\t1\t" + text, 100, true, ""},
		{"invalid path", out + "\t1\t" + text + "\r\n", 100, true, ""},
		{"outside requested subdir", base64.StdEncoding.EncodeToString([]byte(`C:\fixture\other.txt`)) + "\t1\t" + text + "\r\n", 100, true, ""},
		{"invalid UTF8 text", valid + "\t1\t/w==\r\n", 100, true, ""},
		{"empty path", "\t1\t" + text + "\r\n", 100, true, ""},
		{"blank record", valid + "\t1\t" + text + "\r\n\r\n", 100, true, ""},
		{"noncanonical number", valid + "\t01\t" + text + "\r\n", 100, true, ""},

		{"zero line", valid + "\t0\t" + text + "\r\n", 100, true, ""},
		{"over cap", strings.Repeat(valid+"\t1\t"+text+"\r\n", 2), 1, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote(tc.payload)+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			got, err := transport.Search(context.Background(), target, `C:\fixture`, `C:\fixture\sub`, "needle", false, tc.limit, time.Second)
			if tc.wantErr {
				if ErrorCode(err) != "SSH_FAILED" || len(got) != 0 {
					t.Errorf("invalid record accepted: %+v %v", got, err)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].File != "sub/valid.txt" || got[0].Line != 1 || got[0].Text != tc.wantText {
				t.Errorf("incorrect record: %+v %v", got, err)
			}
		})
	}
}

func TestSearchResultFramingRejectsPartialAndAmbiguousPayloads(t *testing.T) {
	const root = "/fixture/project"
	const base = root + "/sub"
	const name = base + "/valid:99:\nfile.txt"
	const next = base + "/second"
	first := name + "\x001:  needle:45:end  \n"
	for _, tc := range []struct {
		name, raw    string
		limit, count int
		valid        bool
	}{
		{"no matches", "\x00", 100, 0, true},
		{"normal", first + "\x00", 100, 1, true},
		{"exact cap", first + "\x00", 1, 1, true},
		{"extra filename proves cap", first + next + "\x00", 1, 1, true},
		{"empty text", name + "\x001:\n\x00", 100, 1, true},
		{"multiple", first + next + "\x002:other\n\x00", 100, 2, true},
		{"empty stdout", "", 100, 0, false},
		{"unterminated filename", name, 100, 0, false},
		{"missing terminal field", first, 100, 0, false},
		{"no LF", name + "\x001:needle\x00", 100, 0, false},
		{"false zero marker", "\x00garbage", 100, 0, false},
		{"partial second", first + next + "\x002:other\n", 100, 0, false},
		{"zero number", name + "\x000:needle\n\x00", 100, 0, false},
		{"negative number", name + "\x00-1:needle\n\x00", 100, 0, false},
		{"overflow number", name + "\x00999999999999999999999:needle\n\x00", 100, 0, false},
		{"noncanonical number", name + "\x0001:needle\n\x00", 100, 0, false},
		{"outside base", root + "/other\x001:needle\n\x00", 100, 0, false},
		{"outside project", root + "-other/sub/file\x001:needle\n\x00", 100, 0, false},
		{"parent component", base + "/../file\x001:needle\n\x00", 100, 0, false},
		{"extra outside at cap", first + "/outside/file\x00", 1, 0, false},
		{"extra bytes at cap", first + next + "\x00garbage", 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePOSIXSearch(tc.raw, root, base, tc.limit)
			if !tc.valid {
				if ErrorCode(err) != "SSH_FAILED" || got != nil {
					t.Errorf("invalid frame accepted: %+v %v", got, err)
				}
				return
			}
			if err != nil || len(got) != tc.count {
				t.Fatalf("result %+v %v", got, err)
			}
			if len(got) > 0 && got[0].File != "sub/valid:99:\nfile.txt" {
				t.Errorf("filename changed: %+v", got)
			}
		})
	}
	// Windows lexical comparison must be independent of the gateway's OS and
	// must not use folded byte offsets or trim whitespace from the result.
	for _, tc := range []struct {
		root, file, want string
		ok               bool
	}{
		{`C:\Fixture\`, `c:\fixture\Sub\file.txt`, "Sub/file.txt", true},
		{`C:\K`, `c:\k\foo.txt`, "foo.txt", true},
		{`\\SERVER\Share\Folder`, `\\server\share\folder\foo.txt`, "foo.txt", true},
		{`C:\Fixture`, `C:\Fixture-Other\foo.txt`, "", false},
		{`C:\Fixture`, `C:\Fixture\..\foo.txt`, "", false},
		{`C:\Fixture`, `D:\Fixture\foo.txt`, "", false},
	} {
		got, ok := searchRelative(tc.root, tc.file, true)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q -> %q %t want %q %t", tc.file, got, ok, tc.want, tc.ok)
		}
	}
	if got, ok := searchRelative("/", "/a:b\\c\n", false); !ok || got != "a:b\\c\n" {
		t.Errorf("root relative %q %t", got, ok)
	}
}

func FuzzParsePOSIXSearch(f *testing.F) {
	f.Add("/fixture/file\x001:needle\n\x00")
	f.Add("/fixture/file\x001:needle\n/fixture/next\x00")
	f.Add("\x00")
	f.Add("broken")
	f.Fuzz(func(t *testing.T, raw string) {
		matches, err := parsePOSIXSearch(raw, "/fixture", "/fixture", 3)
		if err != nil && matches != nil {
			t.Fatal("partial matches on error")
		}
		if len(matches) > 3 {
			t.Fatal("cap exceeded")
		}
		for _, match := range matches {
			if match.File == "" || match.Line <= 0 || strings.HasPrefix(match.File, "/") {
				t.Fatalf("invalid match %+v", match)
			}
		}
	})
}

// Exercise the native producer and the real parser together. Canonical paths
// come from the actual Windows probe, not a TempDir's possible 8.3 spelling.
func TestWindowsSearchResultsWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows search fixture")
	}
	root := filepath.Join(t.TempDir(), "root")
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "file.txt"), []byte("  needle:42:tail  \r\n\r\nend\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(script string) string {
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var diag bytes.Buffer
		cmd.Stderr = &diag
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("PowerShell: %v stderr=%s", err, diag.String())
		}
		return string(out)
	}
	var parseErr error
	root, parseErr = parseCanonicalPath(run(windowsResolveCanonicalPathScript(root)), true)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	sub, parseErr = parseCanonicalPath(run(windowsResolveCanonicalPathScript(sub)), true)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	for _, tc := range []struct {
		name, pattern, text string
		line                int
		regex               bool
	}{
		{"exact text", "needle", "  needle:42:tail  ", 1, false}, {"empty text", "^$", "", 2, true}, {"zero matches", "absent", "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := run(windowsSearchScript(root, sub, tc.pattern, tc.regex, 100))
			got, err := parseWindowsSearch(out, root, sub, 100)
			if tc.line == 0 {
				if err != nil || len(got) != 0 {
					t.Fatalf("no matches %+v %v", got, err)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].File != "sub/file.txt" || got[0].Line != tc.line || got[0].Text != tc.text {
				t.Fatalf("match %+v %v", got, err)
			}
		})
	}
	// Inject an invalid UTF-16 string in an actual producer result; the
	// strict encoder must terminate rather than synthesize a different path.
	for _, field := range []string{"Path", "Line"} {
		pathExpr, lineExpr := powerShellQuote(filepath.Join(sub, "file.txt")), "'needle'"
		if field == "Path" {
			pathExpr = "(" + pathExpr + "+[char]0xD800)"
		} else {
			lineExpr = "[string][char]0xD800"
		}
		prefix := "function Select-String { param($LiteralPath,$Pattern,[switch]$SimpleMatch); [pscustomobject]@{Path=" + pathExpr + ";LineNumber=1;Line=" + lineExpr + "} };"
		args := strings.Fields(buildPowerShellCommand(prefix + windowsSearchScript(root, sub, "needle", false, 100)))
		out, err := exec.Command(args[0], args[1:]...).Output()
		if _, ok := err.(*exec.ExitError); !ok || len(out) != 0 {
			t.Fatalf("invalid UTF-16 %s did not fail closed: %q %v", field, out, err)
		}
	}
}

// Compare the legacy parser on unambiguous records to the strict parser on
// equivalent new frames. This measures parser allocation, not SSH or the Pi.
func BenchmarkSearchResultParsing(b *testing.B) {
	legacyRE := regexp.MustCompile(`^(.*):([0-9]+):(.*)$`)
	for _, count := range []int{1, 100} {
		var old, new strings.Builder
		for i := 1; i <= count; i++ {
			file := fmt.Sprintf("/fixture/sub/file-%d.txt", i)
			text := "needle " + strings.Repeat("x", 180)
			fmt.Fprintf(&old, "%s:%d:%s\n", file, i, text)
			fmt.Fprintf(&new, "%s\x00%d:%s\n", file, i, text)
		}
		new.WriteByte(0)
		b.Run(fmt.Sprintf("%d/legacy", count), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var matches []SearchMatch
				for _, line := range strings.Split(strings.TrimSpace(old.String()), "\n") {
					m := legacyRE.FindStringSubmatch(line)
					if len(m) != 4 {
						continue
					}
					n, err := strconv.Atoi(m[2])
					if err != nil {
						continue
					}
					rel, err := filepath.Rel("/fixture", m[1])
					if err != nil {
						rel = m[1]
					}
					matches = append(matches, SearchMatch{File: filepath.ToSlash(rel), Line: n, Text: m[3]})
				}
				if len(matches) != count {
					b.Fatal("legacy fixture")
				}
			}
		})
		b.Run(fmt.Sprintf("%d/strict", count), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				got, err := parsePOSIXSearch(new.String(), "/fixture", "/fixture/sub", 100)
				if err != nil || len(got) != count {
					b.Fatal("strict fixture")
				}
			}
		})
	}
}
