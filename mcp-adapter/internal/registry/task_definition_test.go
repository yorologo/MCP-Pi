package registry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestTaskPersistenceRejectsUnrepresentableArguments(t *testing.T) {
	for _, tc := range []struct{ name, arg string }{
		{"NUL", "private-fixture\x00"}, {"invalid UTF8", string([]byte{0xff})}, {"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, ctx := seededStore(t)
			original, err := store.GetProject(ctx, "t", "p", true)
			if err != nil {
				t.Fatal(err)
			}
			task := Task{Argv: []string{"echo", tc.arg}, Timeout: 30, Enabled: true}
			if err := store.AddTask(ctx, "t", "p", "new-task", task); err == nil {
				t.Error("invalid add accepted")
			}
			if err := store.UpdateTask(ctx, "t", "p", "check", task); err == nil {
				t.Error("invalid update accepted")
			}
			after, err := store.GetProject(ctx, "t", "p", true)
			if err != nil || !reflect.DeepEqual(after.Tasks, original.Tasks) {
				t.Errorf("invalid mutation changed original: %v", err)
			}
		})
	}
}

func TestDecodeTaskArgvUnicodeAndValidation(t *testing.T) {
	for _, raw := range []string{`["echo","\ud800"]`, `["echo","\udc00"]`, `["echo","\ud800\u0041"]`, `["echo","\ud800\ud800"]`, `["echo",true]`, `["echo",1]`, `{"argv":["echo"]}`, `["echo"] ["other"]`, `["echo"`, "", `["echo","` + string([]byte{0xff}) + `"]`} {
		if _, err := DecodeTaskArgv(raw); err == nil {
			t.Errorf("invalid JSON decoded: %q", raw)
		}
	}
	for _, raw := range []string{`null`, `[]`, `["echo",null]`, `["", "ok"]`, `["echo","\u0000"]`} {
		argv, err := DecodeTaskArgv(raw)
		if err != nil {
			t.Fatalf("recoverable JSON failed to decode: %v", err)
		}
		if err := (Task{Argv: argv, Timeout: 30}).ValidateDefinition(); err == nil {
			t.Errorf("damaged task valid: %q", raw)
		}
	}
	raw := ` ["echo","你好","\ud83d\ude00","�","\uFFFD","\\u0000"," a b ","a'b","\t"] `
	want := []string{"echo", "你好", "😀", "�", "�", `\u0000`, " a b ", "a'b", "	"}
	argv, err := DecodeTaskArgv(raw)
	if err != nil || !reflect.DeepEqual(argv, want) {
		t.Fatalf("valid Unicode changed: %#v %v", argv, err)
	}
	store, ctx := seededStore(t)
	for _, timeout := range []int{0, 1, 3600} {
		if err := store.UpdateTask(ctx, "t", "p", "check", Task{Argv: argv, Timeout: timeout, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		project, err := store.GetProject(ctx, "t", "p", true)
		if err != nil {
			t.Fatal(err)
		}
		expected := timeout
		if timeout == 0 {
			expected = 30
		}
		if got := project.Tasks["check"]; got.Timeout != expected || !reflect.DeepEqual(got.Argv, want) {
			t.Fatalf("round trip changed task: %+v", got)
		}
	}
}

func BenchmarkTaskArgumentDecode(b *testing.B) {
	// Compare the old reader with the strict reader plus admission validation.
	for _, size := range []int{3, 200} {
		raw := strings.TrimSuffix("["+strings.Repeat(`"fixture argument",`, size), ",") + "]"
		b.Run(fmt.Sprintf("%d/legacy", size), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var argv []string
				if err := json.Unmarshal([]byte(raw), &argv); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("%d/strict", size), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				argv, err := DecodeTaskArgv(raw)
				if err != nil {
					b.Fatal(err)
				}
				if err := (Task{Argv: argv, Timeout: 30}).ValidateDefinition(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
