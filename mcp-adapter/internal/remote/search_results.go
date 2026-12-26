package remote

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

func invalidSearchResponse() error {
	return NewError("SSH_FAILED", "Search failed or returned incomplete or invalid results; check the search pattern and directory", 0)
}

// POSIX producer writes filename NUL line-number:content LF, repeated,
// followed by an empty NUL field only if grep exits 0 (matches) or 1 (none).
// At the entry cap an additional nonempty filename is sufficient evidence;
// head -z can then close the pipe without waiting for full enumeration.
func parsePOSIXSearch(stdout, projectRoot, searchRoot string, limit int) ([]SearchMatch, error) {
	file, rest, found := strings.Cut(stdout, "\x00")
	if !found {
		return nil, invalidSearchResponse()
	}
	if file == "" {
		if rest != "" {
			return nil, invalidSearchResponse()
		}
		return nil, nil
	}
	var matches []SearchMatch
	for {
		frame, remaining, complete := strings.Cut(rest, "\x00")
		if !complete {
			return nil, invalidSearchResponse()
		}
		line, nextFile, separated := strings.Cut(frame, "\n")
		if !separated {
			return nil, invalidSearchResponse()
		}
		number, text, hasNumber := strings.Cut(line, ":")
		n, validLine := searchLineNumber(number)
		rel, validPath := searchMatchPath(projectRoot, searchRoot, file, false)
		if !hasNumber || !validLine || !validPath || !utf8.ValidString(text) || len(matches) >= limit {
			return nil, invalidSearchResponse()
		}
		matches = append(matches, SearchMatch{File: rel, Line: n, Text: text})
		if nextFile == "" {
			if remaining != "" {
				return nil, invalidSearchResponse()
			}
			return matches, nil
		}
		if len(matches) == limit {
			if _, ok := searchMatchPath(projectRoot, searchRoot, nextFile, false); !ok || remaining != "" {
				return nil, invalidSearchResponse()
			}
			return matches, nil
		}
		file, rest = nextFile, remaining
	}
}

func parseWindowsSearch(stdout, projectRoot, searchRoot string, limit int) ([]SearchMatch, error) {
	var matches []SearchMatch
	for stdout != "" {
		line, rest, complete := strings.Cut(stdout, "\n")
		if !complete || len(matches) >= limit {
			return nil, invalidSearchResponse()
		}
		stdout = rest
		fields := strings.SplitN(strings.TrimSuffix(line, "\r"), "\t", 3)
		if len(fields) != 3 {
			return nil, invalidSearchResponse()
		}
		path, err := base64.StdEncoding.Strict().DecodeString(fields[0])
		if err != nil || !utf8.Valid(path) {
			return nil, invalidSearchResponse()
		}
		text, err := base64.StdEncoding.Strict().DecodeString(fields[2])
		if err != nil || !utf8.Valid(text) {
			return nil, invalidSearchResponse()
		}
		n, validLine := searchLineNumber(fields[1])
		rel, validPath := searchMatchPath(projectRoot, searchRoot, string(path), true)
		if !validLine || !validPath {
			return nil, invalidSearchResponse()
		}
		matches = append(matches, SearchMatch{File: rel, Line: n, Text: string(text)})
	}
	return matches, nil
}

func searchLineNumber(value string) (int, bool) {
	n, err := strconv.Atoi(value)
	return n, err == nil && n > 0 && strconv.Itoa(n) == value
}

// Search results must name an actual child of both requested lexical scopes.
// Compare Windows case-insensitively by component and preserve the returned
// spelling. POSIX backslashes, colons and newlines are ordinary filename bytes.
func searchMatchPath(projectRoot, searchRoot, file string, windows bool) (string, bool) {
	relative, ok := searchRelative(projectRoot, file, windows)
	if !ok {
		return "", false
	}
	if searchRoot != projectRoot {
		if _, ok := searchRelative(searchRoot, file, windows); !ok {
			return "", false
		}
	}
	return relative, true
}

func searchRelative(root, file string, windows bool) (string, bool) {
	if !utf8.ValidString(file) || strings.IndexByte(file, 0) >= 0 {
		return "", false
	}
	if windows {
		root = strings.ReplaceAll(root, "\\", "/")
		file = strings.ReplaceAll(file, "\\", "/")
	}
	root = strings.TrimRight(root, "/")
	rel := file
	if !windows {
		if !strings.HasPrefix(file, root) || len(file) <= len(root) || file[len(root)] != '/' {
			return "", false
		}
		rel = file[len(root)+1:]
	} else {
		// Compare components, not byte offsets: Unicode case folding can
		// change the number of UTF-8 bytes in a component.
		for {
			component, rest, more := strings.Cut(root, "/")
			actual, remainder, ok := strings.Cut(rel, "/")
			if !ok || !strings.EqualFold(component, actual) {
				return "", false
			}
			rel = remainder
			if !more {
				break
			}
			root = rest
		}
	}
	for remainder := rel; ; {
		component, rest, more := strings.Cut(remainder, "/")
		if component == "" || component == "." || component == ".." {
			return "", false
		}
		if !more {
			return rel, true
		}
		remainder = rest
	}
}
