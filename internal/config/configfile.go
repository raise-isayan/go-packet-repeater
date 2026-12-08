package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// expandConfigFile resolves "-C <file>" into the argument list stored in
// <file>. args without any "-C" token are returned unchanged.
//
// -C must be the only option on the command line: args must be exactly
// ["-C", <file>]. The file holds arguments in the same syntax as the
// command line (including "--" groups); see splitConfigArgs for how it is
// tokenized. The file itself may not contain -C.
func expandConfigFile(args []string) ([]string, error) {
	idx := -1
	for i, a := range args {
		if a == "-C" {
			idx = i
			break
		}
	}
	if idx < 0 {
		return args, nil
	}
	if idx != 0 || len(args) != 2 {
		return nil, errors.New("-C <file> cannot be combined with any other argument")
	}

	path := args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("-C: %w", err)
	}
	fileArgs, err := splitConfigArgs(string(data))
	if err != nil {
		return nil, fmt.Errorf("-C %s: %w", path, err)
	}
	for _, a := range fileArgs {
		if a == "-C" {
			return nil, fmt.Errorf("-C %s: -C cannot be used inside a config file", path)
		}
	}
	if len(fileArgs) == 0 {
		return nil, fmt.Errorf("-C %s: config file contains no arguments", path)
	}
	return fileArgs, nil
}

// splitConfigArgs tokenizes a config file's contents. Tokens are separated
// by whitespace (spaces, tabs, and newlines alike, so arguments may be
// broken across lines freely). A "..." or '...' quoted section keeps
// whitespace as part of the token, and may be adjacent to unquoted text
// (a"b c"d -> `ab cd`), as in a shell.
//
// Inside '...' everything up to the next ' is literal, '\' included.
// Inside "...", \" stands for " and \\ for \; a '\' before any other
// character is kept as is (so "C:\dir" stays `C:\dir`). Outside quotes
// there are no escapes. There are no comments, line continuations, or
// variable expansion: '#' and an unquoted '\' are ordinary characters.
func splitConfigArgs(s string) ([]string, error) {
	var (
		toks    []string
		cur     strings.Builder
		inTok   bool
		quote   rune
		quoteAt int
		line    = 1
	)
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r == '\n' {
			line++
		}
		switch {
		case quote == '"' && r == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\'):
			i++
			cur.WriteRune(rs[i])
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, quoteAt, inTok = r, line, true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inTok {
				toks = append(toks, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated %c quote starting on line %d", quote, quoteAt)
	}
	if inTok {
		toks = append(toks, cur.String())
	}
	return toks, nil
}
