package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "option.cfg")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSplitConfigArgs(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"newlines as whitespace", "-d\n  192.0.2.11:7777\r\n\t8888\n", []string{"-d", "192.0.2.11:7777", "8888"}},
		{"double quotes", `-cert="/a b/c.pem" x`, []string{"-cert=/a b/c.pem", "x"}},
		{"single quotes", `-user='u:p w'`, []string{"-user=u:p w"}},
		{"adjacent quoted parts", `a"b c"'d"e'f`, []string{`ab cd"ef`}},
		{"empty quoted token", `a "" b`, []string{"a", "", "b"}},
		{"backslash and hash literal", "#x a\\\nb", []string{"#x", `a\`, "b"}},
		{"quote spans newline", "\"a\nb\"", []string{"a\nb"}},
		{"double quote escapes", `"a\"b\\c"`, []string{`a"b\c`}},
		{"double quote other backslash literal", `"C:\dir\n"`, []string{`C:\dir\n`}},
		{"double quote escaped backslash before close", `"a\\" b`, []string{`a\`, "b"}},
		{"single quote no escapes", `'a\b\\' c`, []string{`a\b\\`, "c"}},
		{"single quote cannot escape quote", `'a\' b`, []string{`a\`, "b"}},
		{"unquoted backslash literal", `a\"b c"`, []string{`a\b c`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := splitConfigArgs(tt.in)
			if err != nil {
				t.Fatalf("splitConfigArgs(%q) error: %v", tt.in, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitConfigArgs(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}

	if _, err := splitConfigArgs("a\n\"b c"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("unterminated quote: err = %v, want error mentioning line 2", err)
	}
	if _, err := splitConfigArgs(`"a\"`); err == nil || !strings.Contains(err.Error(), "unterminated") {
		t.Errorf("escaped closing quote: err = %v, want unterminated error", err)
	}
}

func TestParseAllConfigFile(t *testing.T) {
	t.Run("single group across lines", func(t *testing.T) {
		p := writeCfg(t, "-d\n192.0.2.11:7777\n8888/udp\n")
		cfgs, err := ParseAll([]string{"-C", p})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfgs) != 1 || cfgs[0].Target.Addr != "192.0.2.11:7777" || !cfgs[0].Listen.UDP {
			t.Fatalf("ParseAll = %+v", cfgs)
		}
	})

	t.Run("multiple groups", func(t *testing.T) {
		p := writeCfg(t, "192.0.2.11:7777 8888\n--\n192.0.2.11:5555 6666\n")
		cfgs, err := ParseAll([]string{"-C", p})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfgs) != 2 {
			t.Fatalf("got %d configs, want 2", len(cfgs))
		}
	})

	t.Run("-version from file", func(t *testing.T) {
		p := writeCfg(t, "-version\n")
		cfgs, err := ParseAll([]string{"-C", p})
		if err != nil || len(cfgs) != 1 || cfgs[0].Mode != ModeVersion {
			t.Fatalf("ParseAll = %+v, %v", cfgs, err)
		}
	})

	errTests := []struct {
		name    string
		args    func(p string) []string
		content string
		wantErr string
	}{
		{"other option before -C", func(p string) []string { return []string{"-d", "-C", p} }, "192.0.2.11:7777 8888", "cannot be combined"},
		{"positional after -C", func(p string) []string { return []string{"-C", p, "8888"} }, "192.0.2.11:7777 8888", "cannot be combined"},
		{"-C in -- group", func(p string) []string { return []string{"192.0.2.11:7777", "8888", "--", "-C", p} }, "", "cannot be combined"},
		{"-C without file", func(string) []string { return []string{"-C"} }, "", "cannot be combined"},
		{"-C inside file", func(p string) []string { return []string{"-C", p} }, "-C other.cfg", "cannot be used inside a config file"},
		{"quoted -C inside file", func(p string) []string { return []string{"-C", p} }, `"-C" other.cfg`, "cannot be used inside a config file"},
		{"empty file", func(p string) []string { return []string{"-C", p} }, "\n  \n", "contains no arguments"},
		{"unterminated quote", func(p string) []string { return []string{"-C", p} }, `-cert="x 192.0.2.11:7777 8888`, "unterminated"},
		{"missing file", func(p string) []string { return []string{"-C", p + ".missing"} }, "", "-C:"},
		{"invalid args in file", func(p string) []string { return []string{"-C", p} }, "192.0.2.11:7777", "expected exactly 2 positional arguments"},
	}
	for _, tt := range errTests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeCfg(t, tt.content)
			_, err := ParseAll(tt.args(p))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
