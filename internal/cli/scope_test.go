package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScopeImport(t *testing.T) {
	base := setup(t)
	run := func(want int, stdin string, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := orca(t, stdin, append(base[:2:2], append([]string{"scope"}, args...)...)...)
		if code != want {
			t.Fatalf("orca scope %v exited with %d, want %d\n%s%s", args, code, want, out, errOut)
		}
		return out, errOut
	}
	const header = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\n"
	const first = header + "example.com,URL,,true,true\n*.example.com,WILDCARD,Be careful.,true,true\nadmin.example.com,URL,,false,false\napp.example.org,URL,,false,true\ncom.example,GOOGLE_PLAY_APP_ID,,true,true\n"

	out, _ := run(0, first, "import", "--program", "acme", "--dry-run", "-")
	for _, want := range []string{"+ include *.example.com", "+ exclude admin.example.com", "skipped com.example", "instructions for 1", "dry run"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if _, msg := run(exitFailure, "", "list", "--program", "acme"); msg == "" {
		t.Error("a dry run created the program")
	}
	run(0, first, "import", "--program", "acme", "-")
	run(0, "", "check", "--program", "acme", "https://www.example.com/")
	run(exitScope, "", "check", "--program", "acme", "https://admin.example.com/")
	if out, _ := run(0, first, "import", "--program", "acme", "-"); !strings.Contains(out, "already says that") {
		t.Errorf("a second import changed something:\n%s", out)
	}

	// An exclusion that cannot be kept stops everything.
	if _, msg := run(exitUsage, header+"new.example.net,URL,,true,true\nadmin-*.example.net,WILDCARD,,false,false\n", "import", "--program", "acme", "-"); !strings.Contains(msg, "admin-*.example.net") {
		t.Errorf("no reason in %q", msg)
	}
	out, _ = run(0, "example.com\n!https://example.com/logout*\n", "--json", "import", "--program", "acme", "--replace", "-")
	var r imported
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Revision != 2 || len(r.Added) != 1 || len(r.Removed) != 3 {
		t.Errorf("%+v %v", r, err)
	}
	run(exitScope, "", "check", "--program", "acme", "https://example.com/logout.php")
	run(0, "", "remove", "--program", "acme", "https://example.com/logout*")
	run(0, "", "check", "--program", "acme", "https://example.com/logout.php")

	out, _ = run(0, "", "history", "--program", "acme")
	for _, want := range []string{"Revision 1, ", "Revision 3, ", "- exclude admin.example.com", "- exclude https://example.com/logout*"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	run(exitUsage, "", "import", "--program", "acme", "/does/not/exist")
	run(exitUsage, "example.com", "import", "--program", "../x", "-")
}
