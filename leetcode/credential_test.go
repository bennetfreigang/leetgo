package leetcode_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"testing"

	"github.com/browserutils/kooky"

	"github.com/j178/leetgo/leetcode"
)

type browserAuthTestClient struct{ leetcode.Client }

func (browserAuthTestClient) BaseURI() string { return "https://leetcode.com" }

type browserAuthTestFinder struct {
	stores []*browserAuthTestStore
}

func (f browserAuthTestFinder) FindCookieStores() kooky.CookieStoreSeq {
	return func(yield func(kooky.CookieStore, error) bool) {
		for _, store := range f.stores {
			if !yield(store, nil) {
				return
			}
		}
	}
}

// Only the CookieStore methods used by browser authentication are implemented.
type browserAuthTestStore struct {
	kooky.CookieStore
	browser string
	profile string
	cookies []*kooky.Cookie
	readErr error
	reads   int
	closes  int
}

func (s *browserAuthTestStore) Browser() string { return s.browser }
func (s *browserAuthTestStore) Profile() string { return s.profile }
func (s *browserAuthTestStore) FilePath() string {
	return "/synthetic/" + s.browser + "/" + s.profile + "/cookies.sqlite"
}
func (s *browserAuthTestStore) Close() error {
	s.closes++
	return nil
}
func (s *browserAuthTestStore) TraverseCookies(filters ...kooky.Filter) kooky.CookieSeq {
	s.reads++
	return func(yield func(*kooky.Cookie, error) bool) {
		for _, cookie := range s.cookies {
			if kooky.FilterCookie(context.Background(), cookie, filters...) {
				if !yield(cookie, nil) {
					return
				}
			}
		}
		if s.readErr != nil {
			_ = yield(nil, s.readErr)
		}
	}
}

// kooky's global finder registry has no unregister/restore API. Use a child
// process so replacing browser finders cannot affect other tests. Every real
// finder imported by leetgo is replaced before authentication is exercised.
func isolatedBrowserAuthTest(t *testing.T, run func()) {
	t.Helper()
	const childEnv = "LEETGO_BROWSER_AUTH_TEST"
	if os.Getenv(childEnv) != t.Name() {
		cmd := exec.Command(os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"="+t.Name())
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated browser-auth test failed: %v\n%s", err, output)
		}
		t.Logf("%s", output)
		return
	}
	for _, browser := range []string{"brave", "chrome", "edge", "firefox", "safari", "zen"} {
		kooky.RegisterFinder(browser, browserAuthTestFinder{})
	}
	run()
}

func syntheticBrowserCookie(name, value string) *kooky.Cookie {
	return &kooky.Cookie{Cookie: http.Cookie{
		Name: name, Value: value, Domain: "leetcode.com", Path: "/",
	}}
}

func addBrowserCredentials(t *testing.T, browsers []string, stores ...*browserAuthTestStore) (*http.Request, error) {
	t.Helper()
	// One finder yields all synthetic stores in order, keeping profile tests
	// deterministic despite kooky's concurrent discovery of registered finders.
	kooky.RegisterFinder("leetgo-test", browserAuthTestFinder{stores: stores})
	provider := leetcode.NewBrowserAuth(browsers)
	provider.(leetcode.NeedClient).SetClient(browserAuthTestClient{})
	req, err := http.NewRequest(http.MethodGet, "https://leetcode.com/graphql", nil)
	if err != nil {
		t.Fatal(err)
	}
	return req, provider.AddCredentials(req)
}

func assertBrowserCredentials(t *testing.T, req *http.Request, session, csrf, clearance string) {
	t.Helper()
	want := map[string]string{
		"LEETCODE_SESSION": session,
		"csrftoken":        csrf,
		"cf_clearance":     clearance,
	}
	if len(req.Cookies()) != len(want) {
		t.Errorf("got %d request cookies, want %d", len(req.Cookies()), len(want))
	}
	for name, value := range want {
		cookie, err := req.Cookie(name)
		if err != nil || cookie.Value != value {
			t.Errorf("missing or incorrect synthetic cookie %s", name)
		}
	}
	if req.Header.Get("x-csrftoken") != csrf {
		t.Error("missing or incorrect CSRF header")
	}
}

func TestBrowserAuthSelectsConfiguredBrowser(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		excluded := &browserAuthTestStore{
			browser: "safari", profile: "excluded",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "excluded-session"),
				syntheticBrowserCookie("csrftoken", "excluded-csrf"),
			},
		}
		otherDomain := syntheticBrowserCookie("LEETCODE_SESSION", "other-domain-session")
		otherDomain.Domain = "example.com"
		selected := &browserAuthTestStore{
			browser: "firefox", profile: "selected",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "synthetic-session"),
				syntheticBrowserCookie("csrftoken", "synthetic-csrf"),
				syntheticBrowserCookie("cf_clearance", "synthetic-clearance"),
				syntheticBrowserCookie("unrelated", "synthetic-unrelated"),
				otherDomain,
			},
		}
		req, err := addBrowserCredentials(t, []string{"firefox"}, excluded, selected)
		if err != nil {
			t.Fatal(err)
		}
		assertBrowserCredentials(t, req, "synthetic-session", "synthetic-csrf", "synthetic-clearance")
		if excluded.reads != 0 || selected.reads != 1 {
			t.Errorf("cookie reads: excluded=%d, selected=%d; want 0 and 1", excluded.reads, selected.reads)
		}
		if excluded.closes != 1 || selected.closes != 1 {
			t.Errorf("store closes: excluded=%d, selected=%d; want 1 each", excluded.closes, selected.closes)
		}
	})
}

func TestBrowserAuthDoesNotFallBackToExcludedBrowser(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		store := &browserAuthTestStore{
			browser: "safari", profile: "excluded",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "excluded-session"),
				syntheticBrowserCookie("csrftoken", "excluded-csrf"),
			},
		}
		req, err := addBrowserCredentials(t, []string{"firefox"}, store)
		if err == nil {
			t.Error("expected an error when the configured browser has no stores")
		}
		if store.reads != 0 || len(req.Cookies()) != 0 {
			t.Error("an excluded browser must not supply credentials")
		}
	})
}

func TestBrowserAuthTriesAllBrowsersWhenUnspecified(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		failed := &browserAuthTestStore{
			browser: "safari", profile: "unreadable", readErr: errors.New("synthetic read error"),
		}
		valid := &browserAuthTestStore{
			browser: "firefox", profile: "valid",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "synthetic-session"),
				syntheticBrowserCookie("csrftoken", "synthetic-csrf"),
			},
		}
		req, err := addBrowserCredentials(t, nil, failed, valid)
		if err != nil {
			t.Fatal(err)
		}
		assertBrowserCredentials(t, req, "synthetic-session", "synthetic-csrf", "")
		if failed.reads != 1 || valid.reads != 1 || failed.closes != 1 || valid.closes != 1 {
			t.Error("both attempted stores must be read and closed")
		}
	})
}

func TestBrowserAuthPropagatesReadError(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		readErr := errors.New("synthetic read error")
		store := &browserAuthTestStore{
			browser: "firefox", profile: "unreadable", readErr: readErr,
		}
		req, err := addBrowserCredentials(t, []string{"firefox"}, store)
		if !errors.Is(err, readErr) {
			t.Errorf("got %v, want the synthetic read error", err)
		}
		if len(req.Cookies()) != 0 || store.closes != 1 {
			t.Error("a failed read must close the store and leave the request unauthenticated")
		}
	})
}

func TestBrowserAuthDoesNotCombineIncompleteStores(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		for _, reverse := range []bool{false, true} {
			name := "session then csrf"
			if reverse {
				name = "csrf then session"
			}
			t.Run(name, func(t *testing.T) {
				sessionOnly := &browserAuthTestStore{
					browser: "firefox", profile: "session-only",
					cookies: []*kooky.Cookie{syntheticBrowserCookie("LEETCODE_SESSION", "profile-a-session")},
				}
				csrfOnly := &browserAuthTestStore{
					browser: "firefox", profile: "csrf-only",
					cookies: []*kooky.Cookie{syntheticBrowserCookie("csrftoken", "profile-b-csrf")},
				}
				stores := []*browserAuthTestStore{sessionOnly, csrfOnly}
				if reverse {
					stores[0], stores[1] = stores[1], stores[0]
				}
				req, err := addBrowserCredentials(t, []string{"firefox"}, stores...)
				if err == nil {
					t.Error("incomplete stores must not authenticate by combining their cookies")
				}
				if len(req.Cookies()) != 0 || req.Header.Get("x-csrftoken") != "" {
					t.Error("incomplete stores must leave the request unauthenticated")
				}
			})
		}
	})
}

func TestBrowserAuthDoesNotCarryClearanceBetweenStores(t *testing.T) {
	isolatedBrowserAuthTest(t, func() {
		incomplete := &browserAuthTestStore{
			browser: "firefox", profile: "incomplete",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "profile-a-session"),
				syntheticBrowserCookie("cf_clearance", "profile-a-clearance"),
			},
		}
		complete := &browserAuthTestStore{
			browser: "firefox", profile: "complete",
			cookies: []*kooky.Cookie{
				syntheticBrowserCookie("LEETCODE_SESSION", "profile-b-session"),
				syntheticBrowserCookie("csrftoken", "profile-b-csrf"),
			},
		}
		req, err := addBrowserCredentials(t, []string{"firefox"}, incomplete, complete)
		if err != nil {
			t.Fatal(err)
		}
		assertBrowserCredentials(t, req, "profile-b-session", "profile-b-csrf", "")
	})
}
