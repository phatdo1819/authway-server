package core

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/phatdo1819/authway-server/internal/secret"
	"github.com/phatdo1819/authway-server/internal/store"
	"github.com/phatdo1819/authway-server/internal/totp"
)

// The password checks of the web UI wait for the turn of its hashes, which its logins take too: however many an
// administrator sends, the other slot of the hashing stays for the logins of the VPN, which never wait for that turn.
func TestWebHashesTakeTurns(t *testing.T) {
	f := setup(t)
	id := f.admin()
	server := f.server(store.AuthPassword)
	peer := f.peer(server, f.user("alice"))
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	// a failure gives the turn back too: the other tests need it
	defer free()
	go secret.Shared(nil, func() {
		close(held)
		<-release
	})
	<-held
	checked := make(chan error, 1)
	go func() {
		_, err := f.s.StartAdminTOTP(id, "Admin password 1")
		checked <- err
	}()
	f.handshake(peer, "203.0.113.5")
	logged := make(chan Answer, 1)
	start := time.Now()
	go func() {
		logged <- f.s.Login(netip.MustParseAddr(peer.Address), "10.8.0.1", LoginRequest{Username: peer.Username, Password: "Secret,1234"})
	}()
	select {
	case answer := <-logged:
		if answer.Status != 200 {
			t.Fatalf("a login of the VPN: %+v", answer)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a login of the VPN waits for the turn of the web UI")
	}
	// the check started first: out of its turn, it would be done within the time of another hash
	select {
	case err := <-checked:
		t.Fatalf("a password check of the web UI ran out of its turn: %v", err)
	case <-time.After(max(2*time.Since(start), 500*time.Millisecond)):
	}
	free()
	if err := <-checked; err != nil {
		t.Fatalf("the check, in its turn: %v", err)
	}
}

func refusedCode(t *testing.T, err error) string {
	t.Helper()
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("not refused: %v", err)
	}
	return refused.Code
}

func TestPasswordPolicy(t *testing.T) {
	policy := PasswordPolicy{MinLength: 10, RequireLower: true, RequireUpper: true, RequireDigit: true, RequireSymbol: true}
	for _, test := range []struct{ password, username, code string }{
		{"Short,1a", "bob", "too_short"},
		{"NOLOWER,1234", "bob", "needs_lower"},
		{"noupper,1234", "bob", "needs_upper"},
		{"NoDigits,abc", "bob", "needs_digit"},
		{"NoSymbol1234", "bob", "needs_symbol"},
		{"Xx,1alice2345", "alice", "contains_username"},
		{"Xx,1ALICE2345", "Alice", "contains_username"},
		// two letters are not a username to look for
		{"Xx,1al2345678", "al", ""},
		{"Mật,khẩu1234", "bob", ""},
		{"Secret,1234", "alice", ""},
	} {
		if code := policy.check(test.password, test.username, 0); code != test.code {
			t.Errorf("%q: %q, not %q", test.password, code, test.code)
		}
	}
	if code := policy.check("Secret,1234", "bob", AdminMinPassword); code != "too_short" {
		t.Errorf("an administrator with 11 characters: %q", code)
	}

	f := setup(t)
	admin := f.admin()
	if _, err := f.s.CreateUser(testActor, UserInput{Username: "bob", Password: "lowercase only"}); fields(t, err)["password"] != "needs_upper" {
		t.Fatalf("the default policy: %v", err)
	}
	minimum := 7
	if _, err := f.s.SetSettings(Actor{ID: admin}, SettingsInput{PasswordPolicy: &PasswordPolicy{MinLength: minimum}}); fields(t, err)["min_length"] != "invalid" {
		t.Fatalf("a policy below 8: %v", err)
	}
	settings, err := f.s.SetSettings(Actor{ID: admin}, SettingsInput{PasswordPolicy: &PasswordPolicy{MinLength: 14, RequireSymbol: true}})
	if err != nil || settings.PasswordPolicy.MinLength != 14 || settings.PasswordPolicy.RequireUpper || settings.PublicHost != "vpn.example.com" {
		t.Fatalf("saved: %+v %v", settings, err)
	}
	if _, err := f.s.CreateUser(testActor, UserInput{Username: "bob", Password: "only lowercase but long"}); err != nil {
		t.Fatalf("the new policy: %v", err)
	}
	if _, err := f.s.CreateUser(testActor, UserInput{Username: "carol", Password: "no symbol at all1"}); err != nil {
		t.Fatalf("a space is a symbol: %v", err)
	}
	if _, err := f.s.CreateUser(testActor, UserInput{Username: "dave", Password: "nosymbolatall12"}); fields(t, err)["password"] != "needs_symbol" {
		t.Fatalf("no symbol: %v", err)
	}
}

// admin returns the first administrator, with the password "Admin password 1"
func (f *fixture) admin() int64 {
	f.t.Helper()
	if _, err := f.s.EnsureAdmin("admin", "Admin password 1"); err != nil {
		f.t.Fatal(err)
	}
	admin, ok := f.s.AdminLogin("admin", "Admin password 1")
	if !ok {
		f.t.Fatal("no first administrator")
	}
	return admin.ID
}

func TestAdminRoles(t *testing.T) {
	f := setup(t)
	first := f.admin()
	if _, setup, _ := f.s.AdminAccess(first); setup != "" {
		t.Fatalf("a password given in the environment must change: %q", setup)
	}
	if _, err := f.s.CreateAdmin(Actor{ID: first}, AdminInput{Username: "bob", Role: "root", Password: "Blue river 1234"}); fields(t, err)["role"] != "invalid" {
		t.Fatalf("a role that doesn't exist: %v", err)
	}
	if _, err := f.s.CreateAdmin(Actor{ID: first}, AdminInput{Username: "bob", Role: store.RoleOperator, Password: "Bob,pass1"}); fields(t, err)["password"] != "too_short" {
		t.Fatalf("an administrator with less than 12 characters: %v", err)
	}
	bob, err := f.s.CreateAdmin(Actor{ID: first}, AdminInput{Username: "bob", FullName: "Bob", Role: store.RoleOperator, Password: "Blue river 1234"})
	if err != nil || !bob.MustChangePassword || bob.Role != store.RoleOperator {
		t.Fatalf("add: %+v %v", bob, err)
	}
	if _, err := f.s.CreateAdmin(Actor{ID: first}, AdminInput{Username: "BOB", Role: store.RoleViewer, Password: "Blue river 1234"}); fields(t, err)["username"] != "taken" {
		t.Fatalf("the same name: %v", err)
	}
	if _, setup, _ := f.s.AdminAccess(bob.ID); setup != SetupPassword {
		t.Fatalf("a password chosen by another: %q", setup)
	}
	if err := f.s.ChangeAdminPassword(Actor{ID: bob.ID}, "Blue river 1234", "Blue river 1234"); fields(t, err)["password"] != "same" {
		t.Fatalf("the same password again: %v", err)
	}
	if err := f.s.ChangeAdminPassword(Actor{ID: bob.ID}, "Blue river 1234", "Blue river 12345"); err != nil {
		t.Fatal(err)
	}
	if _, setup, _ := f.s.AdminAccess(bob.ID); setup != "" {
		t.Fatalf("after the change: %q", setup)
	}

	// the last administrator stays, and nobody changes their own role
	if _, err := f.s.UpdateAdmin(Actor{ID: first}, first, AdminInput{Role: store.RoleViewer}); fields(t, err)["role"] != "own_account" {
		t.Fatalf("its own role: %v", err)
	}
	if _, err := f.s.UpdateAdmin(Actor{ID: first}, first, AdminInput{Role: store.RoleAdmin, Disabled: true}); fields(t, err)["disabled"] != "own_account" {
		t.Fatalf("disables itself: %v", err)
	}
	if err := f.s.DeleteAdmin(Actor{ID: first}, first); refusedCode(t, err) != "own_account" {
		t.Fatalf("deletes itself: %v", err)
	}
	if _, err := f.s.UpdateAdmin(Actor{ID: first}, bob.ID, AdminInput{Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.UpdateAdmin(Actor{ID: bob.ID}, first, AdminInput{Role: store.RoleViewer}); err != nil {
		t.Fatalf("another administrator is left: %v", err)
	}
	if _, err := f.s.UpdateAdmin(Actor{ID: bob.ID}, first, AdminInput{Role: store.RoleAdmin, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.AdminAccess(first); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a disabled administrator gets in: %v", err)
	}
	if err := f.s.DeleteAdmin(Actor{ID: first}, bob.ID); refusedCode(t, err) != "last_admin" {
		t.Fatalf("deletes the last active administrator: %v", err)
	}
	if err := f.s.ResetAdminPassword(Actor{ID: bob.ID}, first, "Reset password 1"); err != nil {
		t.Fatal(err)
	}
	if admin, setup, _ := f.s.AdminAccess(bob.ID); setup != "" || admin.Role != store.RoleAdmin {
		t.Fatalf("bob: %q %+v", setup, admin)
	}
	if err := f.s.DeleteAdmin(Actor{ID: bob.ID}, first); err != nil {
		t.Fatal(err)
	}
	list, _ := f.s.Admins()
	if len(list) != 1 || list[0].Username != "bob" {
		t.Fatalf("left: %+v", list)
	}
	events, _ := f.s.Events(50)
	kinds := map[string]int{}
	for _, event := range events {
		kinds[event.Kind]++
	}
	if kinds["admin_added"] != 1 || kinds["admin_changed"] != 3 || kinds["admin_deleted"] != 1 || kinds["admin_password_reset"] != 1 {
		t.Fatalf("events: %v", kinds)
	}
}

func TestAdminTOTP(t *testing.T) {
	f := setup(t)
	admin := f.admin()
	required := true
	if _, err := f.s.SetSettings(Actor{ID: admin}, SettingsInput{RequireAdminMFA: &required}); fields(t, err)["require_admin_mfa"] != "enroll_first" {
		t.Fatalf("required by an administrator without one: %v", err)
	}
	if err := f.s.ConfirmAdminTOTP(Actor{ID: admin}, "123456"); refusedCode(t, err) != "setup_expired" {
		t.Fatalf("a confirmation without a setup: %v", err)
	}
	// a session alone can't put an authenticator on the account: the password is asked
	if _, err := f.s.StartAdminTOTP(admin, "wrong password"); fields(t, err)["password"] != "wrong" {
		t.Fatalf("a setup without the password: %v", err)
	}
	setup, err := f.s.StartAdminTOTP(admin, "Admin password 1")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.ConfirmAdminTOTP(Actor{ID: admin}, "000000"); fields(t, err)["code"] != "wrong_code" {
		t.Fatalf("a wrong code: %v", err)
	}
	code, _ := totp.Code(setup.Secret, uint64(f.clock.now.Unix()/30))
	if err := f.s.ConfirmAdminTOTP(Actor{ID: admin}, code); err != nil {
		t.Fatal(err)
	}
	if f.s.CheckAdminCode(admin, code) {
		t.Fatal("the code of the setup works again at login")
	}
	f.clock.advance(30 * time.Second)
	code, _ = totp.Code(setup.Secret, uint64(f.clock.now.Unix()/30))
	if !f.s.CheckAdminCode(admin, code) || f.s.CheckAdminCode(admin, code) {
		t.Fatal("a code works not once")
	}
	if _, err := f.s.SetSettings(Actor{ID: admin}, SettingsInput{RequireAdminMFA: &required}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RemoveOwnAdminTOTP(Actor{ID: admin}, "Admin password 1"); refusedCode(t, err) != "mfa_required" {
		t.Fatalf("removed while required: %v", err)
	}
	bob, err := f.s.CreateAdmin(Actor{ID: admin}, AdminInput{Username: "bob", Role: store.RoleViewer, Password: "Blue river 1234"})
	if err != nil {
		t.Fatal(err)
	}
	f.s.ChangeAdminPassword(Actor{ID: bob.ID}, "Blue river 1234", "Blue river 12345")
	if _, setup, _ := f.s.AdminAccess(bob.ID); setup != SetupMFA {
		t.Fatalf("without an authenticator while required: %q", setup)
	}
	if err := f.s.RemoveAdminTOTP(Actor{ID: admin}, admin); refusedCode(t, err) != "own_account" {
		t.Fatalf("removes its own one the other way: %v", err)
	}
	if err := f.s.RemoveAdminTOTP(Actor{ID: bob.ID}, admin); err != nil {
		t.Fatal(err)
	}
	if _, setup, _ := f.s.AdminAccess(admin); setup != SetupMFA {
		t.Fatalf("after the removal: %q", setup)
	}
	// a setup is good for 10 minutes
	if _, err := f.s.StartAdminTOTP(admin, "Admin password 1"); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(11 * time.Minute)
	if err := f.s.ConfirmAdminTOTP(Actor{ID: admin}, "123456"); refusedCode(t, err) != "setup_expired" {
		t.Fatalf("an old setup: %v", err)
	}
}

// The failed logins keep a username only when it's the one of an administrator: what's typed can be a password, and
// every role reads the events.
func TestAdminLoginFailedEvent(t *testing.T) {
	f := setup(t)
	f.admin()
	if known := f.s.AdminLoginFailed("Admin password 1", "192.0.2.1", "wrong username or password"); known != "" {
		t.Fatalf("an unknown username is kept: %q", known)
	}
	if known := f.s.AdminLoginFailed(" ADMIN ", "192.0.2.1", "wrong username or password"); known != "admin" {
		t.Fatalf("the username of an administrator: %q", known)
	}
	events, _ := f.s.Events(10)
	if len(events) != 2 || events[0].Username != "admin" || events[1].Username != "" || events[1].Detail != "unknown username" {
		t.Fatalf("events: %+v", events)
	}
	for _, event := range events {
		if event.Detail == "Admin password 1" || event.Username == "Admin password 1" {
			t.Fatalf("the typed text is in the events: %+v", event)
		}
	}
}

// holdHashes holds the turn of the hashes of the web UI: a request that comes to one says so on waiting, then waits
// until the end of the test, or release.
func holdHashes(t *testing.T) (waiting <-chan struct{}, release func()) {
	t.Helper()
	arrived := make(chan struct{}, 16)
	gate := make(chan struct{})
	saved := shared
	shared = func(done <-chan struct{}, fn func()) bool {
		arrived <- struct{}{}
		<-gate
		return saved(done, fn)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() {
		release()
		shared = saved
	})
	return arrived, release
}

// A request that checks a password or hashes one out of the lock checks again, once it has the lock, what it relied
// on: a backup restored meanwhile gives its id to another administrator or user, and the password checked, the role
// or the account can change.
func TestChecksAfterTheHash(t *testing.T) {
	// while the request waits for its hash, change runs; then the request ends with its error
	during := func(t *testing.T, request func() error, change func()) error {
		t.Helper()
		waiting, release := holdHashes(t)
		done := make(chan error, 1)
		go func() { done <- request() }()
		<-waiting
		change()
		release()
		return <-done
	}
	restored := func(f *fixture) func() {
		return func() {
			f.s.mu.Lock()
			f.s.generation++
			f.s.mu.Unlock()
		}
	}
	t.Run("own password changed meanwhile", func(t *testing.T) {
		f := setup(t)
		id := f.admin()
		other, err := secret.HashPassword("Another password 1")
		if err != nil {
			t.Fatal(err)
		}
		err = during(t, func() error {
			return f.s.ChangeAdminPassword(Actor{ID: id}, "Admin password 1", "New password 456")
		}, func() {
			f.s.mu.Lock()
			defer f.s.mu.Unlock()
			if err := f.db.Q().SetAdminPassword(id, other, false, f.clock.now.Unix()); err != nil {
				t.Fatal(err)
			}
		})
		if fields(t, err)["current"] != "wrong" {
			t.Errorf("the password checked was replaced: %v", err)
		}
		if _, ok := f.s.AdminLogin("admin", "Another password 1"); !ok {
			t.Error("the password set meanwhile was replaced")
		}
	})
	t.Run("a backup restored meanwhile", func(t *testing.T) {
		f := setup(t)
		id := f.admin()
		bob, err := f.s.CreateAdmin(Actor{ID: id}, AdminInput{Username: "bob", Role: store.RoleOperator, Password: "Blue river 1234"})
		if err != nil {
			t.Fatal(err)
		}
		err = during(t, func() error { return f.s.ResetAdminPassword(Actor{ID: id}, bob.ID, "Green field 5678") }, restored(f))
		if !errors.Is(err, ErrStale) {
			t.Errorf("reset of a password: %v", err)
		}
		user := f.user("alice")
		err = during(t, func() error {
			_, err := f.s.UpdateUser(Actor{ID: id}, user.ID, UserInput{Username: "alice", Password: "Green field 5678"})
			return err
		}, restored(f))
		if !errors.Is(err, ErrStale) {
			t.Errorf("a user's password: %v", err)
		}
		err = during(t, func() error {
			_, err := f.s.CreateUser(Actor{ID: id}, UserInput{Username: "dave", Password: "Green field 5678"})
			return err
		}, restored(f))
		if !errors.Is(err, ErrStale) {
			t.Errorf("a new user: %v", err)
		}
		// an import hashes for minutes with many rows
		err = during(t, func() error {
			_, err := f.s.Import(Actor{ID: id}, ImportInput{CSV: "username,password\nerin,Green field 5678\n"})
			return err
		}, restored(f))
		if !errors.Is(err, ErrStale) {
			t.Errorf("an import: %v", err)
		}
		f.s.mu.Lock()
		_, daveErr := f.db.Q().UserByName("dave")
		_, erinErr := f.db.Q().UserByName("erin")
		f.s.mu.Unlock()
		if daveErr == nil || erinErr == nil {
			t.Errorf("users added after the restore: %v %v", daveErr, erinErr)
		}
	})
	t.Run("an import by an administrator disabled meanwhile", func(t *testing.T) {
		f := setup(t)
		id := f.admin()
		bob, err := f.s.CreateAdmin(Actor{ID: id}, AdminInput{Username: "bob", Role: store.RoleAdmin, Password: "Blue river 1234"})
		if err != nil {
			t.Fatal(err)
		}
		err = during(t, func() error {
			_, err := f.s.Import(Actor{ID: bob.ID}, ImportInput{CSV: "username,password\nerin,Green field 5678\n"})
			return err
		}, func() {
			if _, err := f.s.UpdateAdmin(Actor{ID: id}, bob.ID, AdminInput{Username: "bob", Role: store.RoleAdmin, Disabled: true}); err != nil {
				t.Fatal(err)
			}
		})
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("an import by a disabled administrator: %v", err)
		}
	})
	t.Run("role changed meanwhile", func(t *testing.T) {
		f := setup(t)
		id := f.admin()
		bob, err := f.s.CreateAdmin(Actor{ID: id}, AdminInput{Username: "bob", Role: store.RoleAdmin, Password: "Blue river 1234"})
		if err != nil {
			t.Fatal(err)
		}
		f.s.mu.Lock()
		if err := f.db.Q().SetAdminPassword(bob.ID, mustHash(t, "Blue river 1234"), false, f.clock.now.Unix()); err != nil {
			t.Fatal(err)
		}
		f.s.mu.Unlock()
		err = during(t, func() error {
			_, _, err := f.s.Backup(Actor{ID: bob.ID}, "Blue river 1234", testPassphrase)
			return err
		}, func() {
			if _, err := f.s.UpdateAdmin(Actor{ID: id}, bob.ID, AdminInput{Username: "bob", Role: store.RoleViewer}); err != nil {
				t.Fatal(err)
			}
		})
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Code != "not_allowed" {
			t.Errorf("a backup by an administrator made a viewer meanwhile: %v", err)
		}
	})
}

func mustHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := secret.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}
