package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type DeployError struct{ Code, Msg string }

func (e *DeployError) Error() string { return e.Msg }

func fail(code, f string, a ...any) error { return &DeployError{code, fmt.Sprintf(f, a...)} }

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type Remote struct {
	c   *ssh.Client
	log func(string)
	fp  string
}

var newPrompt = regexp.MustCompile(`(?i)new.*password`)
var expiredText = regexp.MustCompile(`(?i)password change required|required to change your password|password has expired`)

func errExpired() error {
	return fail("password_expired", "This server wants a new root password before anything else. Hetzner does this the first time you use the password it sent you.")
}

// dial connects as root. known is the remembered host key fingerprint, or "".
func dial(host, password, known string, log func(string)) (*Remote, error) {
	r := &Remote{log: log}
	keyChanged, expired := false, false
	cfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, inst string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i, q := range qs {
					if newPrompt.MatchString(q) || expiredText.MatchString(inst) {
						expired = true
						return nil, errors.New("password expired")
					}
					ans[i] = password
				}
				return ans, nil
			}),
		},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			r.fp = ssh.FingerprintSHA256(k)
			if known != "" && known != r.fp {
				keyChanged = true
				return errors.New("host key changed")
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
	addr := net.JoinHostPort(host, "22")
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return nil, fail("unreachable", "No answer from %s. Check the IP address, that the server is switched on, and that any Hetzner firewall allows TCP port 22. A server you just created can take a minute to start.", host)
	}
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		switch {
		case keyChanged:
			return nil, fail("hostkey_changed", "This server's identity is different from last time. That's expected if you rebuilt or replaced the server. If you didn't, stop: your password could go to someone else's machine.")
		case expired:
			return nil, errExpired()
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, fail("auth", "The server rejected the password. Servers created with an SSH key have no password: in Hetzner Console open the server, go to Rescue and choose Reset root password.")
		}
		return nil, fail("ssh", "The server answered but the secure connection failed: %v", err)
	}
	conn.SetDeadline(time.Time{})
	r.c = ssh.NewClient(cc, chans, reqs)
	go r.keepalive()
	return r, nil
}

// keepalive closes the connection if the server stops answering, so a dropped
// network can't leave a deploy hanging forever.
func (r *Remote) keepalive() {
	for {
		time.Sleep(15 * time.Second)
		ok := make(chan error, 1)
		go func() { _, _, err := r.c.SendRequest("keepalive@openssh.com", true, nil); ok <- err }()
		select {
		case err := <-ok:
			if err != nil {
				return
			}
		case <-time.After(45 * time.Second):
			r.c.Close()
			return
		}
	}
}

func (r *Remote) Close() {
	if r != nil && r.c != nil {
		r.c.Close()
	}
}

type lineWriter struct {
	mu   *sync.Mutex
	all  *bytes.Buffer
	part []byte
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.all.Write(p)
	w.part = append(w.part, p...)
	for {
		i := bytes.IndexAny(w.part, "\r\n")
		if i < 0 {
			return len(p), nil
		}
		if l := cleanLine(string(w.part[:i])); l != "" && w.emit != nil {
			w.emit(l)
		}
		w.part = w.part[i+1:]
	}
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)

func cleanLine(s string) string { return strings.TrimRight(ansi.ReplaceAllString(s, ""), " \t") }

func (r *Remote) exec(script string, stdin io.Reader, show bool) (string, error) {
	s, err := r.c.NewSession()
	if err != nil {
		return "", fail("lost", "The connection to the server was lost. Check your internet connection and deploy again.")
	}
	defer s.Close()
	var out, both bytes.Buffer
	var mu sync.Mutex
	emit := r.log
	if !show {
		emit = nil
	}
	s.Stdout = io.MultiWriter(&out, &lineWriter{mu: &mu, all: &both, emit: emit})
	s.Stderr = &lineWriter{mu: &mu, all: &both, emit: emit}
	s.Stdin = stdin
	err = s.Run("bash -c " + shq("set -eo pipefail\n"+script))
	if err != nil {
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return out.String(), &cmdError{both.String(), ee.ExitStatus()}
		}
		return out.String(), fail("lost", "The connection to the server was lost. Check your internet connection and deploy again.")
	}
	return out.String(), nil
}

// Run streams output to the log. Quiet only returns it.
func (r *Remote) Run(script string) (string, error)   { return r.exec(script, nil, true) }
func (r *Remote) Quiet(script string) (string, error) { return r.exec(script, nil, false) }

type cmdError struct {
	out  string
	code int
}

func (e *cmdError) Error() string {
	return fmt.Sprintf("command failed (exit %d): %s", e.code, tail(e.out, 6))
}

func tail(s string, n int) string {
	var l []string
	for _, x := range strings.Split(strings.ReplaceAll(s, "\r", "\n"), "\n") {
		if x = cleanLine(x); strings.TrimSpace(x) != "" {
			l = append(l, x)
		}
	}
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// wrap turns a failed command into a readable error and leaves other errors alone.
func wrap(err error, f string, a ...any) error {
	var ce *cmdError
	if errors.As(err, &ce) {
		return fail("remote", "%s\n\n%s", fmt.Sprintf(f, a...), tail(ce.out, 12))
	}
	return err
}

// passwordExpired reports whether the server refuses commands until root's
// password is changed.
func (r *Remote) passwordExpired() (bool, error) {
	_, err := r.Quiet("true")
	var ce *cmdError
	if errors.As(err, &ce) {
		if expiredText.MatchString(ce.out) {
			return true, nil
		}
		return false, fail("remote", "The server let us in but refused to run commands.\n\n%s", tail(ce.out, 6))
	}
	return false, err
}

// changePassword answers the forced password change prompts.
func (r *Remote) changePassword(oldPw, newPw string) error {
	s, err := r.c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.RequestPty("dumb", 40, 200, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return err
	}
	in, err := s.StdinPipe()
	if err != nil {
		return err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return err
	}
	// The server runs this only after the password was changed.
	if err := s.Start("echo SITEDROP_READY"); err != nil {
		return err
	}
	chunks := make(chan string)
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := out.Read(b)
			if n > 0 {
				chunks <- string(b[:n])
			}
			if err != nil {
				close(chunks)
				return
			}
		}
	}()
	drain := func() {
		go func() {
			for range chunks {
			}
		}()
	}
	reCur := regexp.MustCompile(`(?i)current[^\n]*password:\s*$`)
	reNew := regexp.MustCompile(`(?i)new[^\n]*password:\s*$`)
	reAgain := regexp.MustCompile(`(?i)(retype|again|repeat)[^\n]*:\s*$`)
	reBad := regexp.MustCompile(`(?i)(BAD PASSWORD[^\n]*|you must choose[^\n]*|password[s]? (is|are) (too|unchanged|a palindrome)[^\n]*|do not match|unchanged|(password )?has not been changed|authentication token manipulation error|authentication failure)`)
	reOK := regexp.MustCompile(`SITEDROP_READY|(?i:updated successfully)`)
	buf := ""
	timeout := time.After(45 * time.Second)
	for {
		select {
		case c, ok := <-chunks:
			if !ok {
				return fail("password_change", "The server closed the connection before the password was changed. Try again.")
			}
			buf += c
		case <-timeout:
			drain()
			return fail("password_change", "The server didn't finish changing the password in time. Try again.")
		}
		if reOK.MatchString(buf) {
			drain()
			return nil
		}
		if m := reBad.FindString(buf); m != "" {
			drain()
			return fail("password_change", "The server refused the new password: %s", strings.TrimSpace(m))
		}
		switch {
		case reAgain.MatchString(buf):
			buf = ""
			io.WriteString(in, newPw+"\n")
		case reNew.MatchString(buf):
			buf = ""
			io.WriteString(in, newPw+"\n")
		case reCur.MatchString(buf):
			buf = ""
			io.WriteString(in, oldPw+"\n")
		}
	}
}
