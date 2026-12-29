package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Request struct {
	Host        string `json:"host"`
	Password    string `json:"password"`
	NewPassword string `json:"newPassword"`
	Folder      string `json:"folder"`
	Domain      string `json:"domain"`
	TrustNewKey bool   `json:"trustNewKey"`
}

type Event struct {
	T     string     `json:"t"`
	ID    string     `json:"id,omitempty"`
	State string     `json:"state,omitempty"`
	Text  string     `json:"text,omitempty"`
	Pct   int        `json:"pct,omitempty"`
	URL   string     `json:"url,omitempty"`
	Notes []string   `json:"notes,omitempty"`
	DNS   *DNSRecord `json:"dns,omitempty"`
	Code  string     `json:"code,omitempty"`
}

type DNSRecord struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	Type   string `json:"type"`
	Found  string `json:"found"`
}

const base = "/srv/sitedrop"
const marker = "# Managed by SiteDrop."

type job struct {
	req  Request
	site *Site
	emit func(Event)
	r    *Remote
	info map[string]string
	rel  string // new release directory
	port string // where the Node app answers
	prev string // release that was live before
}

func (j *job) log(s string) { j.emit(Event{T: "log", Text: s}) }
func (j *job) step(id, text string) {
	j.log("== " + text)
	j.emit(Event{T: "step", ID: id, State: "run", Text: text})
}
func (j *job) done(id, text string) { j.emit(Event{T: "step", ID: id, State: "done", Text: text}) }

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

func normalise(q *Request) error {
	h := strings.TrimSpace(q.Host)
	h = strings.TrimPrefix(strings.TrimPrefix(h, "ssh "), "root@")
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	h = strings.TrimSuffix(h, "/64")
	ip := net.ParseIP(h)
	if ip == nil {
		return fail("input", "Enter the server's IP address, for example 203.0.113.10.")
	}
	q.Host = ip.String()
	q.Password = strings.TrimSpace(q.Password)
	if q.Password == "" {
		return fail("input", "Enter the server's root password.")
	}
	if strings.ContainsAny(q.NewPassword, "\r\n") || q.NewPassword != "" && len(q.NewPassword) < 10 {
		return fail("input", "The new password needs at least 10 characters.")
	}
	if q.NewPassword != "" && q.NewPassword == q.Password {
		return fail("password_change", "The new password must be different from the current one.")
	}
	d := strings.ToLower(strings.TrimSpace(q.Domain))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	d, _, _ = strings.Cut(d, "/")
	d = strings.TrimSuffix(d, ".")
	if d != "" && !domainRe.MatchString(d) {
		return fail("input", "%q isn't a valid domain. Enter it like example.com, or leave it empty.", d)
	}
	q.Domain = d
	return nil
}

func Deploy(q Request, cfg *Config, emit func(Event)) {
	j := &job{req: q, emit: emit}
	err := j.run(cfg)
	if err == nil {
		return
	}
	if j.r != nil {
		if j.rel != "" {
			j.r.Quiet("rm -rf " + shq(base+"/releases/"+j.rel))
		}
		j.r.Close()
	}
	ev := Event{T: "error", Code: "remote", Text: err.Error()}
	var de *DeployError
	if errors.As(err, &de) {
		ev.Code = de.Code
	}
	j.log("ERROR: " + err.Error())
	emit(ev)
}

func (j *job) run(cfg *Config) error {
	q := &j.req
	if err := normalise(q); err != nil {
		return err
	}
	site, err := Inspect(q.Folder)
	if err != nil {
		return fail("folder", "%s", err)
	}
	j.site = site
	cfg.remember(q.Host, q.Folder, q.Domain)

	// Connect
	j.step("connect", "Connecting to "+q.Host)
	known := cfg.hostKey(q.Host)
	if q.TrustNewKey {
		known = ""
	}
	r, err := dial(q.Host, q.Password, known, j.log)
	if err == nil {
		var exp bool
		if exp, err = r.passwordExpired(); exp {
			err = errExpired()
		}
		if err != nil {
			var de *DeployError
			if errors.As(err, &de) && de.Code == "password_expired" && q.NewPassword != "" {
				j.log("Setting the new root password")
				if err = r.changePassword(q.Password, q.NewPassword); err == nil {
					cfg.setHostKey(q.Host, r.fp)
					emitKey := r.fp
					r.Close()
					q.Password = q.NewPassword
					j.emit(Event{T: "password_changed"})
					r, err = dial(q.Host, q.Password, emitKey, j.log)
				}
			}
			if err != nil {
				r.Close()
				return err
			}
		}
	}
	if err != nil {
		return err
	}
	j.r = r
	cfg.setHostKey(q.Host, r.fp)
	j.log("Server key " + r.fp)
	j.done("connect", "Connected to "+q.Host)

	if err := j.check(); err != nil {
		return err
	}
	if err := j.prepare(); err != nil {
		return err
	}
	if err := j.upload(); err != nil {
		return err
	}
	if site.Kind == "node" {
		if err := j.buildNode(); err != nil {
			return err
		}
	}
	if err := j.publish(); err != nil {
		return err
	}
	return j.verify()
}

func (j *job) check() error {
	j.step("prepare", "Checking the server")
	out, err := j.r.Quiet(`
. /etc/os-release
echo "id=$ID"; echo "name=$PRETTY_NAME"; echo "arch=$(uname -m)"
echo "mem=$(awk '/^MemTotal/{print $2}' /proc/meminfo)"; echo "swap=$(awk '/^SwapTotal/{print $2}' /proc/meminfo)"
echo "disk=$(df -Pk /srv | awk 'NR==2{print $4}')"
echo "systemd=$([ -d /run/systemd/system ] && echo yes || echo no)"
echo "ports=$( (ss -Hltnp 2>/dev/null || true) | awk '$4 ~ /:(80|443)$/' | grep -o '"[^"]*"' | tr -d '"' | sort -u | tr '\n' ' ' || true)"
echo "caddy=$(command -v caddy || true)"
echo "prev=$(basename "$(readlink ` + base + `/current 2>/dev/null || true)")"
if [ -f /etc/caddy/Caddyfile ]; then
  if grep -q '^` + marker + `' /etc/caddy/Caddyfile; then echo conf=ours
  elif dpkg -V caddy 2>/dev/null | grep -q Caddyfile; then echo conf=custom
  else echo conf=default; fi
fi
`)
	if err != nil {
		return wrap(err, "Couldn't read the server's details.")
	}
	j.info = map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			j.info[k] = strings.TrimSpace(v)
		}
	}
	in := j.info
	j.log(fmt.Sprintf("%s, %s, %s kB memory", in["name"], in["arch"], in["mem"]))
	if in["id"] != "ubuntu" && in["id"] != "debian" {
		return fail("os", "This server runs %s. SiteDrop needs Ubuntu or Debian. In Hetzner Console you can choose Rebuild and pick Ubuntu, which erases the server.", in["name"])
	}
	if in["systemd"] != "yes" {
		return fail("os", "This server isn't running systemd, which SiteDrop needs to keep the site online.")
	}
	for _, p := range strings.Fields(in["ports"]) {
		if p != "caddy" {
			return fail("busy", "Another web server (%s) is already running here. SiteDrop stopped so it wouldn't break it. Use a fresh server, or remove %s first.", p, p)
		}
	}
	if in["conf"] == "custom" {
		return fail("busy", "This server already has its own Caddy setup in /etc/caddy/Caddyfile. SiteDrop stopped so it wouldn't overwrite it. Use a fresh server.")
	}
	disk, _ := strconv.ParseInt(in["disk"], 10, 64)
	need := j.site.Bytes/1024 + 500*1024
	if j.site.Kind == "node" {
		need += 1500 * 1024
	}
	if disk > 0 && disk < need {
		return fail("disk", "The server has only %d MB of free disk space and this site needs about %d MB.", disk/1024, need/1024)
	}
	if in["prev"] != "" {
		j.prev = in["prev"]
	}
	return nil
}

const aptHelpers = `
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
apt_do() {
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if apt-get -o DPkg::Lock::Timeout=300 -qq "$@" 2>/tmp/sitedrop-apt.err; then cat /tmp/sitedrop-apt.err >&2; return 0; fi
    if ! grep -qi 'lock' /tmp/sitedrop-apt.err; then cat /tmp/sitedrop-apt.err >&2; return 1; fi
    echo 'Waiting for the server to finish its own updates'; sleep 10
  done
  cat /tmp/sitedrop-apt.err >&2; return 1
}
`

func (j *job) prepare() error {
	if j.info["caddy"] == "" {
		j.step("prepare", "Installing the web server")
		if _, err := j.r.Run(aptHelpers + `
if command -v cloud-init >/dev/null; then timeout 300 cloud-init status --wait >/dev/null 2>&1 || true; fi
apt_do update
apt_do install -y curl ca-certificates tar gzip
if ! apt-cache show caddy >/dev/null 2>&1; then
  apt_do install -y gnupg
  curl -fsSL --retry 3 https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -fsSL --retry 3 https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt -o /etc/apt/sources.list.d/caddy-stable.list
  chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
  apt_do update
fi
apt_do install -y caddy
systemctl enable --now caddy
`); err != nil {
			return wrap(err, "Installing the web server failed.")
		}
	}
	if _, err := j.r.Run(`
mkdir -p ` + base + `/releases ` + base + `/data
chmod 755 ` + base + ` ` + base + `/releases
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then ufw allow 80/tcp; ufw allow 443/tcp; fi
`); err != nil {
		return wrap(err, "Preparing the server failed.")
	}
	if j.site.Kind == "node" {
		j.step("prepare", "Installing Node.js")
		if _, err := j.r.Run(installNode); err != nil {
			return wrap(err, "Installing Node.js failed.")
		}
		if j.site.Build {
			mem, _ := strconv.Atoi(j.info["mem"])
			if mem < 3500000 && j.info["swap"] == "0" {
				// Builds commonly run out of memory on the smallest servers.
				if _, err := j.r.Run(`
if [ ! -e /swapfile ] && [ "$(df -Pk / | awk 'NR==2{print $4}')" -gt 5000000 ]; then
  (fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile &&
   echo '/swapfile none swap sw 0 0' >> /etc/fstab && echo 'Added 2 GB of swap for the build') || { swapoff /swapfile 2>/dev/null; rm -f /swapfile; echo 'Swap not available, continuing without it'; }
fi`); err != nil {
					return wrap(err, "Preparing memory for the build failed.")
				}
			}
		}
	}
	j.done("prepare", "Server is ready")
	return nil
}

const installNode = `
id sitedrop >/dev/null 2>&1 || useradd --system --home-dir ` + base + `/home --shell /usr/sbin/nologin sitedrop
mkdir -p ` + base + `/home/bin
chown -R sitedrop:sitedrop ` + base + `/data ` + base + `/home
chmod 750 ` + base + `/data ` + base + `/home
if [ -x /opt/sitedrop-node/bin/node ] && /opt/sitedrop-node/bin/node -v | grep -q '^v24\.'; then
  /opt/sitedrop-node/bin/node -v; exit 0
fi
case "$(uname -m)" in x86_64) A=x64;; aarch64) A=arm64;; *) echo "Unsupported processor $(uname -m)" >&2; exit 1;; esac
U=https://nodejs.org/dist/latest-v24.x
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
curl -fsSL --retry 3 "$U/SHASUMS256.txt" -o sums
F=$(awk '{print $2}' sums | grep -E "^node-v24[0-9.]+-linux-$A\.tar\.gz$" | head -1)
[ -n "$F" ] || { echo 'Node.js download not found' >&2; exit 1; }
echo "Downloading $F"
curl -fsSL --retry 3 "$U/$F" -o "$F"
grep " $F\$" sums | sha256sum -c -
mkdir x; tar -xzf "$F" -C x --strip-components=1 --no-same-owner
chmod 755 x; rm -rf /opt/sitedrop-node; mv x /opt/sitedrop-node
/opt/sitedrop-node/bin/node -v
`

func (j *job) upload() error {
	s := j.site
	what := fmt.Sprintf("%d files, %s", s.Files, human(s.Bytes))
	if s.Files == 1 {
		what = "1 file, " + human(s.Bytes)
	}
	j.step("upload", "Uploading "+what)
	j.rel = time.Now().UTC().Format("20060102-150405")
	if j.rel == j.prev {
		j.rel += "b"
	}
	dir := base + "/releases/" + j.rel

	pr, pw := io.Pipe()
	localErr := make(chan error, 1)
	go func() {
		gz, _ := gzip.NewWriterLevel(pw, gzip.BestSpeed)
		tw := tar.NewWriter(gz)
		var sent int64
		last := -1
		err := s.walk(func(e entry) error {
			h := &tar.Header{Name: e.rel, ModTime: e.mod, Mode: 0644, Size: e.size, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
			if e.dir {
				h.Name, h.Mode, h.Size, h.Typeflag = e.rel+"/", 0755, 0, tar.TypeDir
				return tw.WriteHeader(h)
			}
			f, err := os.Open(e.abs)
			if err != nil {
				return fmt.Errorf("can't read %s: %w", e.abs, err)
			}
			defer f.Close()
			if s.Kind == "node" && (strings.HasSuffix(e.rel, ".sh") || strings.Contains(e.rel, "/bin/")) {
				h.Mode = 0755
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			buf := make([]byte, 128*1024)
			left := e.size
			for left > 0 {
				n, err := f.Read(buf[:min(int64(len(buf)), left)])
				if n > 0 {
					if _, werr := tw.Write(buf[:n]); werr != nil {
						return werr
					}
					left -= int64(n)
					sent += int64(n)
					if s.Bytes > 0 {
						if p := int(sent * 100 / s.Bytes); p != last && p <= 100 {
							last = p
							j.emit(Event{T: "progress", ID: "upload", Pct: p})
						}
					}
				}
				if err != nil && left > 0 {
					return fmt.Errorf("%s changed while uploading", e.abs)
				}
			}
			return nil
		})
		if err == nil {
			err = tw.Close()
		}
		if err == nil {
			err = gz.Close()
		}
		pw.CloseWithError(err)
		localErr <- err
	}()
	_, err := j.r.exec("mkdir -p "+dir+" && tar -xzf - -C "+dir+" --no-same-owner", pr, true)
	pr.CloseWithError(io.ErrClosedPipe)
	lerr := <-localErr
	if lerr != nil && !errors.Is(lerr, io.ErrClosedPipe) {
		return fail("folder", "Upload stopped: %v", lerr)
	}
	if err != nil {
		return wrap(err, "Uploading failed.")
	}
	j.done("upload", "Uploaded "+what)
	return nil
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

const nodeEnv = `env -i HOME=` + base + `/home LANG=C.UTF-8 CI=1 NEXT_TELEMETRY_DISABLED=1 COREPACK_ENABLE_DOWNLOAD_PROMPT=0 npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false PATH=` + base + `/home/bin:/opt/sitedrop-node/bin:/usr/local/bin:/usr/bin:/bin`

func (j *job) asApp(cmd string) string {
	return "cd " + base + "/releases/" + j.rel + " && runuser -u sitedrop -- " + nodeEnv + " bash -c " + shq(cmd)
}

func (j *job) buildNode() error {
	dir := base + "/releases/" + j.rel
	if _, err := j.r.Quiet("chown -R sitedrop:sitedrop " + dir + " && chmod 750 " + dir +
		" && printf '%s\\n' " + shq("exec "+j.site.Start) + " > " + dir + "/.sitedrop-start"); err != nil {
		return wrap(err, "Preparing the app failed.")
	}
	if j.site.Standalone {
		return nil
	}
	j.step("build", "Installing packages")
	pm := `if [ -f pnpm-lock.yaml ]; then echo pnpm; elif [ -f yarn.lock ]; then echo yarn; else echo npm; fi`
	out, err := j.r.Quiet("cd " + dir + " && " + pm)
	if err != nil {
		return wrap(err, "Reading the app failed.")
	}
	mgr := strings.TrimSpace(out)
	install := "if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then npm ci --include=dev || npm install --include=dev; else npm install --include=dev; fi"
	switch mgr {
	case "pnpm":
		install = "corepack enable --install-directory " + base + "/home/bin && pnpm install --frozen-lockfile --prod=false"
	case "yarn":
		install = "corepack enable --install-directory " + base + "/home/bin && yarn install"
	}
	_, err = j.r.Run(j.asApp(install))
	var ce *cmdError
	if errors.As(err, &ce) && regexp.MustCompile(`(?i)gyp|make: not found|g\+\+`).MatchString(ce.out) {
		j.step("build", "Installing build tools a package needs")
		if _, err := j.r.Run(aptHelpers + "apt_do update; apt_do install -y build-essential python3"); err != nil {
			return wrap(err, "Installing build tools failed.")
		}
		_, err = j.r.Run(j.asApp(install))
	}
	if err != nil {
		return wrap(err, "Installing the app's packages failed. The site that was online before is unchanged.")
	}
	if j.site.Build {
		j.step("build", "Building the app")
		run := "NODE_ENV=production " + mgr + " run build"
		_, err = j.r.Run(j.asApp(run))
		// Lock files written on Windows can leave out Linux versions of native packages.
		if errors.As(err, &ce) && mgr == "npm" && regexp.MustCompile(`(?i)linux-(x64|arm64)|native binding|optional dependenc`).MatchString(ce.out) {
			j.log("The lock file is missing Linux packages, installing again without it")
			if _, err = j.r.Run(j.asApp("rm -rf node_modules package-lock.json && npm install --include=dev")); err == nil {
				_, err = j.r.Run(j.asApp(run))
			}
		}
		if err != nil {
			return wrap(err, "The app's build failed. The site that was online before is unchanged.")
		}
	}
	j.done("build", map[bool]string{true: "App built", false: "Packages installed"}[j.site.Build])
	return nil
}

const unit = `# Managed by SiteDrop.
[Unit]
Description=Website deployed by SiteDrop
After=network-online.target
Wants=network-online.target

[Service]
User=sitedrop
WorkingDirectory=` + base + `/current
Environment=NODE_ENV=production PORT=3000 HOST=127.0.0.1 HOSTNAME=127.0.0.1 DATA_DIR=` + base + `/data HOME=` + base + `/home NEXT_TELEMETRY_DISABLED=1 npm_config_update_notifier=false
Environment=PATH=` + base + `/home/bin:/opt/sitedrop-node/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/bin/bash ` + base + `/current/.sitedrop-start
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`

func link(rel string) string {
	return "ln -sfn releases/" + rel + " " + base + "/next && mv -Tf " + base + "/next " + base + "/current"
}

// rollback puts the previous release back, or takes the failed one offline.
func (j *job) rollback() string {
	if j.prev == "" {
		j.r.Quiet("systemctl disable --now sitedrop-app 2>/dev/null; rm -f " + base + "/current")
		return ""
	}
	_, err := j.r.Quiet(link(j.prev) + `
if [ -f ` + base + `/current/.sitedrop-start ]; then systemctl restart sitedrop-app; else systemctl disable --now sitedrop-app 2>/dev/null || true; fi
for i in $(seq 1 20); do c=$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H ` + shq("Host: "+urlHost(j.req.Host)) + ` http://127.0.0.1/ || true); [ "$c" = 502 ] || [ "$c" = 000 ] || break; sleep 1; done`)
	if err != nil {
		return " Putting the previous version back also failed, so the site may be offline."
	}
	return " The previous version is back online."
}

func (j *job) publish() error {
	j.step("publish", "Putting the site online")
	if j.site.Kind == "node" {
		out, err := j.r.Run("printf %s " + shq(unit) + " > /etc/systemd/system/sitedrop-app.service\nsystemctl daemon-reload\n" + link(j.rel) + `
systemctl enable sitedrop-app 2>/dev/null
systemctl reset-failed sitedrop-app 2>/dev/null || true
T0=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart sitedrop-app
port=
answers() { c=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "http://localhost:$1/" || true); [ "$c" != 000 ]; }
for i in $(seq 1 60); do
  if answers 3000; then port=3000; break; fi
  if [ $i -gt 4 ]; then
    # Some apps ignore PORT, so look for the port this app really opened.
    G=$(systemctl show -p ControlGroup --value sitedrop-app)
    for pid in $(cat "/sys/fs/cgroup$G/cgroup.procs" "/sys/fs/cgroup/systemd$G/cgroup.procs" 2>/dev/null); do
      for p in $( (ss -Hltnp || true) | grep "pid=$pid," | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un || true); do
        if answers $p; then port=$p; break 3; fi
      done
    done
  fi
  if [ "$(systemctl show -p NRestarts --value sitedrop-app)" -ge 3 ]; then break; fi
  sleep 1
done
if [ -z "$port" ]; then
  journalctl -u sitedrop-app --since "$T0" -n 25 --no-pager -o cat | grep -vE '^(sitedrop-app|Started|Stopped|Stopping|Scheduled|> |npm )' || true
  exit 1
fi
echo "App answered on port $port with HTTP $c"
echo "PORT=$port"
`)
		if err != nil {
			back := j.rollback()
			return wrap(err, "The app didn't start.%s", back)
		}
		if m := regexp.MustCompile(`(?m)^PORT=(\d+)$`).FindStringSubmatch(out); m != nil {
			j.port = m[1]
		}
	} else if _, err := j.r.Quiet(link(j.rel)); err != nil {
		return wrap(err, "Switching to the new version failed.")
	}
	if err := j.webServer(); err != nil {
		return wrap(err, "The web server didn't accept the new setup.%s", j.rollback())
	}
	// From here the new release is live, so a later problem must not delete it.
	live := j.rel
	j.rel = ""
	tidy := "cd " + base + "/releases && ls -1 | sort -r | grep -vx " + live + " | tail -n +3 | xargs -r rm -rf --"
	if j.site.Kind == "static" {
		tidy += "\nsystemctl disable --now sitedrop-app 2>/dev/null || true"
	}
	j.r.Quiet(tidy)
	j.done("publish", "Site is online")
	return nil
}

type dnsState struct {
	ok    bool
	found string
}

// lookup checks from the server whether a name points here.
func (j *job) lookup(name string) dnsState {
	out, _ := j.r.Quiet(`
echo "mine $(ip -o addr show scope global | awk '{sub("/.*","",$4); print $4}' | tr '\n' ' ')"
echo "v4 $(getent ahostsv4 ` + name + ` | awk '{print $1}' | sort -u | tr '\n' ' ' || true)"
echo "v6 $(getent ahostsv6 ` + name + ` | awk '{print $1}' | grep -v '^::ffff:' | sort -u | tr '\n' ' ' || true)"`)
	mine := map[string]bool{j.req.Host: true}
	var all []string
	ok := true
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		for _, a := range f[1:] {
			if f[0] == "mine" {
				mine[a] = true
			} else {
				all = append(all, a)
				ok = ok && mine[a]
			}
		}
	}
	return dnsState{ok && len(all) > 0, strings.Join(all, ", ")}
}

func (j *job) webServer() error {
	d := j.req.Domain
	var b strings.Builder
	b.WriteString(marker + " Changes here are replaced on the next deploy.\n\n(site) {\n\tencode zstd gzip\n")
	if j.site.Kind == "node" {
		b.WriteString("\treverse_proxy localhost:" + j.port + "\n")
	} else {
		b.WriteString("\troot * " + base + "/current\n\theader ?Cache-Control \"no-cache\"\n")
		switch {
		case j.site.Has404:
			b.WriteString("\ttry_files {path} {path}.html\n\tfile_server\n\thandle_errors {\n\t\t@missing expression {err.status_code} == 404\n\t\trewrite @missing /404.html\n\t\tfile_server\n\t}\n")
		case j.site.SPA:
			b.WriteString("\ttry_files {path} {path}.html /index.html\n\tfile_server\n")
		default:
			b.WriteString("\ttry_files {path} {path}.html\n\tfile_server\n")
		}
	}
	b.WriteString("}\n\n")
	if d == "" {
		b.WriteString(":80 {\n\timport site\n}\n")
	} else {
		b.WriteString("http://" + urlHost(j.req.Host) + " {\n\timport site\n}\n\n" + d + " {\n\timport site\n}\n")
		alt := "www." + d
		if strings.HasPrefix(d, "www.") {
			alt = strings.TrimPrefix(d, "www.")
		}
		if domainRe.MatchString(alt) && j.lookup(alt).ok {
			b.WriteString("\n" + alt + " {\n\tredir https://" + d + "{uri} permanent\n}\n")
		}
	}
	_, err := j.r.Run(`
cd /etc/caddy
printf %s ` + shq(b.String()) + ` > .sitedrop.new
caddy validate --config .sitedrop.new --adapter caddyfile >/tmp/sitedrop-caddy.log 2>&1 || { tail -5 /tmp/sitedrop-caddy.log; rm -f .sitedrop.new; exit 1; }
cp -p Caddyfile .sitedrop.bak 2>/dev/null || true
chmod 644 .sitedrop.new; mv -f .sitedrop.new Caddyfile
if ! { systemctl is-active -q caddy && timeout 60 systemctl reload caddy; } && ! systemctl restart caddy; then
  journalctl -u caddy -n 8 --no-pager -o cat
  if [ -f .sitedrop.bak ]; then mv -f .sitedrop.bak Caddyfile; systemctl restart caddy || true; fi
  exit 1
fi
rm -f .sitedrop.bak
systemctl enable caddy 2>/dev/null`)
	return err
}

func urlHost(ip string) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]"
	}
	return ip
}

func (j *job) verify() error {
	defer j.r.Close()
	j.step("verify", "Checking that visitors can reach it")
	ipURL := "http://" + urlHost(j.req.Host) + "/"
	ev := Event{T: "done", URL: ipURL}

	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var resp *http.Response
	var err error
	for i := 0; i < 3; i++ {
		if resp, err = hc.Get(ipURL); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		j.log(err.Error())
		ev.Notes = append(ev.Notes, "The site runs on the server, but it can't be reached from this PC. If you use a Hetzner firewall, add inbound rules for TCP ports 80 and 443.")
	} else if resp.StatusCode >= 500 {
		ev.Notes = append(ev.Notes, fmt.Sprintf("The app is running but its home page returns an error (HTTP %d). Check the app's settings, such as missing environment variables.", resp.StatusCode))
	}

	if d := j.req.Domain; d != "" {
		j.step("verify", "Setting up HTTPS for "+d)
		st := j.lookup(d)
		if st.ok {
			_, herr := j.r.Quiet(`for i in $(seq 1 45); do curl -s -o /dev/null -m 5 --resolve ` + d + `:443:127.0.0.1 https://` + d + `/ && exit 0; sleep 2; done; exit 1`)
			if herr == nil {
				ev.URL = "https://" + d + "/"
			} else {
				ev.Notes = append(ev.Notes, "The HTTPS certificate for "+d+" isn't ready yet. The server keeps trying by itself. Try https://"+d+" in a few minutes, and check that ports 80 and 443 are open.")
			}
		} else {
			typ := "A"
			if strings.Contains(j.req.Host, ":") {
				typ = "AAAA"
			}
			ev.DNS = &DNSRecord{Domain: d, IP: j.req.Host, Type: typ, Found: st.found}
		}
	}
	j.done("verify", "Checks finished")
	j.emit(ev)
	return nil
}
