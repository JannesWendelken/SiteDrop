package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Site describes what was found in the chosen folder and how to run it.
type Site struct {
	Kind       string   `json:"kind"` // "static" or "node"
	Folder     string   `json:"folder"`
	Label      string   `json:"label"`
	Notes      []string `json:"notes"`
	Files      int      `json:"files"`
	Bytes      int64    `json:"bytes"`
	Build      bool     `json:"build"`
	Start      string   `json:"-"`
	Standalone bool     `json:"-"`
	KeepNext   bool     `json:"-"`
	SPA        bool     `json:"-"`
	Has404     bool     `json:"-"`
}

type pkgJSON struct {
	Main            string            `json:"main"`
	Scripts         map[string]string `json:"scripts"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func (p *pkgJSON) has(names ...string) bool {
	for _, n := range names {
		if _, ok := p.Dependencies[n]; ok {
			return true
		}
		if _, ok := p.DevDependencies[n]; ok {
			return true
		}
	}
	return false
}

// Start scripts that only run a development or plain file server.
var staticStart = regexp.MustCompile(`react-scripts\s+start|vue-cli-service\s+serve|(^|\s)(vite|parcel|http-server|live-server|serve)(\s|$)|ng\s+serve|webpack(-dev-server|\s+serve)|gatsby\s+develop|(astro|eleventy)\s+(dev|preview|--serve)|(^|\s)astro\s*$`)
var nextExport = regexp.MustCompile(`(?m)^[^/\n]*output\s*:\s*['"]export['"]`)

func exists(p ...string) bool {
	_, err := os.Stat(filepath.Join(p...))
	return err == nil
}

func findBuild(root string, allowPublic bool) string {
	c := []string{"dist", "build", "out", "_site", "public", "www"}
	for _, d := range c {
		if d == "public" && !allowPublic {
			continue
		}
		if exists(root, d, "index.html") {
			return filepath.Join(root, d)
		}
	}
	for _, pat := range []string{"dist/browser", "dist/*/browser", "dist/*"} { // Angular
		m, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat), "index.html"))
		if len(m) == 1 {
			return filepath.Dir(m[0])
		}
	}
	return ""
}

func Inspect(folder string) (*Site, error) {
	folder = strings.Trim(strings.TrimSpace(folder), `"`)
	if folder == "" {
		return nil, errors.New("Choose the folder that contains your website.")
	}
	folder = filepath.Clean(folder)
	st, err := os.Stat(folder)
	if err != nil || !st.IsDir() {
		return nil, errors.New("That folder doesn't exist. Choose it again.")
	}
	s := &Site{Folder: folder, Notes: []string{}}
	hasIndex := exists(folder, "index.html")

	var pkg *pkgJSON
	if b, err := os.ReadFile(filepath.Join(folder, "package.json")); err == nil {
		pkg = &pkgJSON{}
		b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
		if err := json.Unmarshal(b, pkg); err != nil {
			return nil, fmt.Errorf("package.json in this folder can't be read: %v", err)
		}
	}

	useStatic := func(dir string) (*Site, error) {
		s.Kind, s.Folder, s.Label = "static", dir, "Static site"
		if dir != folder {
			rel, _ := filepath.Rel(folder, dir)
			when := ""
			if fi, err := os.Stat(filepath.Join(dir, "index.html")); err == nil {
				when = ", built " + fi.ModTime().Format("2 Jan 2006 15:04")
			}
			s.Notes = append(s.Notes, fmt.Sprintf("Using the finished build in %s%s.", rel, when))
		}
		s.Has404 = exists(dir, "404.html")
		return s, s.measure()
	}

	if pkg == nil {
		if hasIndex {
			return useStatic(folder)
		}
		if d := findBuild(folder, true); d != "" {
			return useStatic(d)
		}
		for _, f := range []string{"server.js", "index.js", "app.js"} {
			if exists(folder, f) {
				return nil, fmt.Errorf("Found %s but no package.json. Node.js apps need a package.json that lists their dependencies.", f)
			}
		}
		return nil, errors.New("No index.html or package.json here. Choose the folder that holds your finished website.")
	}

	start := strings.TrimSpace(pkg.Scripts["start"])
	_, hasBuild := pkg.Scripts["build"]

	if exists(folder, "server.js") && exists(folder, ".next", "BUILD_ID") && exists(folder, "node_modules", "next") {
		if b, _ := os.ReadFile(filepath.Join(folder, "server.js")); strings.Contains(string(b), "__NEXT_PRIVATE_STANDALONE_CONFIG") {
			s.Kind, s.Label, s.Standalone, s.KeepNext = "node", "Next.js standalone build", true, true
			s.Start = "node server.js"
			if !exists(folder, ".next", "static") {
				s.Notes = append(s.Notes, "Missing .next/static, so styles and scripts won't load. Copy it from the project's .next folder, or choose the project folder instead.")
			}
			return s, s.measure()
		}
	}

	isNext := pkg.has("next")
	export := false
	for _, f := range []string{"next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"} {
		if b, err := os.ReadFile(filepath.Join(folder, f)); err == nil && nextExport.Match(b) {
			export = true
		}
	}

	node := false
	switch {
	case isNext && export:
	case isNext:
		node, s.Label = true, "Next.js app"
		if strings.Contains(start, "next start") {
			s.Start = "npm start"
		} else if start != "" && !strings.Contains(start, "next dev") {
			s.Start = "npm start" // custom server
		} else {
			s.Start = "npx --no-install next start"
		}
	case start != "" && !staticStart.MatchString(start):
		node, s.Start, s.Label = true, "npm start", "Node.js app"
	case start == "" && pkg.has("express", "fastify", "koa", "hono", "@hapi/hapi", "@nestjs/core", "ws", "socket.io"):
		for _, f := range []string{pkg.Main, "server.js", "index.js", "app.js"} {
			if f != "" && exists(folder, f) {
				node, s.Start, s.Label = true, "node "+shq(filepath.ToSlash(f)), "Node.js app"
				break
			}
		}
	}

	if node {
		s.Kind = "node"
		s.Build = hasBuild
		if isNext {
			src := exists(folder, "app") || exists(folder, "pages") || exists(folder, "src")
			if !src && exists(folder, ".next", "BUILD_ID") {
				s.Build, s.KeepNext = false, true
			}
		} else if hasBuild && !exists(folder, "src") && !exists(folder, "tsconfig.json") &&
			(exists(folder, "dist") || exists(folder, "build") || exists(folder, ".output")) {
			s.Build = false
		}
		if s.Build {
			s.Notes = append(s.Notes, "The server installs the packages and runs the build script.")
		} else {
			s.Notes = append(s.Notes, "The server installs the packages.")
		}
		if m, _ := filepath.Glob(filepath.Join(folder, ".env*")); len(m) > 0 {
			var n []string
			for _, f := range m {
				if envUploaded(filepath.Base(f)) {
					n = append(n, filepath.Base(f))
				}
			}
			if len(n) > 0 {
				s.Notes = append(s.Notes, "Uploads "+strings.Join(n, ", ")+" for the app to use. It isn't public.")
			}
		}
		return s, s.measure()
	}

	// In Create React App projects public/index.html is only a template.
	if d := findBuild(folder, !pkg.has("react-scripts", "@vue/cli-service")); d != "" {
		return useStatic(d)
	}
	if hasIndex && !pkg.has("vite", "react-scripts", "webpack", "parcel", "@angular/cli", "@vue/cli-service") {
		return useStatic(folder)
	}
	if hasBuild {
		return nil, errors.New("This is the source code, not the finished site. Run \"npm run build\" in this folder, then choose it again.")
	}
	return nil, errors.New("This project has a package.json but no start script and no finished build, so there's nothing to run.")
}

func envUploaded(name string) bool {
	return name == ".env" || (strings.HasPrefix(name, ".env.") && !strings.Contains(name, "example") && !strings.Contains(name, "sample") && !strings.Contains(name, "development"))
}

func (s *Site) skip(rel string, isDir bool) bool {
	base := filepath.Base(rel)
	switch strings.ToLower(base) {
	case ".git", ".svn", ".hg", ".vscode", ".idea", ".ds_store", "thumbs.db", "desktop.ini":
		return true
	case "node_modules":
		return isDir && !s.Standalone
	}
	if strings.HasPrefix(base, ".env") {
		return s.Kind == "static" || !envUploaded(base)
	}
	if s.Kind == "node" {
		r := filepath.ToSlash(rel)
		if r == ".next" && !s.KeepNext || r == ".next/cache" || strings.HasPrefix(base, ".sitedrop-") {
			return true
		}
	}
	return false
}

type entry struct {
	abs, rel string
	size     int64
	mod      time.Time
	dir      bool
}

func (s *Site) walk(fn func(entry) error) error {
	return filepath.WalkDir(s.Folder, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("can't read %s: %w", p, err)
		}
		rel, err := filepath.Rel(s.Folder, p)
		if err != nil || rel == "." {
			return err
		}
		if s.skip(rel, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := os.Stat(p) // follows links to files
		if err != nil {
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			return fmt.Errorf("can't read %s: %w", p, err)
		}
		if !d.IsDir() && !fi.Mode().IsRegular() {
			return nil
		}
		return fn(entry{p, filepath.ToSlash(rel), fi.Size(), fi.ModTime(), d.IsDir()})
	})
}

func (s *Site) measure() error {
	html := 0
	err := s.walk(func(e entry) error {
		if e.dir {
			return nil
		}
		s.Files++
		s.Bytes += e.size
		if strings.HasSuffix(strings.ToLower(e.rel), ".html") {
			html++
		}
		if s.Files > 200000 {
			return errors.New("This folder has more than 200,000 files. Choose just the website folder.")
		}
		return nil
	})
	s.SPA = s.Kind == "static" && html == 1
	return err
}
