package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	ecoGo  = "Go"
	ecoNPM = "npm"
)

type dep struct {
	ecosystem, name, version string
	files                    []string
}

// findDeps は、dir の下の go.mod と package-lock.json の依存を、同じ版を 1 つにまとめて返す。
func findDeps(ctx context.Context, dir string) ([]dep, error) {
	type key struct{ ecosystem, name, version string }
	found := map[key][]string{}
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if path != dir && (strings.HasPrefix(e.Name(), ".") || e.Name() == "node_modules" || e.Name() == "testdata" || e.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		var deps []dep
		switch e.Name() {
		case "go.mod":
			deps, err = goDeps(ctx, path)
		case "package-lock.json":
			deps, err = npmDeps(path)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, d := range deps {
			k := key{d.ecosystem, d.name, d.version}
			if !slices.Contains(found[k], path) {
				found[k] = append(found[k], path)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []dep
	for k, files := range found {
		out = append(out, dep{k.ecosystem, k.name, k.version, files})
	}
	slices.SortFunc(out, func(a, b dep) int {
		return cmp.Or(cmp.Compare(a.ecosystem, b.ecosystem), cmp.Compare(a.name, b.name), compareVersions(a.version, b.version))
	})
	return out, nil
}

// goDeps は go.mod の require。Go 1.17 からは、ビルドに使う間接の依存もすべてここに並ぶ。
func goDeps(ctx context.Context, path string) ([]dep, error) {
	type module struct{ Path, Version string }
	var mod struct {
		Require []module
		Replace []struct{ Old, New module }
	}
	b, err := goCommand(ctx, "mod", "edit", "-json", path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &mod); err != nil {
		return nil, err
	}
	var out []dep
	for _, m := range mod.Require {
		for _, r := range mod.Replace {
			if r.Old.Path == m.Path && (r.Old.Version == "" || r.Old.Version == m.Version) {
				m = r.New
				break
			}
		}
		if m.Version != "" { // 手元のディレクトリーへの replace には版が無い
			out = append(out, dep{ecosystem: ecoGo, name: m.Path, version: m.Version})
		}
	}
	return out, nil
}

func npmDeps(path string) ([]dep, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name, Version string
			Link          bool
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	if lock.LockfileVersion < 2 {
		return nil, errors.New("lockfileVersion は 2 以上に対応している（npm 7 以上で作り直す）")
	}
	var out []dep
	for at, p := range lock.Packages {
		i := strings.LastIndex(at, "node_modules/")
		if i < 0 || p.Link || p.Version == "" {
			continue
		}
		name := p.Name // 別名で入れたものにだけ付く
		if name == "" {
			name = at[i+len("node_modules/"):]
		}
		out = append(out, dep{ecosystem: ecoNPM, name: name, version: p.Version})
	}
	return out, nil
}

func goCommand(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return b, nil
}
