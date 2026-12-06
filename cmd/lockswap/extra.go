package main

// Kaevex toolkit commands: policy, manifest, watch, selftest, doctor, bench, completion, about.
// Copyright (c) 2026 Kaevex (https://github.com/kaevexsec). MIT License, see LICENSE.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	ls "github.com/kaevexsec/lockswap"
)

var allCommands = []string{"keygen", "key", "encrypt", "decrypt", "inspect", "verify", "lock", "scan", "report", "audit",
	"migrate", "convert", "run", "plan", "layer", "suite", "policy", "manifest", "watch", "selftest", "doctor", "bench", "completion",
	"about", "list", "version", "help"}

var allFlags = []string{"--in", "--out", "--to", "--key", "--old-key", "--verify-key", "--src", "--stage", "--state",
	"--phase", "--policy", "--preset", "--plan", "--file", "--format", "--data-alg", "--from-format", "--legacy-key-hex",
	"--legacy-iter", "--include", "--exclude", "--log", "--json", "--dry-run", "--in-place", "--keep-old", "--dual",
	"--confirm-purge", "--protect", "--bits", "--type", "--shares", "--threshold", "--share", "--pem", "--id",
	"--interval", "--size", "--suite", "--prefix"}

// runExtra handles the commands that are not part of the original switch.
// It returns false if cmd is not one of them.
func runExtra(cmd, sub string, o *opts) bool {
	switch cmd {
	case "layer":
		runLayer(sub, o)
	case "suite":
		runSuite(sub, o)
	case "policy":
		runPolicy(sub, o)
	case "manifest":
		runManifest(sub, o)
	case "watch":
		runWatch(o)
	case "selftest":
		runSelfTest(o)
	case "doctor":
		runDoctor(o)
	case "bench":
		runBench(o)
	case "completion":
		runCompletion(sub)
	case "about":
		fmt.Println(ls.Logo)
		fmt.Println()
		fmt.Println(ls.Banner())
		fmt.Println(ls.Copyright())
		fmt.Println("Licensed under the MIT License. lockswap was created by Mohamed Sarhan; the original copyright")
		fmt.Println("notice is kept in LICENSE as the license requires.")
	default:
		return false
	}
	return true
}

func policyFrom(o *opts) *ls.Policy {
	switch {
	case o.policyPath != "":
		p, err := ls.LoadPolicy(o.policyPath)
		if err != nil {
			die("%v", err)
		}
		return p
	case o.preset != "":
		p, err := ls.PolicyPreset(o.preset)
		if err != nil {
			die("%v", err)
		}
		return p
	}
	usageErr("needs --policy FILE or --preset NAME")
	return nil
}

func runPolicy(sub string, o *opts) {
	switch sub {
	case "list":
		m := map[string]string{}
		for _, n := range ls.PolicyPresets() {
			m[n] = ls.PresetDescription(n)
		}
		printJSON(m)
	case "show":
		if o.preset == "" {
			usageErr("policy show needs --preset NAME")
		}
		printJSON(policyFrom(o))
	case "init":
		if o.preset == "" || o.out == "" {
			usageErr("policy init needs --preset NAME and --out FILE")
		}
		if _, err := os.Stat(o.out); err == nil {
			die("%s already exists", o.out)
		}
		b, _ := json.MarshalIndent(policyFrom(o), "", "  ")
		if err := os.WriteFile(o.out, append(b, '\n'), 0o644); err != nil {
			die("%v", err)
		}
		fmt.Println("wrote", o.out)
	default:
		usageErr("policy needs list, show or init")
	}
}

// excludeSelf keeps a manifest stored inside the tree from showing up as an added file.
func excludeSelf(f *ls.Filter, src, file string) *ls.Filter {
	rel, err := filepath.Rel(src, file)
	if err != nil || strings.HasPrefix(rel, "..") {
		return f
	}
	out := &ls.Filter{}
	if f != nil {
		*out = *f
	}
	out.Exclude = append(append([]string{}, out.Exclude...), filepath.ToSlash(rel))
	return out
}

func runManifest(sub string, o *opts) {
	if o.src == "" {
		usageErr("manifest %s needs --src DIR", sub)
	}
	switch sub {
	case "create":
		if o.out == "" {
			usageErr("manifest create needs --out FILE")
		}
		m, err := ls.BuildManifest(o.src, excludeSelf(o.filter(), o.src, o.out))
		if err != nil {
			die("%v", err)
		}
		if err := m.Save(o.out); err != nil {
			die("%v", err)
		}
		fmt.Printf("wrote %s: %d file(s). Store it somewhere the data owner cannot silently change.\n", o.out, len(m.Files))
	case "verify":
		if o.file == "" {
			usageErr("manifest verify needs --file FILE")
		}
		m, err := ls.LoadManifest(o.file)
		if err != nil {
			die("%v", err)
		}
		d, err := m.Verify(o.src, excludeSelf(o.filter(), o.src, o.file))
		if err != nil {
			die("%v", err)
		}
		printJSON(d)
		if len(d) > 0 {
			fmt.Fprintf(os.Stderr, "lockswap: %d difference(s) from the manifest\n", len(d))
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, "manifest verified: no differences")
	default:
		usageErr("manifest needs create or verify")
	}
}

func runWatch(o *opts) {
	if o.src == "" {
		usageErr("watch needs --src DIR")
	}
	pol := policyFrom(o)
	every, err := time.ParseDuration(o.interval)
	if err != nil || every < time.Second {
		usageErr("--interval must be a duration of at least 1s, like 30s or 5m")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintf(os.Stderr, "watching %s every %s, Ctrl-C to stop\n", o.src, every)
	err = ls.Watch(ctx, o.src, pol, o.filter(), every, func(ev ls.WatchEvent) {
		b, _ := json.Marshal(ev)
		fmt.Println(string(b))
	})
	if err != nil {
		die("%v", err)
	}
}

func runSelfTest(o *opts) {
	rs := ls.SelfTest()
	failed := 0
	for _, r := range rs {
		if !r.OK {
			failed++
		}
	}
	if o.jsonOut {
		printJSON(rs)
	} else {
		for _, r := range rs {
			mark := "ok  "
			if !r.OK {
				mark = "FAIL"
			}
			fmt.Printf("[%s] %-72s %5d ms\n", mark, r.Name, r.Millis)
			if r.Detail != "" {
				fmt.Printf("       %s\n", r.Detail)
			}
		}
		fmt.Printf("\n%d step(s), %d failed\n", len(rs), failed)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

type doctorCheck struct {
	Level  string `json:"level"`
	Check  string `json:"check"`
	Detail string `json:"detail,omitempty"`
}

func runDoctor(o *opts) {
	var cs []doctorCheck
	add := func(level, check, f string, a ...any) {
		cs = append(cs, doctorCheck{level, check, fmt.Sprintf(f, a...)})
	}
	add("ok", "build", "lockswap %s on %s/%s (%s)", ls.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	add("ok", "registry", "%d lock scheme(s), %d data cipher(s), %d legacy format(s)", len(ls.Locks()), len(ls.Ciphers()), len(ls.Formats()))
	for _, name := range []string{"LOCKSWAP_PASSPHRASE", "LOCKSWAP_NEW_PASSPHRASE", "LOCKSWAP_LEGACY_PASSPHRASE", "LOCKSWAP_KEY_PASSPHRASE"} {
		if os.Getenv(name) != "" {
			add("warn", "environment", "%s is set in this shell. Unset it when you are done so it does not leak into child processes or shell history.", name)
		}
	}
	dir := o.src
	if dir == "" {
		dir = "."
	}
	keys, _ := filepath.Glob(filepath.Join(dir, "*.key.json"))
	for _, p := range keys {
		k, err := ls.LoadKey(p, "")
		if err != nil {
			add("fail", "key file", "%s: %v", p, err)
			continue
		}
		if k.Enc == nil && k.Private != nil {
			add("warn", "key file", "%s holds an unprotected private key. Use: key protect --key %s --out NEW (with LOCKSWAP_KEY_PASSPHRASE).", p, p)
		} else {
			add("ok", "key file", "%s (%s, id %s)", p, k.Type, k.ID)
		}
		if st, err := os.Stat(p); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			add("warn", "permissions", "%s is readable by other users (mode %o). Run: chmod 600 %s", p, st.Mode().Perm(), p)
		}
	}
	if len(keys) == 0 {
		add("ok", "key file", "no *.key.json in %s", dir)
	}
	if o.src != "" {
		if rp, err := ls.BuildReport(o.src, o.filter()); err != nil {
			add("fail", "readiness", "%v", err)
		} else if rp.Files == 0 {
			add("ok", "readiness", "no lockswap files under %s", o.src)
		} else if rp.QuantumSafe < rp.Files {
			add("warn", "readiness", "%.1f%% quantum-ready (%d of %d files, grade %s). Run: lockswap report --src %s --format html --out report.html",
				rp.ReadyPct, rp.QuantumSafe, rp.Files, ls.ReadinessGrade(rp.ReadyPct), o.src)
		} else {
			add("ok", "readiness", "100%% quantum-ready (%d files)", rp.Files)
		}
	}
	bad := 0
	if o.jsonOut {
		printJSON(cs)
	}
	for _, c := range cs {
		if c.Level == "fail" {
			bad++
		}
		if !o.jsonOut {
			fmt.Printf("[%-4s] %-12s %s\n", c.Level, c.Check, c.Detail)
		}
	}
	if bad > 0 {
		os.Exit(1)
	}
}

func runBench(o *opts) {
	if o.megabytes <= 0 {
		usageErr("--size must be a positive number of megabytes")
	}
	for _, r := range ls.Benchmark(o.megabytes) {
		switch {
		case r.Detail != "":
			fmt.Printf("%-40s error: %s\n", r.Name, r.Detail)
		case r.MBPerSec > 0:
			fmt.Printf("%-40s %10.0f MB/s\n", r.Name, r.MBPerSec)
		default:
			fmt.Printf("%-40s %10.0f ops/s\n", r.Name, r.OpsPerSec)
		}
	}
}

func runCompletion(shell string) {
	cmds, flags := strings.Join(allCommands, " "), strings.Join(allFlags, " ")
	bash := `_lockswap() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "` + cmds + `" -- "$cur") )
    return
  fi
  case "${COMP_WORDS[1]}" in
    key)        [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "info fingerprint protect unprotect import split combine" -- "$cur") ); return; } ;;
    lock)       [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "add remove" -- "$cur") ); return; } ;;
    plan)       [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "init validate show status run" -- "$cur") ); return; } ;;
    layer)      [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "add remove info" -- "$cur") ); return; } ;;
    suite)      [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "list show validate keygen lock apply" -- "$cur") ); return; } ;;
    policy)     [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "list show init" -- "$cur") ); return; } ;;
    manifest)   [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "create verify" -- "$cur") ); return; } ;;
    completion) [ "$COMP_CWORD" -eq 2 ] && { COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") ); return; } ;;
  esac
  case "${COMP_WORDS[COMP_CWORD-1]}" in
    --suite)  COMPREPLY=( $(compgen -W "` + strings.Join(ls.SuiteNames(), " ") + `" -- "$cur") ); return ;;
    --preset) COMPREPLY=( $(compgen -W "` + strings.Join(ls.PolicyPresets(), " ") + `" -- "$cur") ); return ;;
    --phase)  COMPREPLY=( $(compgen -W "stage cutover purge rollback status audit" -- "$cur") ); return ;;
    --format) COMPREPLY=( $(compgen -W "json csv md html sarif" -- "$cur") ); return ;;
    --type)   COMPREPLY=( $(compgen -W "` + strings.Join(ls.Locks(), " ") + `" -- "$cur") ); return ;;
    --data-alg) COMPREPLY=( $(compgen -W "` + strings.Join(ls.Ciphers(), " ") + `" -- "$cur") ); return ;;
    --in|--out|--key|--old-key|--to|--verify-key|--src|--stage|--state|--file|--policy|--plan|--pem|--share|--log)
      COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
  esac
  COMPREPLY=( $(compgen -W "` + flags + `" -- "$cur") )
}
complete -o default -F _lockswap lockswap
`
	switch shell {
	case "bash":
		fmt.Print(bash)
	case "zsh":
		fmt.Print("autoload -U +X bashcompinit && bashcompinit\n" + bash)
	case "fish":
		fmt.Println("complete -c lockswap -f")
		fmt.Printf("complete -c lockswap -n '__fish_use_subcommand' -a '%s'\n", cmds)
		for _, f := range allFlags {
			fmt.Printf("complete -c lockswap -l %s\n", strings.TrimPrefix(f, "--"))
		}
	case "powershell":
		fmt.Printf(`Register-ArgumentCompleter -Native -CommandName lockswap -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $words = '%s %s' -split ' '
  $words | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`, cmds, flags)
	default:
		usageErr("completion needs bash, zsh, fish or powershell")
	}
}

func runLayer(sub string, o *opts) {
	sec := secrets()
	if o.src == "" {
		usageErr("layer %s needs --src FILE|DIR", sub)
	}
	e := &ls.Engine{Filter: o.filter(), OnResult: o.onResult(), DataAlg: o.dataAlg}
	st, err := os.Stat(o.src)
	if err != nil {
		die("%v", err)
	}
	var rs []ls.Result
	switch sub {
	case "add":
		if len(o.to) == 0 && sec.New == "" {
			usageErr("layer add needs --to NEWPUB (or LOCKSWAP_NEW_PASSPHRASE)")
		}
		if len(o.verifyKeys) == 0 && sec.New == "" {
			usageErr("layer add needs --verify-key NEWPRIV: the new layer is opened again and compared before it replaces the file")
		}
		e.Target = &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New}
		e.Verify = &ls.Unlocker{Keys: loadKeys(o.verifyKeys), Pass: sec.New}
		if st.IsDir() {
			rs, err = e.AddLayerTree(o.src, o.dry)
		} else {
			rs = []ls.Result{e.AddLayer(o.src, o.dry)}
		}
	case "remove":
		if len(o.keys) == 0 && sec.Old == "" {
			usageErr("layer remove needs --key OUTERPRIV (or LOCKSWAP_PASSPHRASE)")
		}
		e.Old = &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}
		if st.IsDir() {
			rs, err = e.RemoveLayerTree(o.src, o.dry)
		} else {
			rs = []ls.Result{e.RemoveLayer(o.src, o.dry)}
		}
	case "info":
		if len(o.keys) > 0 || sec.Old != "" {
			e.Old = &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}
		}
		out := map[string]*ls.LayerReport{}
		paths := []string{o.src}
		if st.IsDir() {
			found, serr := e.Scan(o.src)
			if serr != nil {
				die("%v", serr)
			}
			paths = nil
			for _, r := range found {
				paths = append(paths, r.Path)
			}
		}
		for _, p := range paths {
			rep, rerr := e.LayerInfo(p)
			if rerr != nil {
				die("%s: %v", p, rerr)
			}
			out[p] = rep
		}
		printJSON(out)
		return
	default:
		usageErr("layer needs add, remove or info")
	}
	if err != nil {
		die("%v", err)
	}
	printJSON(rs)
	summarize(rs)
	exitOnFailed(rs)
}

func runSuite(sub string, o *opts) {
	if sub == "list" {
		for _, n := range ls.SuiteNames() {
			s, _ := ls.GetSuite(n)
			var layers []string
			for _, l := range s.Layers {
				layers = append(layers, strings.Join(l.Locks, "+")+"/"+l.DataAlg)
			}
			fmt.Printf("%-10s %s\n           layers (inner first): %s\n", n, s.Description, strings.Join(layers, "  >  "))
		}
		return
	}
	if o.suite == "" {
		usageErr("suite %s needs --suite NAME|FILE", sub)
	}
	s, err := ls.GetSuite(o.suite)
	if err != nil {
		die("%v", err)
	}
	if err := s.Validate(); err != nil {
		die("%v", err)
	}
	sec := secrets()
	switch sub {
	case "show":
		printJSON(s)
	case "validate":
		fmt.Printf("suite %q is valid: %d layer(s)\n", s.Name, len(s.Layers))
	case "keygen":
		if o.prefix == "" {
			usageErr("suite keygen needs --prefix P")
		}
		pass := ""
		if o.protect {
			if sec.KeyPass == "" {
				die("--protect needs LOCKSWAP_KEY_PASSPHRASE in the environment")
			}
			pass = sec.KeyPass
		}
		files, err := s.GenerateKeys(o.prefix, pass)
		for _, f := range files {
			fmt.Println("wrote", f)
		}
		if err != nil {
			die("%v", err)
		}
		fmt.Println("Keep every *.key.json file secret, and keep the keys of different layers in different places.")
	case "lock":
		if o.in == "" || o.out == "" || o.prefix == "" {
			usageErr("suite lock needs --prefix P --in DIR --out DIR")
		}
		sk, err := s.LoadKeys(o.prefix, sec.KeyPass, true)
		if err != nil {
			die("%v", err)
		}
		rs, err := s.LockTree(o.in, o.out, sk, o.dry, o.filter(), o.onResult())
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		summarize(rs)
		exitOnFailed(rs)
	case "apply":
		if o.src == "" || o.prefix == "" || (len(o.keys) == 0 && sec.Old == "") {
			usageErr("suite apply needs --prefix P --src DIR and the old key(s): --key OLD (or LOCKSWAP_PASSPHRASE)")
		}
		sk, err := s.LoadKeys(o.prefix, sec.KeyPass, true)
		if err != nil {
			die("%v", err)
		}
		old := &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}
		rs, err := s.ApplyTree(o.src, old, sk, o.dry, o.filter(), o.onResult())
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		summarize(rs)
		exitOnFailed(rs)
	default:
		usageErr("suite needs list, show, validate, keygen, lock or apply")
	}
}
