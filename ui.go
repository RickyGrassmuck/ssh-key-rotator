package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"unicode"
)

// UI handles prompts and output. In dry-run mode, Run only shows commands.
type UI struct {
	in     *bufio.Reader
	out    io.Writer
	errOut io.Writer
	color  bool
	dryRun bool
}

func newUI(dryRun bool) *UI {
	return &UI{
		in:     bufio.NewReader(os.Stdin),
		out:    os.Stdout,
		errOut: os.Stderr,
		color:  isTerminal(os.Stdout),
		dryRun: dryRun,
	}
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (u *UI) paint(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u *UI) Step(format string, a ...any) {
	fmt.Fprintf(u.out, "\n%s\n", u.paint("1;36", "== "+fmt.Sprintf(format, a...)+" =="))
}

func (u *UI) Info(format string, a ...any) { fmt.Fprintf(u.out, format+"\n", a...) }

func (u *UI) OK(format string, a ...any) {
	fmt.Fprintf(u.out, "%s %s\n", u.paint("32", "✓"), fmt.Sprintf(format, a...))
}

func (u *UI) Warn(format string, a ...any) {
	fmt.Fprintf(u.errOut, "%s %s\n", u.paint("33", "!"), fmt.Sprintf(format, a...))
}

// Die prints an error and exits.
func (u *UI) Die(format string, a ...any) {
	fmt.Fprintf(u.errOut, "%s\n", u.paint("31", "✗ "+fmt.Sprintf(format, a...)))
	os.Exit(1)
}

func (u *UI) readLine() string {
	s, err := u.in.ReadString('\n')
	if err != nil && s == "" {
		u.Die("No input; stopping.")
	}
	return strings.TrimRight(s, "\r\n")
}

// Ask prompts for a line of text, returning def when the answer is empty.
func (u *UI) Ask(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(u.out, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(u.out, "%s: ", prompt)
	}
	s := strings.TrimSpace(u.readLine())
	if s == "" {
		return def
	}
	return s
}

// Confirm asks a yes/no question.
func (u *UI) Confirm(q string, def bool) bool {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	fmt.Fprintf(u.out, "%s %s ", q, hint)
	s := strings.ToLower(strings.TrimSpace(u.readLine()))
	if s == "" {
		return def
	}
	return strings.HasPrefix(s, "y")
}

// Secret reads a line without echoing it when stdin is a terminal.
func (u *UI) Secret(prompt string) string {
	fmt.Fprintf(u.out, "%s: ", prompt)
	tty := isTerminal(os.Stdin)
	if tty {
		setEcho(false)
		defer setEcho(true)
	}
	s := strings.TrimSpace(u.readLine())
	if tty {
		fmt.Fprintln(u.out)
	}
	return s
}

func setEcho(on bool) {
	arg := "-echo"
	if on {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	_ = cmd.Run()
}

// Run shows a command and runs it attached to the terminal. In dry-run mode it only shows it.
func (u *UI) Run(name string, args ...string) error {
	u.ShowCmd(name, args...)
	if u.dryRun {
		return nil
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func (u *UI) ShowCmd(name string, args ...string) {
	parts := []string{shellQuote(name)}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	fmt.Fprintf(u.out, "%s %s\n", u.paint("1", "$"), strings.Join(parts, " "))
}

// output runs a read-only command (also in dry-run mode) and returns its stdout.
func output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return string(out), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), err
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_./=:@,+%~", r)
	}
	if strings.IndexFunc(s, func(r rune) bool { return !safe(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
