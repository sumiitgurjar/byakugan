package console

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	Green   = "\033[32m"
	Red     = "\033[31m"
	Yellow  = "\033[33m"
	Cyan    = "\033[36m"
	Magenta = "\033[35m"
)

var (
	IsWindows  = runtime.GOOS == "windows"
	BulletChar = "•"
	FillChar   = "█"
	EmptyChar  = "░"

	// Out is where human-readable progress/step/summary output is written.
	// Callers producing machine-readable stdout (e.g. --format ndjson) can
	// repoint this at os.Stderr so scan data on stdout stays parseable.
	Out io.Writer = os.Stdout
)

func init() {
	if IsWindows {
		BulletChar = "*"
		FillChar = "="
		EmptyChar = "-"
	}
}

// PrintBanner prints the startup ASCII banner followed by a tagline/quote,
// in the tool's accent color. Skipped entirely when Out isn't a terminal
// consumer that wants it (callers redirect Out to stderr for machine-
// readable formats, where this still prints but stays out of stdout).
func PrintBanner(banner string, quote string) {
	fmt.Fprintf(Out, "%s%s%s\n", Cyan, banner, Reset)
	fmt.Fprintf(Out, "%s%s%s\n\n", Bold, quote, Reset)
}

func PrintStep(message string, symbol string) {
	sym := symbol
	if symbol == "+" {
		sym = Green + "[+]" + Reset
	} else if symbol == "•" {
		sym = Cyan + "[" + BulletChar + "]" + Reset
	} else if symbol == "-" {
		sym = Red + "[-]" + Reset
	} else if symbol == "!" {
		sym = Yellow + "[!]" + Reset
	} else {
		sym = "[" + symbol + "]"
	}
	fmt.Fprintf(Out, "%s%s %s%s\n", Bold, sym, message, Reset)
}

func DrawProgressBar(iteration int, total int, prefix string, length int) {
	if total <= 0 {
		return
	}
	percent := float64(iteration) / float64(total) * 100
	filledLength := int(float64(length) * float64(iteration) / float64(total))
	if filledLength < 0 {
		filledLength = 0
	}
	if filledLength > length {
		filledLength = length
	}
	
	bar := strings.Repeat(FillChar, filledLength) + strings.Repeat(EmptyChar, length-filledLength)

	fmt.Fprintf(Out, "\r%s%s[%s]%s %-25s |%s%s%s| %d/%d (%.1f%%)", Bold, Cyan, BulletChar, Reset, prefix, Cyan, bar, Reset, iteration, total, percent)
	os.Stdout.Sync()
	if iteration == total {
		fmt.Fprintln(Out)
	}
}
