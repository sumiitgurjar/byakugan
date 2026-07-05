// Package version holds the tool's identity: name, description, semantic
// version, and author, plus the startup banner/quote. Kept as one small
// package so any other package (core, console, schema generation) can
// reference the same values without import cycles.
package version

const (
	Name        = "Byakugan"
	Version     = "1.0.0"
	Author      = "naruto"
	Description = "Byakugan sees through the code — a fast, zero-dependency JavaScript reconnaissance and static analysis engine that uncovers secrets, endpoints, and vulnerabilities hidden inside production JS bundles."
	Quote       = `"Even in the deepest shadows of minified code, nothing stays hidden."`
)

// Banner is plain ASCII (no unicode box-drawing) so it renders correctly on
// every terminal, including legacy Windows consoles.
const Banner = `
        .-""""""-.
      /   O    O   \        B Y A K U G A N
     |      __       |      All-Seeing JS Reconnaissance Engine
      \   '----'    /
        '-........-'
`
