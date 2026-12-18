// Package svgcard holds what the comparison cards share: text drawing, clipping and the base style.
package svgcard

import (
	"fmt"
	"html"
	"strings"
)

// BaseStyle is the font every card's text uses. Each card adds its own classes after it.
const BaseStyle = `text{font:14px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:#1f2328}`

// Canvas collects a card's SVG elements.
type Canvas struct {
	strings.Builder
}

// Text draws s, escaped, at x and y.
func (c *Canvas) Text(x, y float64, class, anchor, s string) {
	fmt.Fprintf(c, `<text x="%.1f" y="%.1f" class="%s" text-anchor="%s">%s</text>`, x, y, class, anchor, html.EscapeString(s))
}

// Clip shortens s to n characters, ending it with an ellipsis when it was longer.
func Clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
