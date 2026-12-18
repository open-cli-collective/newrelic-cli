package svgcard

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTextEscapes(t *testing.T) {
	var c Canvas
	c.Text(1, 2.5, "m", "end", "a<b & 'c'")
	assert.Equal(t, `<text x="1.0" y="2.5" class="m" text-anchor="end">a&lt;b &amp; &#39;c&#39;</text>`, c.String())
}

func TestClip(t *testing.T) {
	assert.Equal(t, "abc", Clip("abc", 3))
	assert.Equal(t, "ab…", Clip("abcd", 3))
	assert.Equal(t, "éé…", Clip("éééé", 3))
}
