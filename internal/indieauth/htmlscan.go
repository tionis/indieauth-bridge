package indieauth

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// htmlTag is a <link> or <meta> element found in a document, with its
// lowercased attribute names and unescaped values.
type htmlTag struct {
	Name   string
	Attrs  map[string]string
	InHead bool
}

// headContent lists the elements that may appear in a document head. The
// head ends at </head>, <body>, or the first element not listed here, as an
// HTML parser would decide.
var headContent = map[atom.Atom]bool{
	atom.Html: true, atom.Head: true, atom.Meta: true, atom.Link: true,
	atom.Title: true, atom.Base: true, atom.Script: true, atom.Style: true,
	atom.Noscript: true, atom.Template: true,
}

// scanLinkAndMetaTags tokenizes an HTML document and returns its <link> and
// <meta> elements. Unlike pattern matching, the tokenizer does not report
// tags inside comments, scripts, styles, textareas or attribute values, so
// text a page merely displays cannot pose as markup.
func scanLinkAndMetaTags(body []byte) []htmlTag {
	var tags []htmlTag
	z := html.NewTokenizer(bytes.NewReader(body))
	inHead := true
	for {
		switch z.Next() {
		case html.ErrorToken:
			return tags
		case html.EndTagToken:
			name, _ := z.TagName()
			if atom.Lookup(name) == atom.Head {
				inHead = false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			a := atom.Lookup(name)
			if !headContent[a] {
				inHead = false
			}
			if a != atom.Link && a != atom.Meta {
				continue
			}
			attrs := map[string]string{}
			for hasAttr {
				var key, value []byte
				key, value, hasAttr = z.TagAttr()
				k := strings.ToLower(string(key))
				if _, seen := attrs[k]; !seen {
					attrs[k] = string(value)
				}
			}
			tags = append(tags, htmlTag{Name: a.String(), Attrs: attrs, InHead: inHead})
		}
	}
}
