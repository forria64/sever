package extract

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/net/html"
)

// Harvested carries what one page's HTML yielded.
type Harvested struct {
	Links          []string
	Assets         []string
	Bundles        []string
	Forms          []Form
	MetaRefresh    string
	Title          string
	LinksTruncated int
	FormsTruncated int
	// Routes carries framework routes mined from the page body by the
	// headless render lane (the static pass leaves it empty: route
	// mining over static bodies stays bundle territory).
	Routes []RouteHit
}

// Form is one harvested form.
type Form struct {
	Action  string
	Method  string
	Enctype string
	Fields  []string
}

// Harvest traverses the document in document order: links, assets,
// script bundles, forms, base re-basing, srcset candidates, htmx
// targets, and meta-refresh.
func Harvest(page *html.Node, baseURL string, maxLinks, maxForms int) Harvested {
	out := Harvested{}

	// Document-order <base> re-basing: a <base href> earlier in the
	// document rewrites every relative reference.
	effectiveBase := baseURL
	for node := page; node != nil; node = NextDocumentOrder(node) {
		if node.Type != html.ElementNode || node.Data != "base" {
			continue
		}
		for _, attr := range node.Attr {
			if attr.Key == "href" && attr.Val != "" {
				if rebased := NormalizeURL(attr.Val, baseURL); rebased != "" {
					effectiveBase = rebased
				}
			}
		}
		break
	}

	for node := page; node != nil; node = NextDocumentOrder(node) {
		if node.Type != html.ElementNode {
			continue
		}
		// htmx targets live on any element (anchors, buttons, divs),
		// so the attribute scan is element-wide.
		for _, attr := range node.Attr {
			if attr.Key == "hx-get" || attr.Key == "hx-post" {
				if target := NormalizeURL(attr.Val, effectiveBase); target != "" {
					out.Links = append(out.Links, target)
				}
			}
		}
		switch node.Data {
		case "a":
			for _, attr := range node.Attr {
				if attr.Key == "href" {
					if link := NormalizeURL(attr.Val, effectiveBase); link != "" {
						out.Links = append(out.Links, link)
					}
				}
			}
		case "script":
			src := ""
			for _, attr := range node.Attr {
				if attr.Key == "src" {
					src = attr.Val
				}
			}
			if src != "" {
				if asset := NormalizeURL(src, effectiveBase); asset != "" {
					out.Bundles = append(out.Bundles, asset)
					out.Assets = append(out.Assets, asset)
				}
			}
		case "link":
			for _, attr := range node.Attr {
				if attr.Key == "href" && attr.Val != "" {
					if asset := NormalizeURL(attr.Val, effectiveBase); asset != "" {
						out.Assets = append(out.Assets, asset)
					}
				}
			}
		case "img", "source":
			for _, attr := range node.Attr {
				if attr.Key == "src" || attr.Key == "srcset" {
					for _, candidate := range srcsetCandidates(attr.Val) {
						if asset := NormalizeURL(candidate, effectiveBase); asset != "" {
							out.Assets = append(out.Assets, asset)
						}
					}
				}
			}
		case "form":
			if len(out.Forms) < maxForms {
				out.Forms = append(out.Forms, harvestForm(node, effectiveBase))
			} else {
				out.FormsTruncated++
			}
		case "meta":
			var httpEquiv, content string
			for _, attr := range node.Attr {
				switch attr.Key {
				case "http-equiv":
					httpEquiv = strings.ToLower(attr.Val)
				case "content":
					content = attr.Val
				}
			}
			if httpEquiv == "refresh" && content != "" && out.MetaRefresh == "" {
				// First refresh wins: browsers honor the earliest one.
				out.MetaRefresh = metaRefreshTarget(content, effectiveBase)
			}
		case "title":
			if out.Title == "" {
				out.Title = strings.TrimSpace(TextContent(node))
			}
		}
	}

	if len(out.Links) > maxLinks {
		out.LinksTruncated = len(out.Links) - maxLinks
		out.Links = out.Links[:maxLinks]
	}
	return out
}

func harvestForm(node *html.Node, base string) Form {
	form := Form{}
	for _, attr := range node.Attr {
		switch attr.Key {
		case "action":
			form.Action = NormalizeURL(attr.Val, base)
			if form.Action == "" {
				// Same-document action: the base URL itself.
				form.Action = base
			}
		case "method":
			form.Method = strings.ToUpper(attr.Val)
		case "enctype":
			form.Enctype = attr.Val
		}
	}
	if form.Method == "" {
		form.Method = "GET"
	}
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && (current.Data == "input" ||
			current.Data == "select" || current.Data == "textarea" ||
			current.Data == "button") {
			for _, attr := range current.Attr {
				if attr.Key == "name" && attr.Val != "" {
					form.Fields = append(form.Fields, attr.Val)
					break
				}
			}
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return form
}

// metaRefreshTarget extracts the URL from "0; url=/target". The
// case-folded search runs on its own lowered copy and slices from that
// same copy: slicing the original by offsets found in the lowered form
// misaligns when a multi-byte rune shrinks under lowercasing.
func metaRefreshTarget(content, base string) string {
	lowered := strings.ToLower(content)
	idx := strings.Index(lowered, "url=")
	if idx < 0 {
		return ""
	}
	return NormalizeURL(strings.TrimSpace(lowered[idx+4:]), base)
}

func srcsetCandidates(value string) []string {
	var candidates []string
	for _, part := range strings.Split(value, ",") {
		fields := strings.Fields(part)
		if len(fields) > 0 {
			candidates = append(candidates, fields[0])
		}
	}
	return candidates
}

func TextContent(node *html.Node) string {
	var builder strings.Builder
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.TextNode {
			builder.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return builder.String()
}

// NextDocumentOrder iterates the whole tree in document order.
func NextDocumentOrder(node *html.Node) *html.Node {
	if node.FirstChild != nil {
		return node.FirstChild
	}
	for sibling := node; sibling != nil; sibling = sibling.Parent {
		if sibling.NextSibling != nil {
			return sibling.NextSibling
		}
	}
	return nil
}

// HashBody returns the hex sha256 the body-hash dedup uses.
func HashBody(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}
