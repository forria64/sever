package surface

import (
	"testing"

	"github.com/dop251/goja/ast"
	"github.com/forria64/sever/internal/signatures"
)

func testSinkSets() *signatures.Sets {
	return &signatures.Sets{
		SinkPatterns: []signatures.SinkPattern{
			{Name: "dom-innerhtml-assignment", Kind: signatures.SinkPropertyAssignment, Property: "innerHTML"},
			{Name: "dom-document-write", Kind: signatures.SinkMethodCall, Property: "write", ReceiverObject: "document"},
			{Name: "eval-call", Kind: signatures.SinkGlobalCall, Global: "eval"},
			{Name: "function-constructor", Kind: signatures.SinkConstructor, Global: "Function"},
			{
				Name: "set-timeout-string", Kind: signatures.SinkGlobalCall,
				Global: "setTimeout", FirstArg: signatures.SinkFirstArgString,
			},
			{
				Name: "set-interval-string", Kind: signatures.SinkGlobalCall,
				Global: "setInterval", FirstArg: signatures.SinkFirstArgString,
			},
			{
				Name: "object-timeout-string", Kind: signatures.SinkMethodCall,
				Property: "setTimeout", FirstArg: signatures.SinkFirstArgString,
			},
			{Name: "post-message", Kind: signatures.SinkMethodCall, Property: "postMessage"},
		},
	}
}

// TestDetectSinksPropertyAssignment pins the assignment shape: a
// member-property assignment matches with the assigned expression as
// the preview.
func TestDetectSinksPropertyAssignment(t *testing.T) {
	hits := DetectSinks([]byte(`el.innerHTML = user.displayName;`), testSinkSets(), 160)
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want one", hits)
	}
	if hits[0].Name != "dom-innerhtml-assignment" || hits[0].Receiver != "innerHTML" {
		t.Fatalf("hit wrong: %+v", hits[0])
	}
	if hits[0].Preview != "user.displayName" {
		t.Fatalf("preview wrong: %q", hits[0].Preview)
	}
}

// TestDetectSinksGlobalCallAndConstructor pins the global shapes.
func TestDetectSinksGlobalCallAndConstructor(t *testing.T) {
	hits := DetectSinks([]byte(`eval(input);var f=new Function(payload);`), testSinkSets(), 160)
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want eval and Function", hits)
	}
	if hits[0].Name != "eval-call" || hits[0].Preview != "input" {
		t.Fatalf("eval hit wrong: %+v", hits[0])
	}
	if hits[1].Name != "function-constructor" || hits[1].Preview != "payload" {
		t.Fatalf("constructor hit wrong: %+v", hits[1])
	}
}

// TestDetectSinksReceiverObjectNarrows pins the receiver-object gate:
// write on a non-document object never fires the document.write entry.
func TestDetectSinksReceiverObjectNarrows(t *testing.T) {
	hits := DetectSinks([]byte(`file.write(data);document.write(html);`), testSinkSets(), 160)
	if len(hits) != 1 || hits[0].Name != "dom-document-write" {
		t.Fatalf("hits = %+v, want only the document object match", hits)
	}
}

// TestDetectSinksIgnoresPropertyReads pins the false-positive class
// the regex lane had: reading a property, or mentioning the receiver
// in a string, is not a sink.
func TestDetectSinksIgnoresPropertyReads(t *testing.T) {
	body := []byte(`var v = el.innerHTML;log("innerHTML assignment");`)
	if hits := DetectSinks(body, testSinkSets(), 160); len(hits) != 0 {
		t.Fatalf("property read or string literal matched: %+v", hits)
	}
}

// TestDetectSinksCompoundAssignmentSkipped pins the operator gate:
// += on a sink property appends rather than replaces; recorded only
// on plain assignment, a conservative choice documented in the plan.
func TestDetectSinksCompoundAssignmentSkipped(t *testing.T) {
	hits := DetectSinks([]byte(`el.innerHTML += chunk;`), testSinkSets(), 160)
	if len(hits) != 0 {
		t.Fatalf("compound assignment matched: %+v", hits)
	}
}

// TestDetectSinksParseFailureFailsSoft pins the fail-soft contract: a
// bundle the parser cannot cover returns nil, never an error or panic.
func TestDetectSinksParseFailureFailsSoft(t *testing.T) {
	body := []byte(`el.innerHTML = {{{ no valid js`)
	if hits := DetectSinks(body, testSinkSets(), 160); hits != nil {
		t.Fatalf("parse failure produced hits: %+v", hits)
	}
}

// TestDetectSinksTruncatesPreview pins the snippet cap: a long
// assigned expression truncates to the byte budget.
func TestDetectSinksTruncatesPreview(t *testing.T) {
	body := []byte(`el.innerHTML = userInputVariableNameThatIsQuiteLongIndeed;`)
	hits := DetectSinks(body, testSinkSets(), 16)
	if len(hits) != 1 {
		t.Fatalf("hits = %+v", hits)
	}
	if len(hits[0].Preview) > 16 {
		t.Fatalf("preview not truncated: %q", hits[0].Preview)
	}
}

// TestDetectSinksFirstArgStringGate pins the setTimeout/setInterval
// argument-shape gate: callback and function-reference calls are not
// string sinks, while string, template, and concatenation arguments
// still match.
func TestDetectSinksFirstArgStringGate(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{name: "callback identifier", src: `setTimeout(fn, 100);`},
		{name: "arrow callback", src: `setInterval(() => {}, 10);`},
		{name: "function expression", src: `setTimeout(function(){}, 100);`},
		{name: "unknown identifier arg", src: `setTimeout(code, 100);`},
		{name: "optional callback", src: `setTimeout?.(fn, 100);`},
		{name: "method callback identifier", src: `timer.setTimeout(fn, 100);`},
		{name: "string literal", src: `setTimeout("alert(1)", 100);`, want: "set-timeout-string"},
		{name: "method string literal", src: `timer.setTimeout("alert(1)", 100);`, want: "object-timeout-string"},
		{name: "template literal", src: "setInterval(`alert(1)`, 10);", want: "set-interval-string"},
		{name: "string concatenation", src: `setTimeout("a" + b, 100);`, want: "set-timeout-string"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			hits := DetectSinks([]byte(test.src), testSinkSets(), 160)
			if test.want == "" {
				if len(hits) != 0 {
					t.Fatalf("src=%q hits = %+v, want none", test.src, hits)
				}
				return
			}
			if len(hits) != 1 || hits[0].Name != test.want {
				t.Fatalf("src=%q hits = %+v, want %s", test.src, hits, test.want)
			}
		})
	}
}

// TestDetectSinksNilSet returns nil, never a panic.
func TestDetectSinksNilSet(t *testing.T) {
	if hits := DetectSinks([]byte(`eval(x)`), nil, 160); hits != nil {
		t.Fatalf("nil set produced hits: %+v", hits)
	}
}

// TestDetectSinksModernSyntaxParses pins the ES2020 coverage: optional
// chaining and nullish coalescing parse and walk. `eval?.(x)` unwraps
// the optional chain to the identifier and matches the global shape.
func TestDetectSinksModernSyntaxParses(t *testing.T) {
	body := []byte(`var v = a?.b?.payload ?? d;eval?.(x);`)
	hits := DetectSinks(body, testSinkSets(), 160)
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want the eval call through optional syntax", hits)
	}
	if hits[0].Name != "eval-call" {
		t.Fatalf("hit wrong: %+v", hits[0])
	}
}

// TestDetectSinksArrowAndClassBodies pins the container coverage: an
// eval inside an arrow function body or a class method body is walked,
// not skipped - arrows are the dominant shape in modern bundles.
func TestDetectSinksArrowAndClassBodies(t *testing.T) {
	sets := testSinkSets()
	cases := []string{
		`var f=(x)=>{eval(x);};`,
		`var f=(x)=>eval(x);`,
		`class C{m(x){eval(x);}}`,
		`class C{f=eval(x);}`,
		`function g(x){eval(x);}`,
		`for(const x of list){eval(x);}`,
		`async function h(){await eval(x);}`,
	}
	for _, src := range cases {
		if hits := DetectSinks([]byte(src), sets, 160); len(hits) != 1 {
			t.Fatalf("src=%q hits = %+v, want one", src, hits)
		}
	}
}

// TestDetectSinksTypedNilNodeSurvives pins the live-target crash: a
// typed-nil pointer carried in the ast.Node interface passes the
// plain nil check, and a walker case touching it must not panic.
// The walker guards with a reflect nil check; DetectSinks recovers
// as the last line of defense.
func TestDetectSinksTypedNilNodeSurvives(t *testing.T) {
	w := &sinkWalker{body: []byte("x"), sets: testSinkSets(), maxSnippetBytes: 160}
	var nilIf *ast.IfStatement
	w.walkNode(nilIf, &ast.BlockStatement{List: []ast.Statement{nilIf}})
	if len(w.hits) != 0 {
		t.Fatalf("nil nodes produced hits: %+v", w.hits)
	}
}
