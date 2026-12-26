package extract

import (
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
	"github.com/forria64/sever/internal/signatures"
)

// SinkHit is one dangerous receiver matched in a bundle's AST. The
// Preview is the source slice of the assigned or called expression,
// evidence of the receiver and never a loot dump; Offset locates the
// match in the bundle body.
type SinkHit struct {
	Name     string
	Receiver string
	Preview  string
	Offset   int
}

// DetectSinks parses the bundle source with the goja parser and walks
// the AST against the signature sink patterns. Fail-soft: a parse
// error returns nil - bundle mining never aborts on syntax the parser
// does not cover, and the receiver knowledge lives in the signature
// table while the node-kind matching lives here.
func DetectSinks(body []byte, sets *signatures.Sets, maxSnippetBytes int) (hits []SinkHit) {
	if sets == nil || len(sets.SinkPatterns) == 0 || len(body) == 0 {
		return nil
	}
	program, err := parser.ParseFile(nil, "", body, 0, parser.WithDisableSourceMaps)
	if err != nil || program == nil {
		return nil
	}
	// The walker is a hand-rolled recursion over a third-party AST;
	// a node shape it mishandles must degrade to no sinks for the
	// bundle, never take the server down. The named return keeps the
	// hits accumulated before the panic when recovery is possible.
	defer func() {
		if r := recover(); r != nil {
			hits = nil
		}
	}()
	w := &sinkWalker{body: body, sets: sets, maxSnippetBytes: maxSnippetBytes}
	w.walkNode(programBody(program)...)
	return w.hits
}

// programBody widens the program's statement list for the walker.
func programBody(p *ast.Program) []ast.Node {
	out := make([]ast.Node, 0, len(p.Body))
	for _, stmt := range p.Body {
		out = append(out, stmt)
	}
	return out
}

type sinkWalker struct {
	body            []byte
	sets            *signatures.Sets
	maxSnippetBytes int
	hits            []SinkHit
	seen            map[string]bool
}

// walkNode dispatches one node: the matching kinds produce hits, every
// node kind recurses into its children. The goja ast package exports
// no Walk helper, so the child fields are threaded explicitly here.
// A typed-nil pointer (a nil *ast.X carried in the Node interface)
// passes the interface-nil check, so the reflect check is the guard:
// goja's AST leaves optional child fields nil, and a typed nil would
// panic on field access inside the matching switch.
func (w *sinkWalker) walkNode(nodes ...ast.Node) {
	for _, node := range nodes {
		if node == nil || reflect.ValueOf(node).IsNil() {
			continue
		}
		switch n := node.(type) {
		case *ast.AssignExpression:
			if n.Operator == token.ASSIGN {
				w.matchPropertyPattern(n.Left, n.Right)
			}
			w.walkNode(n.Left, n.Right)
		case *ast.CallExpression:
			w.matchCalleePattern(n.Callee, n.ArgumentList)
			w.walkNode(n.Callee)
			w.walkNode(listExpressions(n.ArgumentList)...)
		case *ast.NewExpression:
			if ident, ok := n.Callee.(*ast.Identifier); ok {
				w.matchGlobal(ident.Name.String(), int(n.Idx0())-1, n.ArgumentList)
			}
			w.walkNode(n.Callee)
			w.walkNode(listExpressions(n.ArgumentList)...)
		case *ast.DotExpression:
			w.walkNode(n.Left)
		case *ast.OptionalChain:
			// The chain wraps the whole call it is part of
			// (`eval?.(x)` parses chain -> call -> optional -> ident)
			// and unwraps to its base when the chain carries no call:
			// match the wrapped call if present, then keep walking.
			if call, isCall := n.Expression.(*ast.CallExpression); isCall {
				w.matchCalleePattern(call.Callee, call.ArgumentList)
			} else {
				w.matchCalleePattern(n.Expression, nil)
			}
			w.walkNode(n.Expression)
		case *ast.Optional:
			w.walkNode(n.Expression)
		case *ast.ArrayLiteral:
			w.walkNode(listExpressions(n.Value)...)
		case *ast.ObjectLiteral:
			for _, prop := range n.Value {
				switch p := prop.(type) {
				case *ast.PropertyKeyed:
					w.walkNode(p.Key, p.Value)
				case *ast.PropertyShort:
					w.walkNode(p.Initializer)
				}
			}
		case *ast.BinaryExpression:
			w.walkNode(n.Left, n.Right)
		case *ast.SequenceExpression:
			w.walkNode(listExpressions(n.Sequence)...)
		case *ast.ConditionalExpression:
			w.walkNode(n.Test, n.Consequent, n.Alternate)
		case *ast.UnaryExpression:
			w.walkNode(n.Operand)
		case *ast.IfStatement:
			w.walkNode(n.Test, n.Consequent, n.Alternate)
		case *ast.ForStatement:
			w.walkForInitializer(n.Initializer)
			w.walkNode(n.Update, n.Test, n.Body)
		case *ast.ForInStatement:
			w.walkForInto(n.Into)
			w.walkNode(n.Source, n.Body)
		case *ast.WhileStatement:
			w.walkNode(n.Test, n.Body)
		case *ast.DoWhileStatement:
			w.walkNode(n.Test, n.Body)
		case *ast.ReturnStatement:
			w.walkNode(n.Argument)
		case *ast.SwitchStatement:
			w.walkNode(n.Discriminant)
			for _, c := range n.Body {
				w.walkNode(c.Test)
				w.walkNode(listStatements(c.Consequent)...)
			}
		case *ast.ThrowStatement:
			w.walkNode(n.Argument)
		case *ast.TryStatement:
			w.walkNode(n.Body, n.Catch, n.Finally)
		case *ast.CatchStatement:
			w.walkNode(n.Body)
		case *ast.FunctionLiteral:
			if n.ParameterList != nil {
				w.walkParameterList(n.ParameterList)
			}
			w.walkNode(n.Body)
		case *ast.ArrowFunctionLiteral:
			if n.ParameterList != nil {
				w.walkParameterList(n.ParameterList)
			}
			switch body := n.Body.(type) {
			case *ast.BlockStatement:
				w.walkNode(body)
			case *ast.ExpressionBody:
				w.walkNode(body.Expression)
			}
		case *ast.FunctionDeclaration:
			w.walkNode(n.Function)
		case *ast.ClassDeclaration:
			w.walkClassLiteral(n.Class)
		case *ast.ClassLiteral:
			w.walkClassLiteral(n)
		case *ast.ClassStaticBlock:
			w.walkNode(n.Block)
		case *ast.AwaitExpression:
			w.walkNode(n.Argument)
		case *ast.YieldExpression:
			w.walkNode(n.Argument)
		case *ast.SpreadElement:
			w.walkNode(n.Expression)
		case *ast.WithStatement:
			w.walkNode(n.Object, n.Body)
		case *ast.ForOfStatement:
			w.walkForInto(n.Into)
			w.walkNode(n.Source, n.Body)
		case *ast.BlockStatement:
			w.walkNode(listStatements(n.List)...)
		case *ast.LabelledStatement:
			w.walkNode(n.Statement)
		case *ast.VariableStatement:
			w.walkBindings(n.List)
		case *ast.VariableDeclaration:
			w.walkBindings(n.List)
		case *ast.ExpressionStatement:
			w.walkNode(n.Expression)
		case *ast.EmptyStatement:
		case *ast.TemplateLiteral:
			w.walkNode(listExpressions(n.Expressions)...)
			w.walkNode(n.Tag)
		}
	}
}

// walkParameterList walks the bindings and rest expression of a
// function parameter list.
func (w *sinkWalker) walkParameterList(list *ast.ParameterList) {
	for _, param := range list.List {
		w.walkNode(param.Target, param.Initializer)
	}
	w.walkNode(list.Rest)
}

// walkClassLiteral walks class members: method bodies and field
// initializers both contain executable code.
func (w *sinkWalker) walkClassLiteral(literal *ast.ClassLiteral) {
	w.walkNode(literal.SuperClass)
	for _, element := range literal.Body {
		switch member := element.(type) {
		case *ast.MethodDefinition:
			w.walkNode(member.Body)
		case *ast.FieldDefinition:
			w.walkNode(member.Initializer)
		case *ast.ClassStaticBlock:
			w.walkNode(member.Block)
		}
	}
}

// walkForInitializer unwraps the for-loop initializer shapes.
func (w *sinkWalker) walkForInitializer(init ast.ForLoopInitializer) {
	switch i := init.(type) {
	case *ast.ForLoopInitializerExpression:
		w.walkNode(i.Expression)
	case *ast.ForLoopInitializerVarDeclList:
		w.walkBindings(i.List)
	case *ast.ForLoopInitializerLexicalDecl:
		w.walkBindings(i.LexicalDeclaration.List)
	}
}

// walkForInto unwraps the for-in/of target shapes.
func (w *sinkWalker) walkForInto(into ast.ForInto) {
	switch i := into.(type) {
	case *ast.ForIntoExpression:
		w.walkNode(i.Expression)
	case *ast.ForIntoVar:
		w.walkBindings([]*ast.Binding{i.Binding})
	}
}

// walkBindings walks the target and initializer of each binding.
func (w *sinkWalker) walkBindings(bindings []*ast.Binding) {
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		walkBindingTarget(binding.Target)
		w.walkNode(binding.Initializer)
	}
}

// walkBindingTarget descends into the binding target's expression
// shapes; binding targets that are plain identifiers carry nothing.
func walkBindingTarget(target ast.BindingTarget) {
	if expr, ok := target.(ast.Expression); ok {
		if _, isIdent := target.(*ast.Identifier); !isIdent {
			walkPatternTarget(expr)
		}
	}
}

// walkPatternTarget descends into destructuring pattern expressions.
func walkPatternTarget(expr ast.Node) {
	switch p := expr.(type) {
	case *ast.ObjectPattern:
		for _, prop := range p.Properties {
			walkPatternTarget(prop)
		}
		walkPatternTarget(p.Rest)
	case *ast.ArrayPattern:
		for _, item := range p.Elements {
			walkPatternTarget(item)
		}
		walkPatternTarget(p.Rest)
	}
}

// listExpressions widens expression slices to ast.Node slices.
func listExpressions(exprs []ast.Expression) []ast.Node {
	out := make([]ast.Node, 0, len(exprs))
	for _, expr := range exprs {
		out = append(out, expr)
	}
	return out
}

// listStatements widens statement slices to ast.Node slices.
func listStatements(stmts []ast.Statement) []ast.Node {
	out := make([]ast.Node, 0, len(stmts))
	for _, stmt := range stmts {
		out = append(out, stmt)
	}
	return out
}

func (w *sinkWalker) add(hit SinkHit) {
	key := hit.Name + "\x00" + hit.Receiver + "\x00" + hit.Preview
	if w.seen[key] {
		return
	}
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	w.seen[key] = true
	w.hits = append(w.hits, hit)
}

// matchPropertyPattern matches property-assignment entries: the left
// side must name the pattern's property on an allowed receiver object,
// and the right side becomes the preview.
func (w *sinkWalker) matchPropertyPattern(left, right ast.Node) {
	dot, ok := left.(*ast.DotExpression)
	if !ok {
		return
	}
	property := dot.Identifier.Name.String()
	for _, pattern := range w.sets.SinkPatterns {
		if pattern.Kind != signatures.SinkPropertyAssignment || pattern.Property != property {
			continue
		}
		if pattern.ReceiverObject != "" && !objectNameIs(dot.Left, pattern.ReceiverObject) {
			continue
		}
		w.add(SinkHit{
			Name: pattern.Name, Receiver: property,
			Preview: w.preview(right), Offset: int(dot.Idx0()) - 1,
		})
	}
}

// matchCalleePattern matches method-call and global-call entries.
// The optional-call shape (`eval?.(x)`) nests the identifier inside
// an *ast.Optional callee; the unwrap is transparent to the match.
func (w *sinkWalker) matchCalleePattern(callee ast.Node, args []ast.Expression) {
	if opt, ok := callee.(*ast.Optional); ok {
		callee = opt.Expression
	}
	switch c := callee.(type) {
	case *ast.DotExpression:
		property := c.Identifier.Name.String()
		for _, pattern := range w.sets.SinkPatterns {
			if pattern.Kind != signatures.SinkMethodCall || pattern.Property != property {
				continue
			}
			if pattern.ReceiverObject != "" && !objectNameIs(c.Left, pattern.ReceiverObject) {
				continue
			}
			if !patternFirstArgMatches(pattern, args) {
				continue
			}
			w.add(SinkHit{
				Name: pattern.Name, Receiver: property,
				Preview: w.previewFirst(args), Offset: int(c.Idx0()) - 1,
			})
		}
	case *ast.Identifier:
		name := c.Name.String()
		for _, pattern := range w.sets.SinkPatterns {
			if pattern.Kind != signatures.SinkGlobalCall || pattern.Global != name {
				continue
			}
			if !patternFirstArgMatches(pattern, args) {
				continue
			}
			w.add(SinkHit{
				Name: pattern.Name, Receiver: name,
				Preview: w.previewFirst(args), Offset: int(c.Idx0()) - 1,
			})
		}
	}
}

// patternFirstArgMatches applies the optional first_arg gate: when a
// pattern asks for a string first argument, callback-style calls such
// as setTimeout(fn, 100) never match.
func patternFirstArgMatches(pattern signatures.SinkPattern, args []ast.Expression) bool {
	if pattern.FirstArg == "" {
		return true
	}
	if pattern.FirstArg != signatures.SinkFirstArgString {
		return false
	}
	return firstArgIsString(args)
}

// firstArgIsString reports whether a call's first argument is a string
// literal, a template literal, or a concatenation containing one.
func firstArgIsString(args []ast.Expression) bool {
	if len(args) == 0 {
		return false
	}
	return isStringExpression(args[0])
}

func isStringExpression(expr ast.Expression) bool {
	switch e := expr.(type) {
	case *ast.StringLiteral, *ast.TemplateLiteral:
		return true
	case *ast.BinaryExpression:
		return e.Operator == token.PLUS &&
			(isStringExpression(e.Left) || isStringExpression(e.Right))
	default:
		return false
	}
}

// matchGlobal matches constructor entries: new <Global>(...).
func (w *sinkWalker) matchGlobal(name string, offset int, args []ast.Expression) {
	for _, pattern := range w.sets.SinkPatterns {
		if pattern.Kind != signatures.SinkConstructor || pattern.Global != name {
			continue
		}
		w.add(SinkHit{
			Name: pattern.Name, Receiver: name,
			Preview: w.previewFirst(args), Offset: offset,
		})
	}
}

// objectNameIs reports whether the expression is an identifier (or
// parenthesized one) naming the expected receiver object.
func objectNameIs(expr ast.Node, name string) bool {
	switch e := expr.(type) {
	case *ast.Identifier:
		return e.Name.String() == name
	default:
		// goja has no ParenExpression node: parens dissolve into the
		// wrapped expression during parsing, so nothing to unwrap.
		return false
	}
}

// preview renders the source slice of one expression, truncated to
// the snippet budget on a UTF-8 boundary.
func (w *sinkWalker) preview(expr ast.Node) string {
	if expr == nil {
		return ""
	}
	return w.sliceSource(int(expr.Idx0())-1, int(expr.Idx1())-1)
}

// previewFirst renders the first argument of a call as the preview.
func (w *sinkWalker) previewFirst(args []ast.Expression) string {
	if len(args) == 0 {
		return ""
	}
	return w.preview(args[0])
}

// sliceSource cuts the body bytes to [start, end) with the snippet
// cap applied on a UTF-8 boundary.
func (w *sinkWalker) sliceSource(start, end int) string {
	if start < 0 || end > len(w.body) || start >= end {
		return ""
	}
	slice := string(w.body[start:end])
	limit := w.maxSnippetBytes
	if limit > 0 && len(slice) > limit {
		slice = slice[:limit]
		for len(slice) > 0 && !utf8.ValidString(slice) {
			slice = slice[:len(slice)-1]
		}
	}
	return strings.TrimSpace(slice)
}
