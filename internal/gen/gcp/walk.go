package gcp

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// wildcard stands for any value resolved only at run time (a project id, a name, an operation).
const wildcard = "{*}"

// maxTemplates caps the alternatives one expression may resolve to.
const maxTemplates = 32

// guard is a plan-time condition the provider checks before sending a request.
type guard struct {
	op    string   // changed | exists | truthy
	attrs []string // the request runs when any of these holds
}

// request is one HTTP request a provider function sends.
type request struct {
	verb     string
	template string  // absolute URL template with {*} wildcards, "" when not recoverable
	api      apiRef  // typed client calls: the API package
	method   string  // typed client calls: resource path and method, e.g. buckets.insert
	evidence string  // package.function that sends it
	guards   []guard // every guard must hold for the request to run
}

// def is one assignment to a local variable.
type def struct {
	pos   token.Pos
	chain []ast.Node // enclosing blocks, outermost first
	rhs   ast.Expr   // nil for a declaration without value
}

type callSite struct {
	call   *ast.CallExpr
	chain  []ast.Node
	guards []guard
}

// fn is one function being analysed, with the facts the scan collected.
type fn struct {
	w        *walker
	p        *pkg
	decl     *ast.FuncDecl
	recvType string
	recvName string
	params   []string
	bindings map[string]string // parameter -> constant string passed by the caller
	funcs    map[string]entry  // parameter -> function passed by the caller
	defs     map[string][]def
	calls    []callSite
	waiters  []string // package types constructed here that have a QueryOp method
	returns  []retSite
	litDepth int             // > 0 while scanning a function literal
	typing   map[string]bool // variables whose type is being inferred, against x = x.Next() loops
}

// retSite is a return statement of the function itself (not of a closure inside it).
type retSite struct {
	expr  ast.Expr
	pos   token.Pos
	chain []ast.Node
}

// walker extracts requests reachable from provider functions.
type walker struct {
	src   *source
	memo  map[string][]request
	stack map[string]bool
}

func newWalker(src *source) *walker {
	return &walker{src: src, memo: map[string][]request{}, stack: map[string]bool{}}
}

// requests returns every request reachable from a function, with the guards on the way.
func (w *walker) requests(p *pkg, decl *ast.FuncDecl, recvType string, bindings map[string]string, funcs map[string]entry) []request {
	key := p.path + "." + recvType + "." + decl.Name.Name + "|" + bindingKey(bindings) + "|" + funcKey(funcs)
	if r, ok := w.memo[key]; ok {
		return r
	}
	if w.stack[key] || decl.Body == nil {
		return nil
	}
	w.stack[key] = true
	defer delete(w.stack, key)

	f := w.newFn(p, decl, recvType, bindings)
	f.funcs = funcs

	var out []request
	evidence := p.name + "." + qualifiedName(recvType, decl.Name.Name)
	for _, cs := range f.calls {
		if isSendRequest(cs.call) {
			out = append(out, f.sendRequest(cs, evidence)...)
			continue
		}
		if ref, method, ok := f.typedCall(cs.call, cs); ok {
			out = append(out, request{api: ref, method: method, evidence: evidence, guards: cs.guards})
			continue
		}
		callee, calleePkg, calleeRecv := w.resolveCallee(f, cs)
		if callee == nil {
			continue
		}
		for _, r := range w.requests(calleePkg, callee, calleeRecv, f.argBindings(cs, callee), f.funcBindings(cs, callee)) {
			out = append(out, withGuards(r, cs.guards))
		}
	}
	for _, t := range f.waiters {
		if m := p.methods[t+".QueryOp"]; m != nil {
			out = append(out, w.requests(p, m, t, nil, nil)...)
		}
	}
	w.memo[key] = out
	return out
}

// newFn scans a function body once.
func (w *walker) newFn(p *pkg, decl *ast.FuncDecl, recvType string, bindings map[string]string) *fn {
	f := &fn{w: w, p: p, decl: decl, recvType: recvType, bindings: bindings, defs: map[string][]def{}}
	f.params = paramNames(decl.Type)
	if decl.Recv != nil && len(decl.Recv.List) > 0 && len(decl.Recv.List[0].Names) > 0 {
		f.recvName = decl.Recv.List[0].Names[0].Name
	}
	if decl.Body != nil {
		f.scan(decl.Body, nil, nil)
	}
	return f
}

// typedCall recognises NewClient(config, ua).Buckets.Insert(...) and client.Buckets.Insert(...)
// where client came from a client constructor.
func (f *fn) typedCall(c *ast.CallExpr, cs callSite) (apiRef, string, bool) {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return apiRef{}, "", false
	}
	names := []string{sel.Sel.Name}
	x := sel.X
	for {
		s, ok := x.(*ast.SelectorExpr)
		if !ok {
			break
		}
		names = append([]string{s.Sel.Name}, names...)
		x = s.X
	}
	ref, prefix, ok := f.clientRoot(x, cs)
	if !ok {
		return apiRef{}, "", false
	}
	names = append(prefix, names...)
	if len(names) < 2 {
		return apiRef{}, "", false // a method on the client itself, not an API call
	}
	for i, n := range names {
		names[i] = lowerFirst(n)
	}
	return ref, strings.Join(names, "."), true
}

// clientRoot reports whether an expression is a client: a constructor call, a resource service
// built from a client (storage.NewObjectsService(client)), or a variable set from either. It
// returns the resource names the root already selects.
func (f *fn) clientRoot(x ast.Expr, cs callSite) (apiRef, []string, bool) {
	switch v := x.(type) {
	case *ast.CallExpr:
		if ref, ok := f.constructorRef(v.Fun); ok {
			return ref, nil, true
		}
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok && len(v.Args) == 1 {
			if res, ok := strings.CutPrefix(sel.Sel.Name, "New"); ok && strings.HasSuffix(res, "Service") && res != "Service" {
				if ref, prefix, ok := f.clientRoot(v.Args[0], cs); ok {
					return ref, append(prefix, strings.TrimSuffix(res, "Service")), true
				}
			}
		}
	case *ast.Ident:
		for _, d := range f.reaching(v.Name, cs.call.Pos(), cs.chain) {
			if d.rhs == nil {
				continue
			}
			if ref, prefix, ok := f.clientRoot(d.rhs, callSite{call: cs.call, chain: d.chain}); ok {
				return ref, prefix, true
			}
		}
	}
	return apiRef{}, nil, false
}

func (f *fn) constructorRef(fun ast.Expr) (apiRef, bool) {
	switch v := fun.(type) {
	case *ast.Ident:
		ref, ok := f.p.clients[v.Name]
		return ref, ok
	case *ast.SelectorExpr:
		if other := f.otherPackage(identName(v.X)); other != nil {
			ref, ok := other.clients[v.Sel.Name]
			return ref, ok
		}
	}
	return apiRef{}, false
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// scan walks a subtree, recording assignments, calls and the guards around them.
func (f *fn) scan(node ast.Node, chain []ast.Node, guards []guard) {
	if node == nil {
		return
	}
	switch n := node.(type) {
	case *ast.BlockStmt:
		inner := appendChain(chain, n)
		for _, s := range n.List {
			f.scan(s, inner, guards)
		}
		return
	case *ast.CaseClause:
		inner := appendChain(chain, n)
		for _, e := range n.List {
			f.scan(e, chain, guards)
		}
		for _, s := range n.Body {
			f.scan(s, inner, guards)
		}
		return
	case *ast.CommClause:
		inner := appendChain(chain, n)
		f.scan(n.Comm, chain, guards)
		for _, s := range n.Body {
			f.scan(s, inner, guards)
		}
		return
	case *ast.IfStmt:
		f.scan(n.Init, chain, guards)
		f.scan(n.Cond, chain, guards)
		bodyGuards := guards
		if g := ifGuards(n); len(g) > 0 {
			bodyGuards = append(append([]guard{}, guards...), g...)
		}
		f.scan(n.Body, chain, bodyGuards)
		f.scan(n.Else, chain, guards) // the else branch is not narrowed: a superset is safe
		return
	case *ast.AssignStmt:
		f.recordAssign(n, chain)
	case *ast.DeclStmt:
		f.recordDecl(n, chain)
	case *ast.CallExpr:
		f.calls = append(f.calls, callSite{call: n, chain: chain, guards: guards})
	case *ast.ReturnStmt:
		if f.litDepth == 0 && len(n.Results) > 0 {
			f.returns = append(f.returns, retSite{expr: n.Results[0], pos: n.Pos(), chain: chain})
		}
	case *ast.FuncLit:
		f.litDepth++
		f.scan(n.Body, chain, guards)
		f.litDepth--
		return
	case *ast.CompositeLit:
		if t := identName(compositeType(n)); t != "" {
			if _, ok := f.p.methods[t+".QueryOp"]; ok {
				f.waiters = append(f.waiters, t)
			}
		}
	}
	ast.Inspect(node, func(c ast.Node) bool {
		if c == node {
			return true
		}
		if c != nil {
			f.scan(c, chain, guards)
		}
		return false
	})
}

func (f *fn) recordAssign(a *ast.AssignStmt, chain []ast.Node) {
	switch {
	case a.Tok == token.ADD_ASSIGN && len(a.Lhs) == 1 && len(a.Rhs) == 1:
		if id, ok := a.Lhs[0].(*ast.Ident); ok {
			f.defs[id.Name] = append(f.defs[id.Name], def{pos: a.Pos(), chain: chain,
				rhs: &ast.BinaryExpr{X: id, Op: token.ADD, Y: a.Rhs[0], OpPos: a.Pos()}})
		}
	case len(a.Rhs) == 1 && len(a.Lhs) >= 1:
		// url, err := f(...) assigns the first result to url.
		if id, ok := a.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
			f.defs[id.Name] = append(f.defs[id.Name], def{pos: a.Pos(), chain: chain, rhs: a.Rhs[0]})
		}
	case len(a.Lhs) == len(a.Rhs):
		for i, l := range a.Lhs {
			if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
				f.defs[id.Name] = append(f.defs[id.Name], def{pos: a.Pos(), chain: chain, rhs: a.Rhs[i]})
			}
		}
	}
}

func (f *fn) recordDecl(d *ast.DeclStmt, chain []ast.Node) {
	gd, ok := d.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			var rhs ast.Expr
			if i < len(vs.Values) {
				rhs = vs.Values[i]
			}
			f.defs[name.Name] = append(f.defs[name.Name], def{pos: vs.Pos(), chain: chain, rhs: rhs})
		}
	}
}

// reaching returns the assignments to a variable that can reach a use: those before it that no
// later assignment in an enclosing block of the use overwrites.
func (f *fn) reaching(name string, pos token.Pos, chain []ast.Node) []def {
	var before []def
	for _, d := range f.defs[name] {
		if d.pos < pos {
			before = append(before, d)
		}
	}
	var out []def
	for i, a := range before {
		killed := false
		for _, b := range before[i+1:] {
			if b.pos > a.pos && isPrefix(b.chain, chain) {
				killed = true
				break
			}
		}
		if !killed {
			out = append(out, a)
		}
	}
	return out
}

// resolve turns a string expression into the URL templates it can evaluate to.
func (f *fn) resolve(e ast.Expr, pos token.Pos, chain []ast.Node, depth int) []string {
	if depth > 12 || e == nil {
		return []string{wildcard}
	}
	switch v := e.(type) {
	case *ast.BasicLit:
		if s := stringLit(v); s != "" || v.Kind == token.STRING {
			return []string{s}
		}
	case *ast.ParenExpr:
		return f.resolve(v.X, pos, chain, depth+1)
	case *ast.Ident:
		if b, ok := f.bindings[v.Name]; ok {
			return []string{b}
		}
		defs := f.reaching(v.Name, pos, chain)
		if len(defs) == 0 {
			return []string{wildcard}
		}
		var out []string
		for _, d := range defs {
			if d.rhs == nil {
				continue
			}
			out = append(out, f.resolve(d.rhs, d.pos, d.chain, depth+1)...)
		}
		if len(out) == 0 {
			return []string{wildcard}
		}
		return capped(dedupe(out))
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			return concat(f.resolve(v.X, pos, chain, depth+1), f.resolve(v.Y, pos, chain, depth+1))
		}
	case *ast.SelectorExpr:
		if strings.HasSuffix(v.Sel.Name, "BasePath") {
			if base := f.p.basePathOf(v.Sel.Name); base != "" {
				return []string{base}
			}
		}
	case *ast.CallExpr:
		return f.resolveCall(v, pos, chain, depth)
	}
	return []string{wildcard}
}

func (f *fn) resolveCall(c *ast.CallExpr, pos token.Pos, chain []ast.Node, depth int) []string {
	name := calleeName(c.Fun)
	switch {
	case name == "ReplaceVars" || name == "ReplaceVarsForId" || name == "ReplaceVarsRecursive":
		if len(c.Args) >= 3 {
			return f.resolve(c.Args[2], pos, chain, depth+1)
		}
	case name == "BaseUrl" && len(c.Args) >= 1:
		return []string{f.productBase(c.Args[0])}
	case name == "AddQueryParams" && len(c.Args) >= 1:
		return f.resolve(c.Args[0], pos, chain, depth+1)
	case name == "Sprintf" && len(c.Args) >= 1 && isFmt(c.Fun):
		formats := f.resolve(c.Args[0], pos, chain, depth+1)
		var out []string
		for _, format := range formats {
			args := make([][]string, len(c.Args)-1)
			for i, a := range c.Args[1:] {
				args[i] = f.resolve(a, pos, chain, depth+1)
			}
			out = append(out, sprintfTemplates(format, args)...)
		}
		return capped(dedupe(out))
	}
	// A provider helper that builds the URL: resolve what it returns, with constant arguments bound.
	cs := callSite{call: c, chain: chain}
	if callee, calleePkg, calleeRecv := f.w.resolveCallee(f, cs); callee != nil {
		return f.w.returnTemplates(calleePkg, callee, calleeRecv, f.argBindings(cs, callee), depth+1)
	}
	return []string{wildcard}
}

func isFmt(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	return ok && identName(s.X) == "fmt"
}

// returnTemplates resolves the first result of every return statement of a helper.
func (w *walker) returnTemplates(p *pkg, decl *ast.FuncDecl, recvType string, bindings map[string]string, depth int) []string {
	key := "ret|" + p.path + "." + recvType + "." + decl.Name.Name + "|" + bindingKey(bindings)
	if w.stack[key] || depth > 12 {
		return []string{wildcard}
	}
	w.stack[key] = true
	defer delete(w.stack, key)
	f := w.newFn(p, decl, recvType, bindings)
	var out []string
	for _, r := range f.returns {
		out = append(out, f.resolve(r.expr, r.pos, r.chain, depth+1)...)
	}
	if len(out) == 0 {
		return []string{wildcard}
	}
	return capped(dedupe(out))
}

// productBase resolves transport_tpg.BaseUrl(<Product>, config).
func (f *fn) productBase(arg ast.Expr) string {
	switch v := arg.(type) {
	case *ast.Ident:
		if v.Name == "Product" {
			return f.p.baseURL
		}
	case *ast.SelectorExpr:
		if v.Sel.Name == "Product" {
			if alias := identName(v.X); alias != "" {
				if other := f.otherPackage(alias); other != nil {
					return other.baseURL
				}
			}
		}
	}
	return wildcard
}

func (f *fn) otherPackage(alias string) *pkg {
	file := f.p.fileOf[f.decl]
	if file == nil {
		return nil
	}
	path, ok := f.p.imports[file][alias]
	if !ok {
		return nil
	}
	return f.p.src.pkgs[path]
}

// basePathOf maps {{ComputeBasePath}} style names to the product's base URL.
func (p *pkg) basePathOf(name string) string {
	if other := p.src.byProduct[strings.ToLower(strings.TrimSuffix(name, "BasePath"))]; other != nil {
		return other.baseURL
	}
	return ""
}

// sendRequest turns one transport_tpg.SendRequest call into requests.
func (f *fn) sendRequest(cs callSite, evidence string) []request {
	opts := sendOptions(cs.call)
	if opts == nil {
		return []request{{verb: "?", evidence: evidence, guards: cs.guards}}
	}
	var verbs []string
	if m, ok := opts["Method"]; ok {
		verbs = f.resolve(m, cs.call.Pos(), cs.chain, 0)
	}
	var templates []string
	if u, ok := opts["RawURL"]; ok {
		templates = f.resolve(u, cs.call.Pos(), cs.chain, 0)
	}
	var out []request
	for _, verb := range verbs {
		verb = strings.ToUpper(verb)
		if verb == wildcard || verb == "" {
			verb = "?"
		}
		var finished []string
		for _, t := range templates {
			if ft := f.finish(t); ft != "" {
				finished = append(finished, ft)
			}
		}
		if len(finished) == 0 {
			finished = []string{""} // kept so coverage reports show the unrecoverable request
		}
		for _, t := range dedupe(finished) {
			out = append(out, request{verb: verb, template: t, evidence: evidence, guards: cs.guards})
		}
	}
	return out
}

var placeholder = regexp.MustCompile(`\{\{%?([A-Za-z0-9_]+)\}\}`)

// finish expands base-path placeholders, turns every other placeholder into a wildcard and drops
// the query string. A template that does not start with a URL scheme is not recoverable.
func (f *fn) finish(t string) string {
	t = placeholder.ReplaceAllStringFunc(t, func(m string) string {
		name := placeholder.FindStringSubmatch(m)[1]
		if strings.HasSuffix(name, "BasePath") {
			if base := f.p.basePathOf(name); base != "" {
				return base
			}
		}
		return wildcard
	})
	if i := strings.IndexByte(t, '?'); i >= 0 {
		t = t[:i]
	}
	if !strings.HasPrefix(t, "https://") && !strings.HasPrefix(t, "http://") {
		return ""
	}
	return t
}

// argBindings passes constant string arguments into the callee's parameters.
func (f *fn) argBindings(cs callSite, callee *ast.FuncDecl) map[string]string {
	params := paramNames(callee.Type)
	var b map[string]string
	for i, a := range cs.call.Args {
		if i >= len(params) {
			break
		}
		var val string
		var ok bool
		switch v := a.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				val, ok = stringLit(v), true
			}
		case *ast.Ident:
			val, ok = f.bindings[v.Name]
		}
		if ok {
			if b == nil {
				b = map[string]string{}
			}
			b[params[i]] = val
		}
	}
	return b
}

// resolveCallee finds the provider function a call goes to, if it is one we follow: a package
// function, a function passed in as an argument, a method of the receiver, a function of another
// provider package, or a method of a local variable whose constructor returns a known type.
func (w *walker) resolveCallee(f *fn, cs callSite) (*ast.FuncDecl, *pkg, string) {
	switch v := cs.call.Fun.(type) {
	case *ast.Ident:
		if e, ok := f.funcs[v.Name]; ok {
			return e.decl, e.p, ""
		}
		if d := f.p.funcs[v.Name]; d != nil {
			return d, f.p, ""
		}
	case *ast.SelectorExpr:
		x := identName(v.X)
		if x == "" {
			return nil, nil, ""
		}
		if x == f.recvName && f.recvType != "" {
			if d := f.p.methods[f.recvType+"."+v.Sel.Name]; d != nil {
				return d, f.p, f.recvType
			}
			return nil, nil, ""
		}
		if other := f.otherPackage(x); other != nil {
			if d := other.funcs[v.Sel.Name]; d != nil {
				return d, other, ""
			}
			return nil, nil, ""
		}
		if t, tp := w.varType(f, x, cs); t != "" {
			if d := tp.methods[t+"."+v.Sel.Name]; d != nil {
				return d, tp, t
			}
		}
	}
	return nil, nil, ""
}

// varType infers the type of a local variable from the function that produced it: updater, err :=
// newUpdater(d, config), where newUpdater returns &ProjectExclusionUpdater{...}.
func (w *walker) varType(f *fn, name string, cs callSite) (string, *pkg) {
	key := fmt.Sprintf("%s@%d", name, cs.call.Pos())
	if f.typing[key] {
		return "", nil
	}
	if f.typing == nil {
		f.typing = map[string]bool{}
	}
	f.typing[key] = true
	defer delete(f.typing, key)
	for _, d := range f.reaching(name, cs.call.Pos(), cs.chain) {
		call, ok := d.rhs.(*ast.CallExpr)
		if !ok {
			continue
		}
		callee, calleePkg, _ := w.resolveCallee(f, callSite{call: call, chain: d.chain})
		if callee == nil || callee.Body == nil {
			continue
		}
		if t := returnedType(callee); t != "" {
			return t, calleePkg
		}
	}
	return "", nil
}

// returnedType is T when a function returns &T{...} or T{...}.
func returnedType(decl *ast.FuncDecl) string {
	var t string
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		if t != "" {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		e := ret.Results[0]
		if u, ok := e.(*ast.UnaryExpr); ok {
			e = u.X
		}
		if cl, ok := e.(*ast.CompositeLit); ok {
			t = identName(cl.Type)
		}
		return true
	})
	return t
}

// funcBindings passes functions given as arguments into the callee's parameters.
func (f *fn) funcBindings(cs callSite, callee *ast.FuncDecl) map[string]entry {
	params := paramNames(callee.Type)
	var out map[string]entry
	for i, a := range cs.call.Args {
		if i >= len(params) {
			break
		}
		e, ok := f.funcValue(a)
		if !ok {
			continue
		}
		if out == nil {
			out = map[string]entry{}
		}
		out[params[i]] = e
	}
	return out
}

// funcValue resolves an expression that names a function.
func (f *fn) funcValue(e ast.Expr) (entry, bool) {
	switch v := e.(type) {
	case *ast.Ident:
		if fe, ok := f.funcs[v.Name]; ok {
			return fe, true
		}
		if d := f.p.funcs[v.Name]; d != nil {
			return entry{p: f.p, decl: d}, true
		}
	case *ast.SelectorExpr:
		if other := f.otherPackage(identName(v.X)); other != nil {
			if d := other.funcs[v.Sel.Name]; d != nil {
				return entry{p: other, decl: d}, true
			}
		}
	}
	return entry{}, false
}

func funcKey(funcs map[string]entry) string {
	if len(funcs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(funcs))
	for k, e := range funcs {
		keys = append(keys, k+"="+e.p.path+"."+e.decl.Name.Name)
	}
	sort.Strings(keys)
	return strings.Join(keys, ";")
}

// ifGuards recognises the plan-time checks providers wrap optional requests in.
func ifGuards(n *ast.IfStmt) []guard {
	okVars := map[string]string{} // ok variable -> attribute, from `v, ok := d.GetOk("x")`
	if as, ok := n.Init.(*ast.AssignStmt); ok && len(as.Lhs) == 2 && len(as.Rhs) == 1 {
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			if m := methodName(call); (m == "GetOk" || m == "GetOkExists") && len(call.Args) == 1 {
				if attr := stringLit(call.Args[0]); attr != "" {
					if id, ok := as.Lhs[1].(*ast.Ident); ok {
						okVars[id.Name] = attr
					}
				}
			}
		}
	}
	return condGuards(n.Cond, okVars)
}

func condGuards(e ast.Expr, okVars map[string]string) []guard {
	switch v := e.(type) {
	case *ast.ParenExpr:
		return condGuards(v.X, okVars)
	case *ast.Ident:
		if attr, ok := okVars[v.Name]; ok {
			return []guard{{op: "exists", attrs: []string{normaliseAttr(attr)}}}
		}
	case *ast.BinaryExpr:
		left, right := condGuards(v.X, okVars), condGuards(v.Y, okVars)
		switch v.Op {
		case token.LAND:
			return append(left, right...)
		case token.LOR:
			if len(left) == 1 && len(right) == 1 && left[0].op == right[0].op {
				return []guard{{op: left[0].op, attrs: append(append([]string{}, left[0].attrs...), right[0].attrs...)}}
			}
		}
	case *ast.CallExpr:
		m := methodName(v)
		if m == "HasChange" || m == "HasChanges" {
			var attrs []string
			for _, a := range v.Args {
				s := stringLit(a)
				if s == "" {
					return nil
				}
				attrs = append(attrs, normaliseAttr(s))
			}
			if len(attrs) > 0 {
				return []guard{{op: "changed", attrs: attrs}}
			}
		}
	case *ast.TypeAssertExpr:
		if call, ok := v.X.(*ast.CallExpr); ok && methodName(call) == "Get" && len(call.Args) == 1 && identName(v.Type) == "bool" {
			if attr := stringLit(call.Args[0]); attr != "" {
				return []guard{{op: "truthy", attrs: []string{normaliseAttr(attr)}}}
			}
		}
	}
	return nil
}

var indexPart = regexp.MustCompile(`\.\d+(\.|$)`)

// normaliseAttr drops list indices: network_interface.0.access_config -> network_interface.access_config.
func normaliseAttr(a string) string {
	for indexPart.MatchString(a) {
		a = indexPart.ReplaceAllString(a, "$1")
	}
	return strings.TrimSuffix(a, ".")
}

func isSendRequest(c *ast.CallExpr) bool {
	n := calleeName(c.Fun)
	return n == "SendRequest" || n == "SendRequestWithTimeout"
}

// sendOptions returns the fields of the SendRequestOptions literal passed to SendRequest.
func sendOptions(c *ast.CallExpr) map[string]ast.Expr {
	if len(c.Args) == 0 {
		return nil
	}
	arg := c.Args[0]
	if u, ok := arg.(*ast.UnaryExpr); ok {
		arg = u.X
	}
	cl, ok := arg.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	out := map[string]ast.Expr{}
	for _, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			out[identName(kv.Key)] = kv.Value
		}
	}
	return out
}

func calleeName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	}
	return ""
}

func methodName(c *ast.CallExpr) string {
	if s, ok := c.Fun.(*ast.SelectorExpr); ok {
		return s.Sel.Name
	}
	return ""
}

func compositeType(cl *ast.CompositeLit) ast.Expr {
	return cl.Type
}

func paramNames(t *ast.FuncType) []string {
	var out []string
	if t == nil || t.Params == nil {
		return out
	}
	for _, field := range t.Params.List {
		if len(field.Names) == 0 {
			out = append(out, "_")
			continue
		}
		for _, n := range field.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func qualifiedName(recv, name string) string {
	if recv == "" {
		return name
	}
	return recv + "." + name
}

func withGuards(r request, outer []guard) request {
	if len(outer) == 0 {
		return r
	}
	r.guards = append(append([]guard{}, outer...), r.guards...)
	return r
}

func appendChain(chain []ast.Node, n ast.Node) []ast.Node {
	out := make([]ast.Node, len(chain), len(chain)+1)
	copy(out, chain)
	return append(out, n)
}

func isPrefix(prefix, chain []ast.Node) bool {
	if len(prefix) > len(chain) {
		return false
	}
	for i := range prefix {
		if prefix[i] != chain[i] {
			return false
		}
	}
	return true
}

func concat(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return capped(dedupe(out))
}

var formatVerb = regexp.MustCompile(`%[-+# 0-9.]*[sdvq]`)

// sprintfTemplates substitutes the alternatives of each argument into a format string.
func sprintfTemplates(format string, args [][]string) []string {
	results := []string{""}
	rest := format
	argIndex := 0
	for {
		loc := formatVerb.FindStringIndex(rest)
		if loc == nil {
			break
		}
		lit := rest[:loc[0]]
		alts := []string{wildcard}
		if argIndex < len(args) {
			alts = args[argIndex]
		}
		argIndex++
		var next []string
		for _, r := range results {
			for _, a := range alts {
				next = append(next, r+lit+a)
			}
		}
		results = capped(next)
		rest = rest[loc[1]:]
	}
	for i := range results {
		results[i] += strings.ReplaceAll(rest, "%%", "%")
	}
	return results
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func capped(in []string) []string {
	if len(in) > maxTemplates {
		return in[:maxTemplates]
	}
	return in
}

func bindingKey(b map[string]string) string {
	if len(b) == 0 {
		return ""
	}
	keys := make([]string, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(k + "=" + strconv.Quote(b[k]) + ";")
	}
	return sb.String()
}
