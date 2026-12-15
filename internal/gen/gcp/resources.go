package gcp

import (
	"go/ast"
	"sort"
	"strings"
)

// resourceOps is what the source says one Terraform type does per lifecycle action.
type resourceOps struct {
	name    string // Terraform type name
	kind    string // resource | iam
	pkg     *pkg
	actions map[string][]request // create | read | update | delete
	missing []string             // actions whose entry function could not be found
}

// crudFields maps schema.Resource fields to lifecycle actions.
var crudFields = map[string]string{
	"Create": "create", "CreateContext": "create", "CreateWithoutTimeout": "create",
	"Read": "read", "ReadContext": "read", "ReadWithoutTimeout": "read",
	"Update": "update", "UpdateContext": "update", "UpdateWithoutTimeout": "update",
	"Delete": "delete", "DeleteContext": "delete", "DeleteWithoutTimeout": "delete",
}

// extract returns the requests of every registered resource and IAM resource.
func (w *walker) extract() []*resourceOps {
	var out []*resourceOps
	for _, reg := range w.src.regs {
		var r *resourceOps
		switch reg.kind {
		case "resource":
			r = w.extractResource(reg)
		case "iam":
			r = w.extractIAM(reg)
		}
		if r != nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

type entry struct {
	p    *pkg
	decl *ast.FuncDecl
}

func (w *walker) extractResource(reg registration) *resourceOps {
	r := &resourceOps{name: reg.name, kind: reg.kind, pkg: reg.pkg, actions: map[string][]request{}}
	lit := w.resourceLiteral(reg.pkg, reg.file, reg.schema)
	if lit == nil {
		r.missing = []string{"create", "read", "update", "delete"}
		return r
	}
	found := map[string]bool{}
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		action, ok := crudFields[identName(kv.Key)]
		if !ok {
			continue
		}
		for _, e := range w.entries(reg.pkg, reg.file, kv.Value) {
			r.actions[action] = append(r.actions[action], w.requests(e.p, e.decl, "", nil)...)
			found[action] = true
		}
	}
	for _, a := range []string{"create", "read", "delete"} {
		if !found[a] {
			r.missing = append(r.missing, a)
		}
	}
	return r
}

// resourceLiteral finds the &schema.Resource{...} a Schema: expression builds.
func (w *walker) resourceLiteral(p *pkg, file *ast.File, e ast.Expr) *ast.CompositeLit {
	if call, ok := e.(*ast.CallExpr); ok {
		if d, dp := w.funcOf(p, file, call.Fun); d != nil {
			return findResourceLiteral(d.Body, dp)
		}
	}
	if u, ok := e.(*ast.UnaryExpr); ok {
		if cl, ok := u.X.(*ast.CompositeLit); ok && selectorString(cl.Type) == "schema.Resource" {
			return cl
		}
	}
	return nil
}

func findResourceLiteral(body *ast.BlockStmt, _ *pkg) *ast.CompositeLit {
	var found *ast.CompositeLit
	ast.Inspect(body, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		if cl, ok := n.(*ast.CompositeLit); ok && selectorString(cl.Type) == "schema.Resource" {
			for _, el := range cl.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if _, crud := crudFields[identName(kv.Key)]; crud {
						found = cl
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

// entries resolves the value of a Create:/Read:/... field to the functions it runs.
func (w *walker) entries(p *pkg, file *ast.File, e ast.Expr) []entry {
	switch v := e.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		if d, dp := w.funcOf(p, file, v); d != nil {
			return []entry{{dp, d}}
		}
	case *ast.FuncLit:
		return []entry{{p, &ast.FuncDecl{Name: ast.NewIdent("inline"), Type: v.Type, Body: v.Body}}}
	case *ast.CallExpr:
		// Wrappers such as tpgresource.X(resourceFooCreate): follow the function arguments.
		var out []entry
		for _, a := range v.Args {
			out = append(out, w.entries(p, file, a)...)
		}
		return out
	}
	return nil
}

// funcOf resolves an identifier or pkg.Func selector to a provider function declaration.
func (w *walker) funcOf(p *pkg, file *ast.File, e ast.Expr) (*ast.FuncDecl, *pkg) {
	switch v := e.(type) {
	case *ast.Ident:
		if d := p.funcs[v.Name]; d != nil {
			return d, p
		}
	case *ast.SelectorExpr:
		alias := identName(v.X)
		if path, ok := p.imports[file][alias]; ok {
			if other := w.src.pkgs[path]; other != nil {
				if d := other.funcs[v.Sel.Name]; d != nil {
					return d, other
				}
			}
		}
	}
	return nil, nil
}

// extractIAM handles google_<x>_iam_member/binding/policy. They all read the policy, and every
// change is a read-modify-write of the whole policy.
func (w *walker) extractIAM(reg registration) *resourceOps {
	r := &resourceOps{name: reg.name, kind: reg.kind, pkg: reg.pkg, actions: map[string][]request{}}
	p, updater := w.iamUpdater(reg.pkg, reg.file, reg.schema, 0)
	if updater == "" {
		r.missing = []string{"create", "read", "update", "delete"}
		return r
	}
	get := p.methods[updater+".GetResourceIamPolicy"]
	set := p.methods[updater+".SetResourceIamPolicy"]
	if get == nil || set == nil {
		r.missing = []string{"create", "read", "update", "delete"}
		return r
	}
	reads := w.requests(p, get, updater, nil)
	writes := w.requests(p, set, updater, nil)
	r.actions["read"] = reads
	for _, a := range []string{"create", "update", "delete"} {
		r.actions[a] = append(append([]request{}, reads...), writes...)
	}
	return r
}

// iamUpdater finds the updater type behind tpgiamresource.ResourceIam*(schema, producer, ...).
func (w *walker) iamUpdater(p *pkg, file *ast.File, e ast.Expr, depth int) (*pkg, string) {
	if depth > 3 {
		return nil, ""
	}
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	if strings.HasPrefix(calleeName(call.Fun), "ResourceIam") && len(call.Args) >= 2 {
		producer, pp := w.funcOf(p, file, call.Args[1])
		if producer == nil {
			return nil, ""
		}
		return pp, updaterType(producer)
	}
	// A package function that returns tpgiamresource.ResourceIam*(...).
	d, dp := w.funcOf(p, file, call.Fun)
	if d == nil || d.Body == nil {
		return nil, ""
	}
	for _, s := range d.Body.List {
		if ret, ok := s.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
			return w.iamUpdater(dp, dp.fileOf[d], ret.Results[0], depth+1)
		}
	}
	return nil, ""
}

// updaterType returns T from a producer function that builds &T{...}.
func updaterType(producer *ast.FuncDecl) string {
	var t string
	ast.Inspect(producer.Body, func(n ast.Node) bool {
		if t != "" {
			return false
		}
		if cl, ok := n.(*ast.CompositeLit); ok {
			if name := identName(cl.Type); strings.HasSuffix(name, "Updater") {
				t = name
				return false
			}
		}
		return true
	})
	return t
}
