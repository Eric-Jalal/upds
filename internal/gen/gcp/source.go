// Package gcp generates UPDS manifests for the Terraform Google provider from its source code.
//
// The provider builds every request URL from a template and sends it through one helper,
// transport_tpg.SendRequest. For each registered resource the generator walks the create, read,
// update and delete functions (and the helpers they call), recovers the HTTP verb and URL
// template of every request, matches them to Google API discovery methods and maps each method
// to the IAM permissions it needs.
package gcp

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const modulePath = "github.com/hashicorp/terraform-provider-google"

// pkg is one parsed provider package.
type pkg struct {
	src     *source
	path    string // import path
	name    string // directory name, e.g. pubsub
	files   []*ast.File
	imports map[*ast.File]map[string]string // alias -> import path, per file
	fileOf  map[ast.Node]*ast.File          // top-level decl -> file
	funcs   map[string]*ast.FuncDecl        // package-level functions
	methods map[string]*ast.FuncDecl        // "Type.Method"
	clients map[string]apiRef               // client constructor -> Google API it returns
	product string                          // registry Product.Name
	baseURL string                          // registry Product.BaseUrl
}

// source is the parsed provider.
type source struct {
	root      string
	version   string
	fset      *token.FileSet
	pkgs      map[string]*pkg // by import path
	byProduct map[string]*pkg // lower-case product name -> package
	regs      []registration
}

// registration is one registry.Schema{...}.Register() call.
type registration struct {
	name   string // Terraform type name
	kind   string // resource | iam
	pkg    *pkg   // package that registers it
	file   *ast.File
	schema ast.Expr // the Schema: expression
}

// loadSource parses every non-test file under google/services of a provider checkout.
func loadSource(root, version string) (*source, error) {
	src := &source{root: root, version: version, fset: token.NewFileSet(), pkgs: map[string]*pkg{}, byProduct: map[string]*pkg{}}
	servicesDir := filepath.Join(root, "google", "services")
	if _, err := os.Stat(servicesDir); err != nil {
		return nil, fmt.Errorf("not a terraform-provider-google checkout: %w", err)
	}
	// Every directory under google/services is a package, including nested ones such as
	// resourcemanager/client.
	err := filepath.WalkDir(servicesDir, func(dir string, e os.DirEntry, err error) error {
		if err != nil || !e.IsDir() || dir == servicesDir {
			return err
		}
		rel, _ := filepath.Rel(filepath.Join(root), dir)
		p, err := src.parsePackage(dir, modulePath+"/"+filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		if len(p.files) == 0 {
			return nil
		}
		src.pkgs[p.path] = p
		if p.product != "" {
			src.byProduct[strings.ToLower(p.product)] = p
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range src.pkgs {
		src.regs = append(src.regs, findRegistrations(p)...)
	}
	sort.Slice(src.regs, func(i, j int) bool { return src.regs[i].name < src.regs[j].name })
	return src, nil
}

func (src *source) parsePackage(dir, importPath string) (*pkg, error) {
	p := &pkg{src: src, path: importPath, name: filepath.Base(dir), imports: map[*ast.File]map[string]string{},
		fileOf: map[ast.Node]*ast.File{}, funcs: map[string]*ast.FuncDecl{}, methods: map[string]*ast.FuncDecl{},
		clients: map[string]apiRef{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") || strings.HasSuffix(n, "_sweeper.go") {
			continue
		}
		f, err := parser.ParseFile(src.fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", n, err)
		}
		p.files = append(p.files, f)
		p.imports[f] = importsOf(f)
		for _, d := range f.Decls {
			p.fileOf[d] = f
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				if gd, ok := d.(*ast.GenDecl); ok {
					p.readProduct(gd)
				}
				continue
			}
			if fd.Recv == nil {
				p.funcs[fd.Name.Name] = fd
				if ref, ok := clientConstructor(fd, p.imports[f]); ok {
					p.clients[fd.Name.Name] = ref
				}
				continue
			}
			if t := receiverType(fd); t != "" {
				p.methods[t+"."+fd.Name.Name] = fd
			}
		}
	}
	return p, nil
}

// apiRef names a Google API client package: google.golang.org/api/<name>/<version>.
type apiRef struct {
	name    string
	version string
}

// clientConstructor recognises func NewClient(...) *<api>.Service.
func clientConstructor(fd *ast.FuncDecl, imports map[string]string) (apiRef, bool) {
	res := fd.Type.Results
	if res == nil || len(res.List) != 1 {
		return apiRef{}, false
	}
	star, ok := res.List[0].Type.(*ast.StarExpr)
	if !ok {
		return apiRef{}, false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Service" {
		return apiRef{}, false
	}
	path := imports[identName(sel.X)]
	rest, ok := strings.CutPrefix(path, "google.golang.org/api/")
	if !ok {
		return apiRef{}, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return apiRef{}, false
	}
	return apiRef{name: parts[0], version: parts[1]}, true
}

// readProduct picks up `var Product = registry.Product{Name: ..., BaseUrl: ...}`.
func (p *pkg) readProduct(gd *ast.GenDecl) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "Product" || len(vs.Values) != 1 {
			continue
		}
		cl, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, el := range cl.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch identName(kv.Key) {
			case "Name":
				p.product = stringLit(kv.Value)
			case "BaseUrl":
				p.baseURL = stringLit(kv.Value)
			}
		}
	}
}

// findRegistrations returns the resources and IAM resources a package registers.
func findRegistrations(p *pkg) []registration {
	var out []registration
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok || selectorString(cl.Type) != "registry.Schema" {
				return true
			}
			r := registration{pkg: p, file: f}
			for _, el := range cl.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch identName(kv.Key) {
				case "Name":
					r.name = stringLit(kv.Value)
				case "Type":
					switch selectorString(kv.Value) {
					case "registry.SchemaTypeResource":
						r.kind = "resource"
					case "registry.SchemaTypeIAMResource":
						r.kind = "iam"
					}
				case "Schema":
					r.schema = kv.Value
				}
			}
			if r.name != "" && r.kind != "" && r.schema != nil {
				out = append(out, r)
			}
			return false
		})
	}
	return out
}

func importsOf(f *ast.File) map[string]string {
	m := map[string]string{}
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		alias := defaultImportName(path)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		m[alias] = path
	}
	return m
}

// defaultImportName is the package name an unaliased import binds: the last path element, or the
// one before it when the last is a version (google.golang.org/api/storage/v1 -> storage).
func defaultImportName(path string) string {
	parts := strings.Split(path, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && versionSeg.MatchString(last) {
		return parts[len(parts)-2]
	}
	return last
}

func receiverType(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if ix, ok := t.(*ast.IndexExpr); ok {
		t = ix.X
	}
	return identName(t)
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// selectorString renders a.b (and plain identifiers); anything else is "".
func selectorString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if x := selectorString(v.X); x != "" {
			return x + "." + v.Sel.Name
		}
	}
	return ""
}

func stringLit(e ast.Expr) string {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(bl.Value)
	if err != nil {
		return ""
	}
	return s
}
