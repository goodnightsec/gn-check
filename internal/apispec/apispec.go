// SPDX-License-Identifier: AGPL-3.0-or-later

// Package apispec generates the OpenAPI 3.1 description of the backend's HTTP
// API from the backend's own code, so there is no second, hand-written source.
//
// It type-checks internal/backend and reads:
//
//   - the routes: every mux.HandleFunc("METHOD /path", h) in (*Server).Handler,
//     and the role or authentication the wrapper of h requires (requireRole,
//     mutation, requireAuth);
//   - the request body: the type a handler passes to decodeJSON;
//   - the responses: the status and the type of every writeJSON call, the
//     statuses of http.Error and w.WriteHeader, and those of the shared
//     writeStoreErr and serverError helpers;
//   - path parameters from the pattern and query parameters from
//     r.URL.Query().Get / r.FormValue with a constant name;
//   - schemas from the Go types and their json tags.
//
// The committed api/openapi.json is checked against Generate by a test, so
// a route or type change without a regenerated file fails CI.
package apispec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// BackendImportPath is the package whose routes are described.
const BackendImportPath = "github.com/goodnightsec/gn-check/internal/backend"

// Info is the spec's info block, kept here so the generator has no flags.
var Info = map[string]any{
	"title":       "Goodnight Check API",
	"description": "The JSON API of the Goodnight Check backend, generated from the route table and the Go types (internal/apispec). See docs/API.md for the behavior of each endpoint.",
	"license":     map[string]any{"name": "AGPL-3.0-or-later", "identifier": "AGPL-3.0-or-later"},
	"version":     "unversioned",
}

// Route is one registered pattern with what its wrapper requires.
type Route struct {
	Method, Path string
	Auth         bool   // any authenticated caller
	Role         string // viewer, operator, admin, or "" for none
	Audit        string // the audit action of a mutation
	Handler      string // e.g. "Server.handleListScans"
}

// Generate type-checks the backend package found in moduleDir and returns the
// spec as indented JSON with a trailing newline.
func Generate(moduleDir string) ([]byte, error) {
	g, err := load(moduleDir)
	if err != nil {
		return nil, err
	}
	routes, err := g.routes()
	if err != nil {
		return nil, err
	}
	return g.document(routes)
}

type gen struct {
	fset    *token.FileSet
	pkg     *types.Package
	info    *types.Info
	funcs   map[string]*ast.FuncDecl // "Server.handleX", "Authenticator.handleY", "decodeJSON"
	schemas map[string]any
	pending []types.Type
}

func load(moduleDir string) (*gen, error) {
	dir := filepath.Join(moduleDir, "internal", "backend")
	// Export data of the dependencies from the build cache, as go/packages does.
	cmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", BackendImportPath)
	cmd.Dir = moduleDir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %v: %s", err, stderr.String())
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, file, ok := strings.Cut(line, "\t")
		if ok && file != "" {
			exports[path] = file
		}
	}
	fset := token.NewFileSet()
	matches, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, m := range matches {
		if strings.HasSuffix(m, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, m, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		f, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	})
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: imp}
	pkg, err := conf.Check(BackendImportPath, fset, files, info)
	if err != nil {
		return nil, fmt.Errorf("type-check backend: %w", err)
	}
	g := &gen{fset: fset, pkg: pkg, info: info, funcs: map[string]*ast.FuncDecl{}, schemas: map[string]any{}}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			g.funcs[funcKey(fd)] = fd
		}
	}
	return g, nil
}

func funcKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

var patternRE = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE) (/\S*)$`)

func (g *gen) routes() ([]Route, error) {
	h := g.funcs["Server.Handler"]
	if h == nil {
		return nil, fmt.Errorf("(*Server).Handler not found")
	}
	var routes []Route
	var err error
	ast.Inspect(h.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" {
			return true
		}
		tv := g.info.Types[call.Args[0]]
		if tv.Value == nil || tv.Value.Kind() != constant.String {
			err = fmt.Errorf("%s: HandleFunc pattern is not a constant", g.fset.Position(call.Pos()))
			return false
		}
		m := patternRE.FindStringSubmatch(constant.StringVal(tv.Value))
		if m == nil {
			return true // method-less catch-alls such as "/api/"
		}
		r := Route{Method: m[1], Path: m[2]}
		g.unwrap(call.Args[1], &r)
		routes = append(routes, r)
		return true
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Path != routes[j].Path {
			return routes[i].Path < routes[j].Path
		}
		return methodOrder(routes[i].Method) < methodOrder(routes[j].Method)
	})
	return routes, nil
}

func methodOrder(m string) int {
	return strings.Index("GET POST PUT PATCH DELETE", m)
}

// unwrap follows the handler expression through the authorization wrappers.
func (g *gen) unwrap(e ast.Expr, r *Route) {
	switch x := e.(type) {
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || len(x.Args) == 0 {
			return
		}
		last := x.Args[len(x.Args)-1]
		switch sel.Sel.Name {
		case "requireRole":
			r.Auth, r.Role = true, g.roleName(x.Args[0])
		case "mutation":
			r.Auth, r.Role = true, g.roleName(x.Args[len(x.Args)-2])
			if tv := g.info.Types[x.Args[1]]; tv.Value != nil {
				r.Audit = constant.StringVal(tv.Value)
			}
		case "requireAuth":
			r.Auth = true
		}
		g.unwrap(last, r)
	case *ast.SelectorExpr:
		{
			if fn, ok := g.info.Uses[x.Sel].(*types.Func); ok {
				if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
					rt := sig.Recv().Type()
					if p, ok := rt.(*types.Pointer); ok {
						rt = p.Elem()
					}
					if n, ok := rt.(*types.Named); ok {
						r.Handler = n.Obj().Name() + "." + fn.Name()
					}
				}
			}
		}
	}
}

func (g *gen) roleName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return strings.ToLower(strings.TrimPrefix(id.Name, "Role"))
	}
	return ""
}

// --- operations ---

type response struct {
	types []types.Type
	text  bool
	media []string // other content types the handler sets (streams, files)
}

func (g *gen) operation(r Route) map[string]any {
	op := map[string]any{"operationId": opID(r), "summary": summaryOf(opID(r))}
	if r.Handler != "" {
		op["x-go-handler"] = r.Handler
	}
	tags := []string{tagOf(r.Path)}
	op["tags"] = tags
	var params []any
	for _, m := range regexp.MustCompile(`\{([^}]+)\}`).FindAllStringSubmatch(r.Path, -1) {
		params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
	}
	resps := map[int]*response{}
	var reqType types.Type
	query := map[string]bool{}
	if fd := g.funcs[r.Handler]; fd != nil {
		if fd.Doc != nil {
			op["description"] = strings.TrimSpace(fd.Doc.Text())
		}
		var media []string
		g.walkHandler(fd.Body, resps, &reqType, query, &media, map[string]bool{r.Handler: true}, 0)
		if len(media) > 0 {
			ok2xx := 0
			for c := range resps {
				if c >= 200 && c < 300 && c != http.StatusNoContent {
					ok2xx = c
				}
			}
			if ok2xx == 0 {
				ok2xx = http.StatusOK
			}
			rs := ensure(resps, ok2xx, false)
			rs.media = media
		}
	}
	qs := make([]string, 0, len(query))
	for q := range query {
		qs = append(qs, q)
	}
	sort.Strings(qs)
	for _, q := range qs {
		params = append(params, map[string]any{"name": q, "in": "query", "required": false, "schema": map[string]any{"type": "string"}})
	}
	if len(params) > 0 {
		op["parameters"] = params
	}
	if reqType != nil {
		op["requestBody"] = map[string]any{"required": true, "content": map[string]any{
			"application/json": map[string]any{"schema": g.schema(reqType)}}}
	}
	if r.Auth {
		op["security"] = []any{map[string]any{"session": []any{}}, map[string]any{"bearer": []any{}}}
		resps[http.StatusUnauthorized] = ensure(resps, http.StatusUnauthorized, true)
		if r.Role != "" {
			op["x-required-role"] = r.Role
			resps[http.StatusForbidden] = ensure(resps, http.StatusForbidden, true)
		}
	} else {
		op["security"] = []any{}
	}
	if r.Audit != "" {
		op["x-audit-action"] = r.Audit
	}
	out := map[string]any{}
	codes := make([]int, 0, len(resps))
	for c := range resps {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	for _, c := range codes {
		rs := resps[c]
		desc := http.StatusText(c)
		entry := map[string]any{"description": desc}
		content := map[string]any{}
		if len(rs.types) == 1 {
			content["application/json"] = map[string]any{"schema": g.schema(rs.types[0])}
		} else if len(rs.types) > 1 {
			var alts []any
			seen := map[string]bool{}
			for _, t := range rs.types {
				s := g.schema(t)
				k, _ := json.Marshal(s)
				if !seen[string(k)] {
					seen[string(k)] = true
					alts = append(alts, s)
				}
			}
			if len(alts) == 1 {
				content["application/json"] = map[string]any{"schema": alts[0]}
			} else {
				content["application/json"] = map[string]any{"schema": map[string]any{"anyOf": alts}}
			}
		}
		if rs.text {
			content["text/plain"] = map[string]any{"schema": map[string]any{"type": "string"}}
		}
		for _, mt := range rs.media {
			if _, ok := content[mt]; !ok {
				content[mt] = map[string]any{"schema": map[string]any{"type": "string"}}
			}
		}
		if len(content) > 0 && c != http.StatusNoContent {
			entry["content"] = content
		}
		out[strconv.Itoa(c)] = entry
	}
	if len(out) == 0 {
		out["default"] = map[string]any{"description": "Response not derived from the handler; see docs/API.md"}
	}
	op["responses"] = out
	return op
}

func ensure(m map[int]*response, code int, text bool) *response {
	r := m[code]
	if r == nil {
		r = &response{}
		m[code] = r
	}
	if text {
		r.text = true
	}
	return r
}

// walkHandler collects requests and responses, following calls to other
// functions of the package that receive the ResponseWriter (depth-limited).
func (g *gen) walkHandler(body *ast.BlockStmt, resps map[int]*response, req *types.Type, query map[string]bool, media *[]string, seen map[string]bool, depth int) {
	if body == nil || depth > 3 {
		return
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if ix, ok := n.(*ast.IndexExpr); ok {
			if t := g.info.Types[ix.X].Type; t != nil && t.String() == "net/url.Values" {
				if tv := g.info.Types[ix.Index]; tv.Value != nil && tv.Value.Kind() == constant.String {
					query[constant.StringVal(tv.Value)] = true
				}
			}
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name, key := g.callee(call)
		switch {
		case name == "decodeJSON" && len(call.Args) == 3:
			if u, ok := call.Args[2].(*ast.UnaryExpr); ok && u.Op == token.AND {
				if t := g.info.Types[u.X].Type; t != nil && *req == nil {
					*req = t
				}
			}
		case name == "writeJSON" && len(call.Args) == 3:
			if c, ok := g.status(call.Args[1]); ok {
				rs := ensure(resps, c, false)
				if t := g.info.Types[call.Args[2]].Type; t != nil {
					rs.types = append(rs.types, t)
				}
			}
		case name == "http.Error" && len(call.Args) == 3:
			if c, ok := g.status(call.Args[2]); ok {
				ensure(resps, c, true)
			}
		case name == "WriteHeader" && len(call.Args) == 1:
			if c, ok := g.status(call.Args[0]); ok {
				ensure(resps, c, false)
			}
		case name == "http.Redirect" && len(call.Args) == 4:
			if c, ok := g.status(call.Args[3]); ok {
				ensure(resps, c, false)
			}
		case name == "Set" && len(call.Args) == 2 && g.isHeader(call):
			k, v := g.info.Types[call.Args[0]], g.info.Types[call.Args[1]]
			if k.Value != nil && v.Value != nil && k.Value.Kind() == constant.String && v.Value.Kind() == constant.String &&
				strings.EqualFold(constant.StringVal(k.Value), "Content-Type") {
				mt, _, _ := strings.Cut(constant.StringVal(v.Value), ";")
				mt = strings.TrimSpace(mt)
				if mt != "application/json" && !contains(*media, mt) {
					*media = append(*media, mt)
				}
			}
		case name == "Get" || name == "Has" || name == "FormValue":
			if len(call.Args) == 1 && g.isQuery(call) {
				if tv := g.info.Types[call.Args[0]]; tv.Value != nil && tv.Value.Kind() == constant.String {
					query[constant.StringVal(tv.Value)] = true
				}
			}
		case key != "" && !seen[key] && g.passesHTTP(call):
			if fd := g.funcs[key]; fd != nil {
				seen[key] = true
				g.walkHandler(fd.Body, resps, req, query, media, seen, depth+1)
			}
		}
		return true
	})
}

// callee names the called function: "decodeJSON", "http.Error", a method
// name, and the key of a package function or method for following it.
func (g *gen) callee(call *ast.CallExpr) (name, key string) {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		if fn, ok := g.info.Uses[f].(*types.Func); ok && fn.Pkg() == g.pkg {
			return f.Name, f.Name
		}
		return f.Name, ""
	case *ast.SelectorExpr:
		fn, _ := g.info.Uses[f.Sel].(*types.Func)
		if fn == nil {
			return f.Sel.Name, ""
		}
		if fn.Pkg() != nil && fn.Pkg().Path() == "net/http" && fn.Type().(*types.Signature).Recv() == nil {
			return "http." + fn.Name(), ""
		}
		if sig := fn.Type().(*types.Signature); sig.Recv() != nil && fn.Pkg() == g.pkg {
			rt := sig.Recv().Type()
			if p, ok := rt.(*types.Pointer); ok {
				rt = p.Elem()
			}
			if n, ok := rt.(*types.Named); ok {
				return fn.Name(), n.Obj().Name() + "." + fn.Name()
			}
		}
		return fn.Name(), ""
	}
	return "", ""
}

// passesHTTP reports whether a call hands on the response writer, the
// request or its query, so the callee's responses and parameters count.
func (g *gen) passesHTTP(call *ast.CallExpr) bool {
	for _, a := range call.Args {
		if t := g.info.Types[a].Type; t != nil {
			switch t.String() {
			case "net/http.ResponseWriter", "*net/http.Request", "net/url.Values":
				return true
			}
		}
	}
	return false
}

// isHeader reports whether call is a method on an http.Header.
func (g *gen) isHeader(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	t := g.info.Types[sel.X].Type
	return t != nil && t.String() == "net/http.Header"
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// isQuery reports whether call is r.URL.Query().Get(...) or r.FormValue(...).
func (g *gen) isQuery(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	t := g.info.Types[sel.X].Type
	if t == nil {
		return false
	}
	s := t.String()
	return (s == "net/url.Values" && sel.Sel.Name != "FormValue") || (sel.Sel.Name == "FormValue" && s == "*net/http.Request")
}

func (g *gen) status(e ast.Expr) (int, bool) {
	tv := g.info.Types[e]
	if tv.Value == nil {
		return 0, false
	}
	v, ok := constant.Int64Val(tv.Value)
	return int(v), ok && v >= 100 && v < 600
}

func opID(r Route) string {
	if i := strings.LastIndex(r.Handler, ".handle"); i >= 0 {
		n := r.Handler[i+len(".handle"):]
		if n != "" {
			return strings.ToLower(n[:1]) + n[1:]
		}
	}
	return strings.ToLower(r.Method) + strings.NewReplacer("/", "_", "{", "", "}", "", "-", "_").Replace(r.Path)
}

// summaryOf turns an operation ID such as "listScanFindings" into the short
// summary "List scan findings" that API tools show next to the path. A run of
// capitals such as "IDs" stays one word.
func summaryOf(id string) string {
	var b strings.Builder
	prev := ' '
	for i, c := range id {
		lowerPrev := unicode.IsLower(prev)
		prev = c
		switch {
		case c == '_':
			b.WriteByte(' ')
		case lowerPrev && unicode.IsUpper(c) && i+1 < len(id) && unicode.IsLower(rune(id[i+1])):
			b.WriteByte(' ')
			b.WriteRune(unicode.ToLower(c))
		case lowerPrev && unicode.IsUpper(c):
			b.WriteByte(' ')
			b.WriteRune(c)
		case i == 0:
			b.WriteRune(unicode.ToUpper(c))
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func tagOf(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "api" {
		return parts[1]
	}
	return parts[0]
}

// --- schemas ---

func (g *gen) schema(t types.Type) map[string]any {
	switch x := t.(type) {
	case *types.Pointer:
		inner := g.schema(x.Elem())
		return map[string]any{"anyOf": []any{inner, map[string]any{"type": "null"}}}
	case *types.Alias:
		if o := x.Obj(); o.Pkg() != nil && o.Pkg().Path() == "encoding/json" && o.Name() == "RawMessage" {
			return map[string]any{}
		}
		return g.schema(types.Unalias(x))
	case *types.Named:
		switch x.String() {
		case "time.Time":
			return map[string]any{"type": "string", "format": "date-time"}
		case "time.Duration":
			return map[string]any{"type": "integer", "format": "int64", "description": "nanoseconds"}
		case "encoding/json.RawMessage", "encoding/json/jsontext.Value":
			// Raw JSON of any shape. From Go 1.27 json.RawMessage is an alias
			// of jsontext.Value; both give the same schema on every toolchain.
			return map[string]any{}
		}
		if hasMethod(x, "MarshalJSON") {
			return map[string]any{"description": "custom JSON encoding of " + x.Obj().Name()}
		}
		if hasMethod(x, "MarshalText") {
			return map[string]any{"type": "string"}
		}
		if _, ok := x.Underlying().(*types.Struct); ok {
			name := schemaName(x)
			if _, done := g.schemas[name]; !done {
				g.schemas[name] = nil // placeholder against recursion
				g.schemas[name] = g.structSchema(x.Underlying().(*types.Struct))
			}
			return map[string]any{"$ref": "#/components/schemas/" + name}
		}
		return g.schema(x.Underlying())
	case *types.Basic:
		switch {
		case x.Info()&types.IsBoolean != 0:
			return map[string]any{"type": "boolean"}
		case x.Info()&types.IsInteger != 0:
			s := map[string]any{"type": "integer"}
			switch x.Kind() {
			case types.Int64, types.Uint64, types.Int, types.Uint:
				s["format"] = "int64"
			case types.Int32, types.Uint32:
				s["format"] = "int32"
			}
			return s
		case x.Info()&types.IsFloat != 0:
			return map[string]any{"type": "number"}
		case x.Info()&types.IsString != 0:
			return map[string]any{"type": "string"}
		}
		return map[string]any{}
	case *types.Slice:
		if b, ok := x.Elem().(*types.Basic); ok && b.Kind() == types.Byte {
			return map[string]any{"type": "string", "contentEncoding": "base64"}
		}
		return map[string]any{"type": "array", "items": g.schema(x.Elem())}
	case *types.Array:
		return map[string]any{"type": "array", "items": g.schema(x.Elem()), "minItems": x.Len(), "maxItems": x.Len()}
	case *types.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schema(x.Elem())}
	case *types.Struct:
		return g.structSchema(x)
	case *types.Interface:
		return map[string]any{}
	}
	return map[string]any{}
}

func hasMethod(n *types.Named, name string) bool {
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		if ms.At(i).Obj().Name() == name {
			return true
		}
	}
	return false
}

func schemaName(n *types.Named) string {
	p := ""
	if n.Obj().Pkg() != nil {
		p = n.Obj().Pkg().Name() + "."
	}
	return p + n.Obj().Name()
}

func (g *gen) structSchema(st *types.Struct) map[string]any {
	props := map[string]any{}
	var required []string
	g.fields(st, props, &required)
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		sort.Strings(required)
		s["required"] = required
	}
	return s
}

func (g *gen) fields(st *types.Struct, props map[string]any, required *[]string) {
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		tag := reflectTag(st.Tag(i), "json")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" && opts == "" {
			continue
		}
		if f.Embedded() && name == "" {
			et := f.Type()
			if p, ok := et.(*types.Pointer); ok {
				et = p.Elem()
			}
			if es, ok := et.Underlying().(*types.Struct); ok {
				g.fields(es, props, required)
				continue
			}
		}
		if !f.Exported() {
			continue
		}
		if name == "" {
			name = f.Name()
		}
		s := g.schema(f.Type())
		if strings.Contains(","+opts+",", ",string,") {
			s = map[string]any{"type": "string"}
		}
		props[name] = s
		if !strings.Contains(","+opts+",", ",omitempty,") && !strings.Contains(","+opts+",", ",omitzero,") {
			*required = append(*required, name)
		}
	}
}

func reflectTag(tag, key string) string {
	// The same lookup as reflect.StructTag.Get, without reflect.
	for tag != "" {
		i := 0
		for i < len(tag) && tag[i] == ' ' {
			i++
		}
		tag = tag[i:]
		if tag == "" {
			break
		}
		i = 0
		for i < len(tag) && tag[i] > ' ' && tag[i] != ':' && tag[i] != '"' {
			i++
		}
		if i == 0 || i+1 >= len(tag) || tag[i] != ':' || tag[i+1] != '"' {
			break
		}
		name := tag[:i]
		tag = tag[i+1:]
		i = 1
		for i < len(tag) && tag[i] != '"' {
			if tag[i] == '\\' {
				i++
			}
			i++
		}
		if i >= len(tag) {
			break
		}
		qvalue := tag[:i+1]
		tag = tag[i+1:]
		if key == name {
			v, err := strconv.Unquote(qvalue)
			if err != nil {
				break
			}
			return v
		}
	}
	return ""
}

// --- document ---

func (g *gen) document(routes []Route) ([]byte, error) {
	paths := map[string]any{}
	for _, r := range routes {
		item, _ := paths[r.Path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[r.Path] = item
		}
		if _, dup := item[strings.ToLower(r.Method)]; dup {
			return nil, fmt.Errorf("duplicate route %s %s", r.Method, r.Path)
		}
		item[strings.ToLower(r.Method)] = g.operation(r)
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    Info,
		// One relative server: the API is served from the backend's own origin
		// (APP_BASE_URL), so clients and scanners resolve paths against the
		// URL they were given.
		"servers": []any{map[string]any{"url": "/", "description": "The backend's own origin (APP_BASE_URL)."}},
		"paths":   paths,
		"components": map[string]any{
			"schemas": g.schemas,
			"securitySchemes": map[string]any{
				"session": map[string]any{"type": "apiKey", "in": "cookie", "name": "nsc_session",
					"description": "Browser session from the OIDC login. The cookie name is SESSION_COOKIE_NAME (default nsc_session). State-changing requests also need a matching Origin header."},
				"bearer": map[string]any{"type": "http", "scheme": "bearer",
					"description": "Service-account token (Authorization: Bearer ...)."},
			},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
