package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HTTPError is returned by handlers to answer with a status, a message and optional details.
type HTTPError struct {
	Status  int
	Message string
	Details any
}

func (e *HTTPError) Error() string { return e.Message }

func httpErr(status int, msg string, details ...any) *HTTPError {
	e := &HTTPError{Status: status, Message: msg}
	if len(details) > 0 {
		e.Details = details[0]
	}
	return e
}

type Ctx struct {
	W      http.ResponseWriter
	R      *http.Request
	Params map[string]string
	IP     string
	// Wrote is set by handlers that wrote the response themselves.
	Wrote bool
	body  map[string]any
}

// JSON returns the request body parsed as a JSON object (max 1 MB). An empty body is {}.
func (c *Ctx) JSON() (map[string]any, error) {
	if c.body != nil {
		return c.body, nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(c.W, c.R.Body, 1<<20))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, httpErr(413, "Request body too large")
		}
		return nil, err
	}
	c.body = map[string]any{}
	if len(strings.TrimSpace(string(b))) == 0 {
		return c.body, nil
	}
	if err := json.Unmarshal(b, &c.body); err != nil || c.body == nil {
		c.body = nil
		return nil, httpErr(400, "Invalid JSON")
	}
	return c.body, nil
}

// Handler returns a value to send as JSON (nil → 204 No Content) or an error.
type Handler func(c *Ctx) (any, error)

type route struct {
	method  string
	parts   []string
	handler Handler
}

// Router is minimal: exact methods and ":param" path segments.
type Router struct{ routes []route }

func (rt *Router) Handle(method, pattern string, h Handler) {
	rt.routes = append(rt.routes, route{method: method, parts: strings.Split(strings.Trim(pattern, "/"), "/"), handler: h})
}

func (rt *Router) match(r route, path string) (map[string]string, bool) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) != len(r.parts) {
		return nil, false
	}
	params := map[string]string{}
	for i, p := range r.parts {
		if strings.HasPrefix(p, ":") {
			v, err := url.PathUnescape(segs[i])
			if err != nil || v == "" {
				return nil, false
			}
			params[p[1:]] = v
		} else if p != segs[i] {
			return nil, false
		}
	}
	return params, true
}

// Dispatch runs the matching handler. It returns false when no route matched the path.
func (rt *Router) Dispatch(c *Ctx) (bool, error) {
	path := c.R.URL.EscapedPath()
	pathMatched := false
	for _, r := range rt.routes {
		params, ok := rt.match(r, path)
		if !ok {
			continue
		}
		pathMatched = true
		if r.method != c.R.Method {
			continue
		}
		c.Params = params
		out, err := r.handler(c)
		if err != nil {
			return true, err
		}
		if c.Wrote {
			return true, nil
		}
		if out == nil {
			c.W.WriteHeader(http.StatusNoContent)
		} else {
			sendJSON(c.W, 200, out)
		}
		return true, nil
	}
	if pathMatched {
		return true, httpErr(405, "Method not allowed")
	}
	return false, nil
}

func sendJSON(w http.ResponseWriter, status int, body any) {
	// No HTML escaping, like JSON.stringify: subjects and addresses keep "<", ">" and "&" as is.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	var data []byte
	if err := enc.Encode(body); err != nil {
		status, data = 500, []byte(`{"error":"Internal error"}`)
	} else {
		data = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	}
	h := w.Header()
	h.Set("content-type", "application/json; charset=utf-8")
	h.Set("cache-control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
