// Package httpstatus holds the one status-capturing http.ResponseWriter the
// api uses: the sign-in doors log the status they answered with, and the
// route gate records it as a route's outcome (geekdojo/geekdojo-brain#322,
// F-322-07). It was the doors' statusWriter, moved here so there is one.
package httpstatus

import "net/http"

// Writer records the status a handler set. A handler that writes a body
// without setting one, or writes nothing, has answered 200 (net/http sends
// it), so Status reads 200 then. The first WriteHeader wins, as net/http's
// own does.
type Writer struct {
	http.ResponseWriter
	status int
}

// Wrap returns a Writer around w.
func Wrap(w http.ResponseWriter) *Writer { return &Writer{ResponseWriter: w} }

// WriteHeader records code, if no status was recorded yet, and passes it on.
func (s *Writer) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

// Status is the status the client was sent.
func (s *Writer) Status() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

// Unwrap is the inner writer, for http.ResponseController.
func (s *Writer) Unwrap() http.ResponseWriter { return s.ResponseWriter }
