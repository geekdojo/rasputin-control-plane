package events

import "strings"

// UserPath reads an admin event's resource path under the realm as a user's:
// users/<id>, with rest the path after the id and its slash ("" for none).
// ok is false for any path that is not under users/ or names no id. It is
// the one parser of that path: the /ws/me sink, the role-change sink and the
// audit record's identity-change all read it here.
func UserPath(resourcePath string) (id, rest string, ok bool) {
	after, ok := strings.CutPrefix(resourcePath, "users/")
	if !ok {
		return "", "", false
	}
	id, rest, _ = strings.Cut(after, "/")
	if id == "" {
		return "", "", false
	}
	return id, rest, true
}
