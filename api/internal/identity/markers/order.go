package markers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// A credential is one of the account's stored credentials, as the Admin
// API lists them.
type credential struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// codesMove is the move that puts the recovery codes behind every second
// step: the codes' id and the id of the last credential, which they go
// after. creds is in the identity service's stored order, the order its
// listing returns. ok is false when no recovery codes come before a second
// step.
func codesMove(creds []credential) (id, after string, ok bool) {
	codes := -1
	for i, c := range creds {
		switch {
		case c.Type == TypeRecoveryCodes && codes < 0:
			codes = i
		case codes >= 0 && IsSecondStep(c.Type):
			return creds[codes].ID, creds[len(creds)-1].ID, true
		}
	}
	return "", "", false
}

// orderCodesLast moves the account's recovery codes behind its other
// credentials when they come before a second step, so the sign-in flows
// offer the second step first and the recovery code as another way. Its
// caller holds the accounts lock.
func (w *Writer) orderCodesLast(ctx context.Context, userID string) error {
	creds, err := w.credentials(ctx, userID)
	if err != nil {
		return fmt.Errorf("markers: order the account's recovery codes: %w", err)
	}
	id, after, ok := codesMove(creds)
	if !ok {
		return nil
	}
	path := w.userPath(userID) + "/credentials/" + url.PathEscape(id) + "/moveAfter/" + url.PathEscape(after)
	if _, err := w.d.Admin.Admin(ctx, http.MethodPost, path, nil, nil); err != nil {
		return fmt.Errorf("markers: order the account's recovery codes: %w", err)
	}
	return nil
}
