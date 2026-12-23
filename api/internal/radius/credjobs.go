package radius

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// The four credential workflows (geekdojo/geekdojo-brain#1044). Each is one
// step run under the one accounts lock. The step that sets a password or
// issues a certificate runs only with its fresh mark and its held values,
// and re-reads the account and RADIUS's state before it writes. Each
// failure is one radius.job.failed record with the kind, a cause code and
// the job id: WARN for a refusal the job handled, ERROR for a failure.

// The causes a credential job's failure record carries.
const (
	causeFresh        = "fresh"
	causeHeld         = "held"
	causeGrantRefused = "grant"
	causeRead         = "read"
	causeSign         = "sign"
	causeEncode       = "encode"
	causeWrite        = "write"
	causeSignOff      = "disconnect"
)

// The credential jobs' failure sentences (ERR-MESSAGE).
const (
	sentenceFresh       = "This change needs a fresh sign-in. Start it again and sign in when asked."
	sentenceHeld        = "The value for this change is no longer held. Start it again."
	sentenceRead        = "Rasputin couldn't read your account or RADIUS's settings, so nothing was changed. Try again."
	sentenceSign        = "Rasputin couldn't issue the Wi-Fi certificate. Try again."
	sentenceEncode      = "Rasputin couldn't prepare the file for this change. Try again."
	sentencePasswordSet = "The sign-in service didn't keep the network password. Try again."
	sentenceDeviceSave  = "The sign-in service didn't keep the Wi-Fi certificate's record, so no certificate was issued. Try again."
	sentenceRevokeSave  = "The sign-in service didn't keep the certificate's removal. Try again."
	sentenceClearSave   = "The sign-in service didn't keep the network password's removal. Try again."
	// The disconnect steps' (geekdojo/geekdojo-brain#1046, F-1046-10).
	sentenceRevokeSignOff = "The certificate was removed, but Rasputin couldn't sign that device off the network. Try again."
	sentenceClearSignOff  = "The network password was cleared, but Rasputin couldn't sign this person off the network devices it was used on. Try again."
)

// The outcomes the credential jobs record.
const (
	outcomeSet     = "set"
	outcomeIssued  = "issued"
	outcomeRevoked = "revoked"
	outcomeAbsent  = "absent"
	outcomeCleared = "cleared"
)

// credAccountSpec is set_network_password's, issue_device_certificate's and
// clear_network_password's spec (accounts.AccountSpec).
type credAccountSpec struct {
	AccountID string `json:"accountId"`
}

// credDeviceSpec is revoke_device_certificate's (accounts.DeviceSpec).
type credDeviceSpec struct {
	AccountID string `json:"accountId"`
	DeviceID  string `json:"deviceId"`
}

// Workflows are the four credential workflows. Each Kind is a constant in
// its literal, so the kind-table scan resolves it. Each one's first step,
// authorize, takes the job's fresh mark; its second makes the change. A
// certificate's revocation and a network password's clear then sign the
// person off the network devices the removed credential was used on
// (geekdojo/geekdojo-brain#1046): disconnect.
func (c *Credentials) Workflows() []jobs.Workflow {
	steps := func(kind, name string, irreversible bool, do jobs.DoFn) []jobs.WorkflowStep {
		return []jobs.WorkflowStep{
			{Name: "authorize", Timeout: jobStepTimeout, Do: c.authorize(kind)},
			{Name: name, Timeout: jobStepTimeout, Irreversible: irreversible, Do: do},
		}
	}
	return []jobs.Workflow{
		{Kind: accounts.KindSetNetworkPassword, OnTerminal: c.terminal,
			Steps: steps(accounts.KindSetNetworkPassword, "apply", false, c.setPassword)},
		// Issuing mints and hands out a credential: never run twice.
		{Kind: accounts.KindIssueDeviceCertificate, OnTerminal: c.terminal,
			Steps: steps(accounts.KindIssueDeviceCertificate, "issue", true, c.issue)},
		{Kind: accounts.KindRevokeDeviceCertificate, OnTerminal: c.terminal,
			Steps: append(steps(accounts.KindRevokeDeviceCertificate, "apply", false, c.revoke),
				jobs.WorkflowStep{Name: "disconnect", Timeout: jobStepTimeout,
					Do: c.disconnect(accounts.KindRevokeDeviceCertificate, sentenceRevokeSignOff)})},
		{Kind: accounts.KindClearNetworkPassword, OnTerminal: c.terminal,
			Steps: append(steps(accounts.KindClearNetworkPassword, "apply", false, c.clear),
				jobs.WorkflowStep{Name: "disconnect", Timeout: jobStepTimeout,
					Do: c.disconnect(accounts.KindClearNetworkPassword, sentenceClearSignOff)})},
	}
}

// authorize is kind's first step: the job's fresh mark, taken once. Only a
// revocation of one's own device needs none (C24).
func (c *Credentials) authorize(kind string) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		if kind == accounts.KindRevokeDeviceCertificate {
			var spec credDeviceSpec
			if err := decodeSpec(sc.Spec, &spec); err != nil || spec.AccountID == "" || !ValidDeviceID(spec.DeviceID) {
				return nil, ErrSpec
			}
			if spec.AccountID == sc.CreatedBy {
				return json.RawMessage(`{"outcome":"not_needed"}`), nil
			}
		}
		if !c.d.Fresh.Take(sc.JobID) {
			return nil, c.refuse(sc, kind, causeFresh, sentenceFresh)
		}
		return json.RawMessage(`{"outcome":"fresh"}`), nil
	}
}

// terminal drops whatever the job still holds: its values and its fresh
// mark, on success, failure and Recover alike. An issued file stays for its
// download (Downloads).
func (c *Credentials) terminal(_ context.Context, jobID string, _ bool, _ string) {
	c.holds.drop(jobID)
	c.d.Fresh.Drop(jobID)
}

// refuse writes a handled refusal's one WARN record and returns its
// sentence as the job's error.
func (c *Credentials) refuse(sc *jobs.StepCtx, kind, cause, sentence string) error {
	jobs.LogStep(c.log, sc, slog.LevelWarn, kind+": refused", "event", "radius.job.failed", "kind", kind, "cause", cause)
	return &Refusal{Sentence: sentence}
}

// fail writes a failure's one ERROR record, with its internal error, and
// returns its sentence as the job's error.
func (c *Credentials) fail(sc *jobs.StepCtx, kind, cause, sentence string, err error) error {
	return jobFailed(c.log, sc, kind, cause, sentence, err)
}

// done writes the step's one INFO line and returns its outcome.
func (c *Credentials) done(sc *jobs.StepCtx, kind string, out map[string]string, attrs ...any) (json.RawMessage, error) {
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	jobs.LogStep(c.log, sc, slog.LevelInfo, kind+": "+out["outcome"],
		append([]any{"event", kind + ".step", "outcome", out["outcome"]}, attrs...)...)
	return b, nil
}

// own decodes a spec naming the submitter's own account.
func own(sc *jobs.StepCtx) (string, error) {
	var spec credAccountSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil || spec.AccountID == "" {
		return "", ErrSpec
	}
	return spec.AccountID, nil
}

// begin is a self job's held values, for its own account only.
func (c *Credentials) begin(sc *jobs.StepCtx, kind string) (string, held, error) {
	sub, err := own(sc)
	if err != nil {
		return "", held{}, err
	}
	if sub != sc.CreatedBy {
		return "", held{}, ErrSpec
	}
	h, ok := c.holds.take(sc.JobID)
	if !ok {
		return "", held{}, c.refuse(sc, kind, causeHeld, sentenceHeld)
	}
	return sub, h, nil
}

// setPassword writes the network password's verifier, under the lock, once
// the grant still holds, and forgets the account's cleared record.
func (c *Credentials) setPassword(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = accounts.KindSetNetworkPassword
	sub, h, err := c.begin(sc, kind)
	if err != nil {
		return nil, err
	}
	defer h.destroy()
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	acct, st, err := c.facts(sc.Ctx, sub)
	if err != nil {
		return nil, c.fail(sc, kind, causeRead, sentenceRead, err)
	}
	if s := passwordGrantRefusal(acct.Grants, st.PasswordWiFi); s != "" {
		return nil, c.refuse(sc, kind, causeGrantRefused, s)
	}
	v, err := NewVerifier(h.password, c.d.Rand)
	if err != nil {
		return nil, c.fail(sc, kind, causeEncode, sentenceEncode, err)
	}
	defer v.Destroy()
	if err := c.d.Users.SetNetworkVerifier(sc.Ctx, sub, v); err != nil {
		return nil, c.fail(sc, kind, causeWrite, sentencePasswordSet, err)
	}
	if err := c.d.State.ForgetCleared(sc.Ctx, sub); err != nil {
		// Handled: the password is set and decides from now on; only the
		// "turned off after 100 failures" warning stays until a later set.
		jobs.LogStep(c.log, sc, slog.LevelWarn, kind+": the cleared record stays", "event", "radius.cleared.keep",
			"err", err.Error())
	}
	return c.done(sc, kind, map[string]string{"outcome": outcomeSet})
}

// issue mints a device certificate for the person, under the lock, once
// join and RADIUS still hold: a fresh P-256 key, a leaf from the
// network-access CA, the platform's file, the device record, and only then
// the file held for its one download. The key is never stored.
func (c *Credentials) issue(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = accounts.KindIssueDeviceCertificate
	sub, h, err := c.begin(sc, kind)
	if err != nil {
		return nil, err
	}
	defer h.destroy()
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	acct, st, err := c.facts(sc.Ctx, sub)
	if err != nil {
		return nil, c.fail(sc, kind, causeRead, sentenceRead, err)
	}
	if s := certificateGrantRefusal(acct.Grants, st.Enabled); s != "" {
		return nil, c.refuse(sc, kind, causeGrantRefused, s)
	}
	ca, err := tlsca.Load(tlsca.NetworkAccessConfig(), c.d.TrustDir, c.d.CADeps)
	if err != nil {
		return nil, c.fail(sc, kind, causeCA, sentenceRadiusOff, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), c.d.Rand)
	if err != nil {
		return nil, c.fail(sc, kind, causeSign, sentenceSign, fmt.Errorf("radius: generate the device key: %w", err))
	}
	deviceID, err := newDeviceID(c.d.Rand)
	if err != nil {
		return nil, c.fail(sc, kind, causeSign, sentenceSign, err)
	}
	leaf, err := signClientLeaf(ca, DeviceLeafSpec(sub, deviceID, ca.Cert.NotAfter), &key.PublicKey)
	if err != nil {
		return nil, c.fail(sc, kind, causeSign, sentenceSign, err)
	}
	file, err := buildDeviceFile(fileInput{platform: h.issue.Platform, leaf: leaf, key: key, importPw: h.issue.ImportPassword,
		clusterID: c.d.ClusterID, accountID: sub, anchorDER: c.d.ControlplaneCA.Cert.Raw, wifiNames: st.WiFiNames, rand: c.d.Rand})
	if err != nil {
		return nil, c.fail(sc, kind, causeEncode, sentenceEncode, err)
	}
	record := formatDeviceRecord(deviceID, leaf.SerialNumber, h.issue.Platform, c.d.Now(), h.issue.Name)
	if err := c.d.Users.EditNetworkDevices(sc.Ctx, sub, func(have []string) []string { return append(have, record) }); err != nil {
		return nil, c.fail(sc, kind, causeWrite, sentenceDeviceSave, err)
	}
	c.d.Downloads.Put(sc.JobID, sub, h.session, file)
	return c.done(sc, kind, map[string]string{"outcome": outcomeIssued, "deviceId": deviceID}, "device_id", deviceID)
}

// revoke removes one device record, under the lock. Another person's device
// needs the job's fresh mark (C24); one's own does not.
func (c *Credentials) revoke(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = accounts.KindRevokeDeviceCertificate
	var spec credDeviceSpec
	if err := decodeSpec(sc.Spec, &spec); err != nil || spec.AccountID == "" || !ValidDeviceID(spec.DeviceID) {
		return nil, ErrSpec
	}
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	removed := false
	err := c.d.Users.EditNetworkDevices(sc.Ctx, spec.AccountID, func(have []string) []string {
		var keep []string
		for _, r := range have {
			if d, ok := parseDeviceRecord(r); ok && d.ID == spec.DeviceID {
				removed = true
				continue
			}
			keep = append(keep, r)
		}
		return keep
	})
	if err != nil {
		return nil, c.fail(sc, kind, causeWrite, sentenceRevokeSave, err)
	}
	outcome := outcomeAbsent
	if removed {
		outcome = outcomeRevoked
	}
	return c.done(sc, kind, map[string]string{"outcome": outcome, "deviceId": spec.DeviceID}, "device_id", spec.DeviceID)
}

// clear removes another person's network password verifier, under the
// lock, at an administrator's fresh sign-in (D15).
func (c *Credentials) clear(sc *jobs.StepCtx) (json.RawMessage, error) {
	const kind = accounts.KindClearNetworkPassword
	sub, err := own(sc)
	if err != nil {
		return nil, err
	}
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	if err := c.d.Users.ClearNetworkVerifier(sc.Ctx, sub); err != nil {
		return nil, c.fail(sc, kind, causeWrite, sentenceClearSave, err)
	}
	return c.done(sc, kind, map[string]string{"outcome": outcomeCleared})
}

// disconnect is a revocation's and a clear's last step: the person's live
// sessions the removed credential opened are signed off (SignOff). The
// record or the verifier is already gone, so mustDisconnect picks exactly
// those. A re-run sends whatever is still recorded. A failure is one ERROR
// record and the step's own sentence.
func (c *Credentials) disconnect(kind, sentence string) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		var spec struct {
			AccountID string `json:"accountId"`
			DeviceID  string `json:"deviceId,omitempty"`
		}
		if err := decodeSpec(sc.Spec, &spec); err != nil || spec.AccountID == "" {
			return nil, ErrSpec
		}
		out, err := c.d.SignOff.SignOff(sc.Ctx, spec.AccountID)
		if err != nil {
			return nil, c.fail(sc, kind, causeSignOff, sentence, err)
		}
		b, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		jobs.LogStep(c.log, sc, slog.LevelInfo, kind+": "+out.Outcome, "event", kind+".step", "outcome", out.Outcome)
		return b, nil
	}
}
