package main

import (
	"errors"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// A person's own private-network devices (geekdojo/geekdojo-brain#1036,
// Identity 8.2): their list, their removal Job and the add-a-device values,
// under keycloak only.

// meshSignInIssuer is the issuer a signed-in device's owner id starts with:
// the home door's, when a self-hosted Headscale signs people in there, and
// "" otherwise, when no device can belong to a person.
func meshSignInIssuer(sup *mesh.DockerSupervisor, signIn *mesh.SignInConfig) string {
	if sup == nil || signIn == nil {
		return ""
	}
	return signIn.Issuer
}

// meshDevicesDeps are what the wiring takes from main.
type meshDevicesDeps struct {
	devices *mesh.Service
	// requests decides every account change; nil outside keycloak.
	requests *accounts.Requests
	runner   interface{ Register(w jobs.Workflow) }
	// changed tells an account's open pages to read again.
	changed func(sub string)
	log     *slog.Logger
}

// meshDevices is what wireMeshDevices built: nothing outside keycloak.
type meshDevices struct {
	devices  *mesh.Service
	requests *mesh.DeviceRequests
}

// wireMeshDevices registers the removal workflow and builds the requests.
func wireMeshDevices(d meshDevicesDeps) (meshDevices, error) {
	if d.requests == nil {
		return meshDevices{}, nil
	}
	if d.devices == nil || d.runner == nil {
		return meshDevices{}, errors.New("wireMeshDevices: a collaborator is nil")
	}
	requests, err := mesh.NewDeviceRequests(mesh.DeviceRequestsDeps{Devices: d.devices, Requests: d.requests})
	if err != nil {
		return meshDevices{}, err
	}
	wf, err := mesh.RemovalWorkflow(mesh.RemovalDeps{Devices: d.devices, Changed: d.changed, Log: d.log, StepTimeout: accountsStepTimeout})
	if err != nil {
		return meshDevices{}, err
	}
	d.runner.Register(wf)
	return meshDevices{devices: d.devices, requests: requests}, nil
}

// install gives the api the devices, when they were built.
func (m meshDevices) install(srv interface {
	SetPersonDevices(d apipkg.PersonDevices, r apipkg.DeviceRequester)
}) {
	if m.requests != nil {
		srv.SetPersonDevices(m.devices, m.requests)
	}
}
