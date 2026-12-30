// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"encoding/json"
	"net/http"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Routes lists the HTTP routes the Service serves (Go 1.22 mux patterns), for
// the API layer (S14) to mount. All are POST with small JSON bodies.
const (
	RouteRegisterBegin  = "POST /v1/auth/passkey/register/begin"
	RouteRegisterFinish = "POST /v1/auth/passkey/register/finish"
	RouteLoginBegin     = "POST /v1/auth/passkey/login/begin"
	RouteLoginFinish    = "POST /v1/auth/passkey/login/finish"
	RouteStepUpBegin    = "POST /v1/auth/passkey/stepup/begin"
	RouteStepUpFinish   = "POST /v1/auth/passkey/stepup/finish"
	RouteLogout         = "POST /v1/auth/logout"

	// SEC-7 operator passkey management and kit-gated recovery.
	RouteListPasskeys        = "GET /v1/operator/passkeys"
	RoutePatchPasskey        = "PATCH /v1/operator/passkeys/{id}"
	RouteDeletePasskey       = "DELETE /v1/operator/passkeys/{id}"
	RouteRevokeOtherSessions = "POST /v1/operator/sessions/revoke-others"
	RouteOperatorRecovery    = "POST /v1/system/operator-recovery"
)

// ManagementRoutes are the SEC-7 patterns, for the API layer to mount next to
// the auth routes.
var ManagementRoutes = []string{RouteListPasskeys, RoutePatchPasskey, RouteDeletePasskey, RouteRevokeOtherSessions, RouteOperatorRecovery, RouteListAlerts, RouteAckAlerts}

const maxBody = 64 << 10

// Handler returns a mux serving all operator auth routes.
func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc(RouteRegisterBegin, s.hRegisterBegin)
	m.HandleFunc(RouteRegisterFinish, s.hRegisterFinish)
	m.HandleFunc(RouteLoginBegin, s.hLoginBegin)
	m.HandleFunc(RouteLoginFinish, s.hLoginFinish)
	m.HandleFunc(RouteStepUpBegin, s.hStepUpBegin)
	m.HandleFunc(RouteStepUpFinish, s.hStepUpFinish)
	m.HandleFunc(RouteLogout, s.hLogout)
	m.HandleFunc(RouteListPasskeys, s.hListPasskeys)
	m.HandleFunc(RoutePatchPasskey, s.hPatchPasskey)
	m.HandleFunc(RouteDeletePasskey, s.hDeletePasskey)
	m.HandleFunc(RouteRevokeOtherSessions, s.hRevokeOthers)
	m.HandleFunc(RouteOperatorRecovery, s.hRecovery)
	m.HandleFunc(RouteListAlerts, s.hListAlerts)
	m.HandleFunc(RouteAckAlerts, s.hAckAlerts)
	return m
}

func (s *Service) hListPasskeys(w http.ResponseWriter, r *http.Request) {
	res, err := s.ListPasskeys(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hPatchPasskey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &b) {
		return
	}
	res, err := s.RenamePasskey(r, r.PathValue("id"), b.Name)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hDeletePasskey(w http.ResponseWriter, r *http.Request) {
	res, err := s.RemovePasskey(r, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	if res.CurrentSessionRevoked {
		http.SetCookie(w, s.ClearCookie())
	}
	writeJSON(w, res)
}

func (s *Service) hRevokeOthers(w http.ResponseWriter, r *http.Request) {
	res, err := s.SignOutEverywhere(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hRecovery(w http.ResponseWriter, r *http.Request) {
	var b struct {
		RecoveryKit string `json:"recovery_kit"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "body must be {\"recovery_kit\": \"...\"}"))
		return
	}
	res, err := s.Recover(r, b.RecoveryKit)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body"))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) { contract.WriteProblem(w, contract.AsProblem(err)) }

type finishBody struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

func (s *Service) hRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name      string `json:"name"`
		SetupCode string `json:"setup_code"`
	}
	if !decode(w, r, &b) {
		return
	}
	res, err := s.RegisterBegin(r, b.Name, b.SetupCode)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var b finishBody
	if !decode(w, r, &b) {
		return
	}
	res, err := s.RegisterFinish(r, b.ChallengeID, b.Credential)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hLoginBegin(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !decode(w, r, &b) {
		return
	}
	res, err := s.LoginBegin(r)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hLoginFinish(w http.ResponseWriter, r *http.Request) {
	var b finishBody
	if !decode(w, r, &b) {
		return
	}
	ck, err := s.LoginFinish(r, b.ChallengeID, b.Credential)
	if err != nil {
		fail(w, err)
		return
	}
	http.SetCookie(w, ck)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hStepUpBegin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ExcludePasskeyID string `json:"exclude_passkey_id"`
	}
	if !decode(w, r, &b) {
		return
	}
	res, err := s.StepUpBeginExcluding(r, b.ExcludePasskeyID)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Service) hStepUpFinish(w http.ResponseWriter, r *http.Request) {
	var b finishBody
	if !decode(w, r, &b) {
		return
	}
	if err := s.StepUpFinish(r, b.ChallengeID, b.Credential); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hLogout(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Authenticate(r); err != nil {
		fail(w, err)
		return
	}
	if err := s.Logout(r); err != nil {
		fail(w, err)
		return
	}
	http.SetCookie(w, s.ClearCookie())
	w.WriteHeader(http.StatusNoContent)
}
