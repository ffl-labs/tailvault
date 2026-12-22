// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Recorded is one previously observed action to replay, typically built from
// the audit log. Previous is the decision made at the time, if known.
type Recorded struct {
	Caller   contract.Caller    `json:"caller"`
	Action   contract.Action    `json:"action"`
	Previous *contract.Decision `json:"previous,omitempty"`
}

// DryRunResult is the outcome of replaying one Recorded action.
type DryRunResult struct {
	Index    int                `json:"index"`
	Action   string             `json:"action"` // "GET /repos/x", "lease pg"
	Service  string             `json:"service,omitempty"`
	Profile  string             `json:"profile"`
	Decision contract.Decision  `json:"decision"`
	Previous *contract.Decision `json:"previous,omitempty"`
	// Transition is "<prev>→<new>" (effect, plus code for denies) when the
	// outcome differs from Previous; empty when unchanged or Previous is nil.
	Transition string `json:"transition,omitempty"`
}

// DryRunReport summarises a replay.
type DryRunReport struct {
	Results []DryRunResult `json:"results"`
	// Counts is the number of replayed actions per resulting effect.
	Counts map[contract.Effect]int `json:"counts"`
	// Changed counts results whose outcome differs from Previous.
	Changed int `json:"changed"`
	// Loosened counts previously denied actions that would now be allowed or
	// need approval, or approvals that would now be allowed outright.
	Loosened int `json:"loosened"`
	// Tightened is the reverse: allowed actions that would now be denied or
	// need approval, or approvals that would now be denied.
	Tightened int `json:"tightened"`
}

// DryRun replays recs against c without side effects. Rate limits are not
// applied (they depend on live traffic, not on the document).
func (c *Compiled) DryRun(recs []Recorded) DryRunReport {
	rep := DryRunReport{Results: make([]DryRunResult, 0, len(recs)), Counts: map[contract.Effect]int{}}
	for i, r := range recs {
		d := c.Decide(r.Caller, r.Action)
		res := DryRunResult{Index: i, Action: r.Action.String(), Service: r.Action.Service, Profile: r.Caller.Profile, Decision: d, Previous: r.Previous}
		rep.Counts[d.Effect]++
		if r.Previous != nil && outcome(*r.Previous) != outcome(d) {
			res.Transition = fmt.Sprintf("%s→%s", outcome(*r.Previous), outcome(d))
			rep.Changed++
			switch {
			case strictness(d.Effect) < strictness(r.Previous.Effect):
				rep.Loosened++
			case strictness(d.Effect) > strictness(r.Previous.Effect):
				rep.Tightened++
			}
		}
		rep.Results = append(rep.Results, res)
	}
	return rep
}

func outcome(d contract.Decision) string {
	if d.Effect == contract.EffectDeny && d.Code != "" {
		return string(d.Effect) + "(" + string(d.Code) + ")"
	}
	return string(d.Effect)
}

func strictness(e contract.Effect) int {
	switch e {
	case contract.EffectAllow:
		return 0
	case contract.EffectNeedsApproval:
		return 1
	default:
		return 2
	}
}

// DryRunDoc compiles doc and replays recs against it.
func DryRunDoc(doc []byte, recs []Recorded) (DryRunReport, []contract.ValidationError) {
	c, errs := CompileDoc(doc)
	if len(errs) > 0 {
		return DryRunReport{}, errs
	}
	return c.DryRun(recs), nil
}

// Summary renders a one-line-per-change report for CLI/UI use.
func (r DryRunReport) Summary() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d replayed: %d allow, %d needs_approval, %d deny; %d changed (%d loosened, %d tightened)\n",
		len(r.Results), r.Counts[contract.EffectAllow], r.Counts[contract.EffectNeedsApproval], r.Counts[contract.EffectDeny],
		r.Changed, r.Loosened, r.Tightened)
	for _, x := range r.Results {
		if x.Transition != "" {
			fmt.Fprintf(&sb, "  #%d %s %s: %s\n", x.Index, x.Profile, x.Action, x.Transition)
		}
	}
	return sb.String()
}
