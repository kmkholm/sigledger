// SigLedger chaincode: cross-operator control-plane alert sharing and quarantine for 5G/6G cores.
//
// Each operator (Fabric organisation) runs a detector next to its core network functions. A detector submits
// an Alert about a target (a PFCP session endpoint, a subscriber identifier or a peer node identity). The contract
// records it, and moves the target to QUARANTINED when the quarantine rule holds:
//   (a) the operator that owns the target reports it with score >= OwnerThreshold, or
//   (b) at least K distinct operators report it within WindowSec seconds, each with score >= PeerThreshold.
// Enforcement agents of every operator listen for the "Quarantine" event and block the target locally.
// Only the owning operator can release a target.
package main

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

type Policy struct {
	OwnerThreshold float64 `json:"ownerThreshold"`
	PeerThreshold  float64 `json:"peerThreshold"`
	K              int     `json:"k"`
	WindowSec      int64   `json:"windowSec"`
}

type Alert struct {
	ID         string  `json:"id"`
	Reporter   string  `json:"reporter"` // MSP ID of the submitting operator (taken from the client identity)
	TargetType string  `json:"targetType"`
	Target     string  `json:"target"`
	Owner      string  `json:"owner"` // MSP ID of the operator that owns the target (home network)
	Class      string  `json:"class"`
	Score      float64 `json:"score"`
	ModelHash  string  `json:"modelHash"`  // SHA-256 of the detector weights that produced the alert
	WindowHash string  `json:"windowHash"` // SHA-256 of the message window used as evidence
	TS         int64   `json:"ts"`         // transaction timestamp (seconds)
}

type Status struct {
	Target   string   `json:"target"`
	State    string   `json:"state"` // QUARANTINED or RELEASED
	Since    int64    `json:"since"`
	Rule     string   `json:"rule"`
	Evidence []string `json:"evidence"`
}

type SigLedger struct {
	contractapi.Contract
}

func (s *SigLedger) InitLedger(ctx contractapi.TransactionContextInterface, policyJSON string) error {
	var p Policy
	if err := json.Unmarshal([]byte(policyJSON), &p); err != nil {
		return err
	}
	if p.K < 1 || p.OwnerThreshold <= 0 || p.PeerThreshold <= 0 {
		return fmt.Errorf("invalid policy")
	}
	return ctx.GetStub().PutState("policy", []byte(policyJSON))
}

func (s *SigLedger) policy(ctx contractapi.TransactionContextInterface) (Policy, error) {
	var p Policy
	b, err := ctx.GetStub().GetState("policy")
	if err != nil || b == nil {
		return p, fmt.Errorf("policy not initialised")
	}
	err = json.Unmarshal(b, &p)
	return p, err
}

// SubmitAlert records an alert and evaluates the quarantine rule. Returns the target state after the call.
func (s *SigLedger) SubmitAlert(ctx contractapi.TransactionContextInterface, alertJSON string) (string, error) {
	var a Alert
	if err := json.Unmarshal([]byte(alertJSON), &a); err != nil {
		return "", err
	}
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return "", err
	}
	a.Reporter = msp
	ts, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return "", err
	}
	a.TS = ts.Seconds
	if a.ID == "" || a.Target == "" || a.Owner == "" {
		return "", fmt.Errorf("alert needs id, target and owner")
	}
	key, _ := ctx.GetStub().CreateCompositeKey("alert", []string{a.Target, a.ID})
	if old, _ := ctx.GetStub().GetState(key); old != nil {
		return "", fmt.Errorf("duplicate alert id %s", a.ID)
	}
	ab, _ := json.Marshal(a)
	if err := ctx.GetStub().PutState(key, ab); err != nil {
		return "", err
	}
	p, err := s.policy(ctx)
	if err != nil {
		return "", err
	}
	st, _ := s.GetStatus(ctx, a.Target)
	if st != nil && st.State == "QUARANTINED" {
		return "QUARANTINED", nil
	}
	rule, evidence, err := s.evaluate(ctx, a, p)
	if err != nil {
		return "", err
	}
	if rule == "" {
		_ = ctx.GetStub().SetEvent("Alert", ab)
		return "OBSERVED", nil
	}
	ns := Status{Target: a.Target, State: "QUARANTINED", Since: a.TS, Rule: rule, Evidence: evidence}
	nb, _ := json.Marshal(ns)
	if err := ctx.GetStub().PutState("status_"+a.Target, nb); err != nil {
		return "", err
	}
	_ = ctx.GetStub().SetEvent("Quarantine", nb)
	return "QUARANTINED", nil
}

func (s *SigLedger) evaluate(ctx contractapi.TransactionContextInterface, a Alert, p Policy) (string, []string, error) {
	if a.Reporter == a.Owner && a.Score >= p.OwnerThreshold {
		return "owner", []string{a.ID}, nil
	}
	it, err := ctx.GetStub().GetStateByPartialCompositeKey("alert", []string{a.Target})
	if err != nil {
		return "", nil, err
	}
	defer it.Close()
	best := map[string]string{} // reporter -> alert id (score >= PeerThreshold, inside window)
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return "", nil, err
		}
		var x Alert
		if json.Unmarshal(kv.Value, &x) != nil {
			continue
		}
		if x.Score >= p.PeerThreshold && a.TS-x.TS <= p.WindowSec {
			best[x.Reporter] = x.ID
		}
	}
	if len(best) >= p.K {
		ids := make([]string, 0, len(best))
		for _, id := range best {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return fmt.Sprintf("k-of-n(%d)", len(best)), ids, nil
	}
	return "", nil, nil
}

func (s *SigLedger) GetStatus(ctx contractapi.TransactionContextInterface, target string) (*Status, error) {
	b, err := ctx.GetStub().GetState("status_" + target)
	if err != nil || b == nil {
		return nil, err
	}
	var st Status
	err = json.Unmarshal(b, &st)
	return &st, err
}

// Release lifts a quarantine; only the owning operator may call it.
func (s *SigLedger) Release(ctx contractapi.TransactionContextInterface, target, owner string) error {
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if msp != owner {
		return fmt.Errorf("only %s can release %s", owner, target)
	}
	st, err := s.GetStatus(ctx, target)
	if err != nil || st == nil {
		return fmt.Errorf("no status for %s", target)
	}
	ts, _ := ctx.GetStub().GetTxTimestamp()
	st.State, st.Since = "RELEASED", ts.Seconds
	b, _ := json.Marshal(st)
	_ = ctx.GetStub().SetEvent("Release", b)
	return ctx.GetStub().PutState("status_"+target, b)
}

func main() {
	cc, err := contractapi.NewChaincode(&SigLedger{})
	if err != nil {
		panic(err)
	}
	if err := cc.Start(); err != nil {
		panic(err)
	}
}
