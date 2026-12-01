// slagent: operator-side SigLedger client (Fabric Gateway).
//
//	slagent -org 1 init '<policy json>'      initialise the quarantine policy
//	slagent -org 1 submit                    read alert JSON lines on stdin, submit each, print timing JSON lines
//	slagent -org 2 listen [-exec cmd]        stream chaincode events; for Quarantine events run "cmd <target> <rule>"
//	slagent -org 1 status <target>           print the target status
//
// Every output line is JSON with wall-clock timestamps (unix seconds, float) for the latency analysis.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"time"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

var org = flag.Int("org", 1, "operator / Fabric organisation (1 or 2)")
var execCmd = flag.String("exec", "", "enforcement command run on Quarantine events")

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func emit(m map[string]interface{}) {
	b, _ := json.Marshal(m)
	fmt.Println(string(b))
}

func connect() (*client.Gateway, *grpc.ClientConn) {
	base := os.Getenv("HOME") + "/fabric-samples/test-network/organizations/peerOrganizations"
	dom := fmt.Sprintf("org%d.example.com", *org)
	crypto := path.Join(base, dom)
	endpoint := map[int]string{1: "localhost:7051", 2: "localhost:9051"}[*org]
	tlsPEM, err := os.ReadFile(path.Join(crypto, "peers", "peer0."+dom, "tls", "ca.crt"))
	must(err)
	tlsCert, err := identity.CertificateFromPEM(tlsPEM)
	must(err)
	pool := x509.NewCertPool()
	pool.AddCert(tlsCert)
	conn, err := grpc.Dial(endpoint, grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(pool, "peer0."+dom)))
	must(err)
	user := path.Join(crypto, "users", "User1@"+dom, "msp")
	certs, err := os.ReadDir(path.Join(user, "signcerts"))
	must(err)
	certPEM, err := os.ReadFile(path.Join(user, "signcerts", certs[0].Name()))
	must(err)
	cert, err := identity.CertificateFromPEM(certPEM)
	must(err)
	id, err := identity.NewX509Identity(fmt.Sprintf("Org%dMSP", *org), cert)
	must(err)
	keys, err := os.ReadDir(path.Join(user, "keystore"))
	must(err)
	keyPEM, err := os.ReadFile(path.Join(user, "keystore", keys[0].Name()))
	must(err)
	pk, err := identity.PrivateKeyFromPEM(keyPEM)
	must(err)
	sign, err := identity.NewPrivateKeySign(pk)
	must(err)
	gw, err := client.Connect(id, client.WithSign(sign), client.WithClientConnection(conn),
		client.WithEvaluateTimeout(5*time.Second), client.WithEndorseTimeout(15*time.Second),
		client.WithSubmitTimeout(5*time.Second), client.WithCommitStatusTimeout(60*time.Second))
	must(err)
	return gw, conn
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	flag.Parse()
	gw, conn := connect()
	defer conn.Close()
	defer gw.Close()
	net := gw.GetNetwork("sigchannel")
	cc := net.GetContract("sigledger")
	switch flag.Arg(0) {
	case "init":
		_, err := cc.SubmitTransaction("InitLedger", flag.Arg(1))
		must(err)
		emit(map[string]interface{}{"init": "ok"})
	case "status":
		r, err := cc.EvaluateTransaction("GetStatus", flag.Arg(1))
		must(err)
		fmt.Println(string(r))
	case "submit":
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := sc.Text()
			t0 := now()
			res, commit, err := cc.SubmitAsync("SubmitAlert", client.WithArguments(line))
			t1 := now()
			if err != nil {
				emit(map[string]interface{}{"t_submit": t0, "err": err.Error(), "alert": line})
				continue
			}
			st, err := commit.Status()
			t2 := now()
			e := ""
			if err != nil {
				e = err.Error()
			}
			emit(map[string]interface{}{"t_submit": t0, "t_endorsed": t1, "t_committed": t2, "result": string(res),
				"block": st.BlockNumber, "valid": st.Successful, "err": e, "alert": line})
		}
	case "listen":
		ev, err := net.ChaincodeEvents(context.Background(), "sigledger")
		must(err)
		emit(map[string]interface{}{"listen_start": now()})
		for e := range ev {
			t := now()
			m := map[string]interface{}{"t_event": t, "event": e.EventName, "block": e.BlockNumber, "payload": string(e.Payload)}
			if e.EventName == "Quarantine" && *execCmd != "" {
				var st struct {
					Target string `json:"target"`
					Rule   string `json:"rule"`
				}
				_ = json.Unmarshal(e.Payload, &st)
				out, err := exec.Command("sh", "-c", fmt.Sprintf("%s '%s' '%s'", *execCmd, st.Target, st.Rule)).CombinedOutput()
				m["t_enforced"] = now()
				m["exec_out"] = string(out)
				if err != nil {
					m["exec_err"] = err.Error()
				}
			}
			emit(m)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: slagent -org N init|submit|listen|status")
		os.Exit(2)
	}
}
