// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/hardening"
)

// EnvPassphraseFile names a file holding the age passphrase (e.g. a systemd
// credential). Without it, the passphrase is read from stdin.
const EnvPassphraseFile = "TAILVAULT_KEYD_PASSPHRASE_FILE"

// EnvTPMAuthFile names a file holding the TPM authValue source.
const EnvTPMAuthFile = "TAILVAULT_KEYD_TPM_AUTH_FILE"

// DefaultPort is keyd's default tailnet port.
const DefaultPort = "8443"

func pcrString(p []int) string {
	parts := make([]string, len(p))
	for i, n := range p {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

// Options is the parsed `tailvault keyd` command line.
type Options struct {
	Listen         string
	DataDir        string
	Backend        string // auto | tpm2 | age
	PassphraseFile string
	TLSCert        string
	TLSKey         string
	TSSocket       string
	TPMDevice      string
	TPMPCRs        string // comma-separated PCR list the TPM-sealed KEK is bound to
	TPMAuthFile    string // optional authValue source for the TPM-sealed KEK
	// TLSTailscale serves TLS with this node's Tailscale (MagicDNS) certificate.
	TLSTailscale bool
	// TailnetIPs overrides how this node's tailnet addresses are learned
	// (tests). Default: tailscaled's LocalAPI status over TSSocket.
	TailnetIPs       TailnetIPsFunc
	RejectLegacyWrap bool
	// Eval is evaluation mode: software sealing, loopback-only, generated
	// passphrase, loud banner. Never for production.
	Eval bool
}

func (o *Options) flags(name string, errw io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	flaghelp.Setup(fs, errw)
	fs.StringVar(&o.Listen, "listen", "", "listen address, "+"<tailnet IP>:port (default: this node's tailnet IPv4 on :"+DefaultPort+"). Wildcard (0.0.0.0, [::], :port) and non-tailnet addresses are refused")
	fs.StringVar(&o.DataDir, "data", "/var/lib/tailvault-keyd", "state directory (KEK, checkpoints)")
	fs.StringVar(&o.Backend, "kek-backend", "auto", "auto|tpm2|age|software (software = age; auto = tpm2 when "+DefaultTPMDevice+" exists, else software with a warning)")
	fs.BoolVar(&o.Eval, "eval", false, "EVALUATION MODE, NOT FOR PRODUCTION: software-sealed KEK with a generated passphrase on local disk, loopback listen only, any local caller trusted as the vault")
	fs.StringVar(&o.PassphraseFile, "passphrase-file", os.Getenv(EnvPassphraseFile), "age backend: file holding the passphrase (default: read stdin)")
	fs.StringVar(&o.TLSCert, "tls-cert", "", "TLS certificate file (optional; the tailnet already encrypts)")
	fs.StringVar(&o.TLSKey, "tls-key", "", "TLS key file")
	fs.BoolVar(&o.TLSTailscale, "tls-tailscale", false, "serve TLS with this node's Tailscale (MagicDNS) certificate; needs HTTPS enabled in the tailnet. Point TAILVAULT_KEYD_URL at https://<magicdns name>:port")
	fs.BoolVar(&o.RejectLegacyWrap, "reject-legacy-wrap", false, "refuse v1 (node-unbound) wrapped keys on unwrap; set once every vault has unsealed once since the upgrade")
	fs.StringVar(&o.TPMPCRs, "tpm-pcrs", "", "tpm2 backend: PCRs the KEK is sealed to at `keyd init` (default "+pcrString(DefaultTPMPCRs)+")")
	fs.StringVar(&o.TPMAuthFile, "tpm-auth-file", os.Getenv(EnvTPMAuthFile), "tpm2 backend: file whose content is the KEK's TPM authValue (e.g. a systemd credential). Default: a generated "+"<data>/kek.tpm.auth")
	fs.StringVar(&o.TSSocket, "ts-socket", firstNonEmpty(os.Getenv(contract.EnvTSSocket), DefaultTailscaleSocket), "tailscaled LocalAPI socket")
	fs.StringVar(&o.TPMDevice, "tpm-device", DefaultTPMDevice, "TPM2 resource manager device")
	return fs
}

// kekProblem turns a KEK load/provision/reseal failure into a typed,
// non-retryable Problem that keeps the operator-facing message (TPM policy or
// authValue not satisfied, missing auth file, ...). Messages never carry key
// material. Without this the CLI reports a bare "internal" (retryable).
func kekProblem(err error) error {
	if err == nil {
		return nil
	}
	var p *contract.Problem
	if errors.As(err, &p) {
		return err
	}
	return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// OpenStore selects the KEK backend. stdin supplies the age passphrase when
// no passphrase file is configured.
func (o Options) OpenStore(stdin io.Reader) (KEKStore, error) {
	if err := o.checkEval(); err != nil {
		return nil, err
	}
	backend := o.Backend
	if backend == "software" {
		backend = "age"
	}
	if backend == "auto" || backend == "" {
		// Evaluation mode never touches the TPM, even when one exists.
		if TPMAvailable(o.TPMDevice) && !o.Eval {
			backend = "tpm2"
		} else {
			backend = "age"
		}
	}
	switch backend {
	case "tpm2":
		pcrs := DefaultTPMPCRs
		if o.TPMPCRs != "" {
			var err error
			if pcrs, err = ParsePCRs(o.TPMPCRs); err != nil {
				return nil, err
			}
		}
		return &TPMStore{Path: filepath.Join(o.DataDir, "kek.tpm.json"), Device: o.TPMDevice, PCRs: pcrs, AuthFile: o.TPMAuthFile}, nil
	case "age":
		var pw []byte
		var err error
		if o.Eval && o.PassphraseFile == "" {
			pw, err = evalPassphrase(o.DataDir)
		} else {
			pw, err = readPassphrase(o.PassphraseFile, stdin)
		}
		if err != nil {
			return nil, err
		}
		return &AgeFileStore{Path: filepath.Join(o.DataDir, "kek.age"), Passphrase: pw}, nil
	}
	return nil, fmt.Errorf("unknown --kek-backend %q", backend)
}

func readPassphrase(file string, stdin io.Reader) ([]byte, error) {
	var raw []byte
	var err error
	if file != "" {
		raw, err = os.ReadFile(file)
	} else {
		line, rerr := bufio.NewReader(stdin).ReadBytes('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			err = rerr
		}
		raw = line
	}
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	pw := bytes.TrimRight(raw, "\r\n")
	if len(pw) == 0 {
		return nil, errors.New("empty passphrase (use --passphrase-file or pipe it on stdin)")
	}
	return pw, nil
}

// RunCLI implements `tailvault keyd [init|reseal] [flags]`. It blocks until the
// process receives SIGINT/SIGTERM.
func RunCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	var o Options
	fs := o.flags("keyd", stderr)
	applyNames := contract.RegisterNetNameFlags(fs)
	init := len(args) > 0 && args[0] == "init"
	reseal := len(args) > 0 && args[0] == "reseal"
	if init || reseal {
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	if _, err := applyNames(); err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	if o.Eval && o.Listen == contract.DefaultListen {
		o.Listen = "127.0.0.1:8443"
	}
	if !init && !reseal {
		// SUPPLY-7: refuse a wildcard or non-tailnet listener before
		// touching any key material.
		l, err := ResolveListen(context.Background(), o.Listen, o.tailnetIPs())
		if err != nil {
			return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
		}
		o.Listen = l
	}
	st, err := o.OpenStore(stdin)
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	if reseal {
		rs, ok := st.(interface{ Reseal() error })
		if !ok {
			return contract.NewProblem(contract.CodeInvalidRequest, "reseal applies to the tpm2 backend only")
		}
		if !st.Exists() {
			return contract.NewProblem(contract.CodeInvalidRequest, "no KEK in "+o.DataDir+"; run `tailvault keyd init` first")
		}
		if err := rs.Reseal(); err != nil {
			return kekProblem(err)
		}
		fmt.Fprintf(stdout, "keyd: KEK re-sealed (%s backend) in %s under PCRs %s; restart keyd\n", st.Kind(), o.DataDir, firstNonEmpty(o.TPMPCRs, pcrString(DefaultTPMPCRs)))
		return nil
	}
	if init {
		if err := st.Provision(); err != nil {
			return kekProblem(err)
		}
		fmt.Fprintf(stdout, "keyd: KEK provisioned (%s seal, %s mode) in %s\n", SealName(st.Kind()), ModeName(o.Eval), o.DataDir)
		if o.Eval {
			fmt.Fprintln(stdout, "keyd: EVALUATION MODE - not for production; see docs/keyd.md")
		}
		return nil
	}
	if !st.Exists() && o.Eval {
		// Quick-try path: provision on first start. Production never does this.
		if err := st.Provision(); err != nil {
			return err
		}
		log.Info("keyd evaluation mode: provisioned a new KEK", "data", o.DataDir)
	}
	if !st.Exists() {
		return contract.NewProblem(contract.CodeInvalidRequest, "no KEK in "+o.DataDir+"; run `tailvault keyd init` first")
	}
	if err := hardening.Apply(); err != nil {
		log.Warn("keyd: process hardening incomplete", "err", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var id contract.IdentityResolver = NewLocalAPIResolver(o.TSSocket)
	if o.Eval {
		id = evalResolver{}
	}
	return Serve(ctx, o, st, id, log)
}

// Serve loads the KEK from st and serves until ctx ends.
func Serve(ctx context.Context, o Options, st KEKStore, id contract.IdentityResolver, log *slog.Logger) error {
	announce(log, o, st.Kind())
	listen, err := ResolveListen(ctx, o.Listen, o.tailnetIPs())
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	o.Listen = listen
	if o.TLSTailscale && o.TLSCert != "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "--tls-tailscale and --tls-cert are mutually exclusive")
	}
	tlsCfg, tlsOn, err := o.tlsConfig(ctx)
	if err != nil {
		return err
	}
	kek, err := st.Load()
	if err != nil {
		return kekProblem(err)
	}
	var retired [][]byte
	if rot, ok := st.(KEKRotator); ok {
		r, err := rot.LoadRetired()
		if err != nil {
			zero(kek)
			return fmt.Errorf("keyd: load retired KEK: %w", err)
		}
		if r != nil {
			retired = append(retired, r)
			log.Warn("a retired KEK is loaded; re-wrap the vault (keyd rotate --rewrap), then keyd rotate --drop-retired")
		}
	}
	srv, err := New(Config{KEK: kek, Retired: retired, Identity: id, Log: log, Eval: o.Eval,
		Checkpoint: filepath.Join(o.DataDir, "checkpoints.jsonl"), Backend: st.Kind(),
		RejectLegacyWrap: o.RejectLegacyWrap})
	zero(kek)
	for _, r := range retired {
		zero(r)
	}
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return err
	}
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         tlsCfg,
	}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sc)
	}()
	log.Info("keyd listening", "addr", ln.Addr().String(), "kek_backend", st.Kind(), "seal", SealName(st.Kind()), "mode", ModeName(o.Eval), "tls", tlsOn)
	if tlsOn {
		// Certificates come from tlsCfg (GetCertificate or Certificates).
		err = hs.ServeTLS(ln, "", "")
	} else {
		// Plain HTTP is the default (decision in deploy/KEYD-INSTALL.md):
		// the tailnet already gives authenticated encryption and the
		// WhoIs gate gives caller identity. Use --tls-tailscale to add TLS.
		err = hs.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
