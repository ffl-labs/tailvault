// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Command tailvault is the single Tailvault binary: the vault server
// (`tailvault server`), the key daemon (`tailvault keyd`) and the agent CLI.
//
// The agent/operator CLI commands live in internal/cli (slice S16); this file
// is the dispatch skeleton. A stub names the slice that replaces it; replacing
// a stub means setting its Run field in commands().
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
	"github.com/ffl-labs/tailvault/internal/importer/bitwarden"
	"github.com/ffl-labs/tailvault/internal/importer/doppler"
	"github.com/ffl-labs/tailvault/internal/importer/hashivault"
	"github.com/ffl-labs/tailvault/internal/importer/infisical"
	"github.com/ffl-labs/tailvault/internal/importer/keepass"
	"github.com/ffl-labs/tailvault/internal/importer/onepassword"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// Version is overridden at build time: -ldflags "-X main.Version=1.0.0"
// (Commit and Date are declared in version.go).
var Version = "dev"

// Exit statuses besides contract.ErrorCode.ExitCode (10+).
const (
	exitOK             = 0
	exitNotImplemented = 1
	exitUsage          = 2
)

// command is one node in the subcommand tree.
type command struct {
	Name    string
	Summary string
	Example string // every command carries a usage example (SPEC §7)
	// MoreExamples are extra usage lines shown under Example in --help.
	MoreExamples []string
	Slice        string // owning slice, shown by stubs
	Sub          []command
	// Run executes the command. args excludes the command path and global flags.
	Run func(env *env, args []string) error
}

// env carries process-level state so commands are testable.
type env struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	Ctx            context.Context
	JSON           bool
}

// cliRun adapts an internal/cli command to the dispatcher.
func cliRun(f func(*cli.Env, []string) error) func(*env, []string) error {
	return func(e *env, args []string) error {
		ce := &cli.Env{Ctx: e.Ctx, Stdin: e.Stdin, Stdout: e.Stdout, Stderr: e.Stderr, JSON: e.JSON}
		if e.Stdout == io.Writer(os.Stdout) && e.Stderr == io.Writer(os.Stderr) { // the real process, not a test buffer
			ce.Exec = cli.ExecProcess
		}
		return f(ce, args)
	}
}

func commands() []command {
	return []command{
		{Name: "server", Slice: "S14", Summary: "run the vault server (api, broker, mcp, ui)",
			Example: "tailvault server --listen :8443 --broker-http :8080", Run: explain(runServer)},
		{Name: "keyd", Slice: "S3", Summary: "run the key daemon (KEK holder) or manage it",
			Example: "tailvault keyd --listen 100.64.0.5:8443", Run: runKeyd,
			Sub: []command{
				{Name: "init", Slice: "S3", Summary: "provision the KEK (TPM2 or age passphrase file)", Example: "tailvault keyd init --kek-backend age --passphrase-file /run/credentials/kek-pass", Run: runKeydInit},
				{Name: "reseal", Slice: "S3", Summary: "re-seal the TPM-held KEK under the current PCR policy (keeps the KEK; upgrades pre-policy blobs)", Example: "tailvault keyd reseal --tpm-pcrs 0,2,4,7", Run: runKeydReseal},
				{Name: "rotate", Slice: "S3", Summary: "provision a new KEK and keep the old one retired; --rewrap re-wraps the master key; --drop-retired finishes", Example: "tailvault keyd rotate --kek-backend age --passphrase-file /run/credentials/kek-pass", MoreExamples: []string{"tailvault keyd rotate --rewrap --db vault.db --keyd https://keyd:8443", "tailvault keyd rotate --drop-retired --kek-backend age --passphrase-file /run/credentials/kek-pass"}, Run: explain(runKeydRotate)},
			}},
		{Name: "enroll", Slice: "S16", Summary: "enroll this host with a vault in one command: files one request, you relay one approval, the host does the rest",
			Example: "tailvault enroll https://tailvault.tail1234.ts.net:8443 --template hermes-like --reason \"build and review PRs\"",
			MoreExamples: []string{
				"tailvault enroll https://tailvault.tail1234.ts.net:8443 --same-as hermes   (needs the operator's one passkey approval in the console; Ctrl-C is safe)",
				"tailvault enroll --resume enr_7K2M   (after the operator approved: finishes the join, binds, routes later commands through the managed node)",
				"tailvault enroll --leave --yes   (log the private node out and delete local enrollment files; the system tailscaled is never touched)",
				"tailvault enroll --profile claude-code-builder --url https://tailvault.tail1234.ts.net   (legacy: node already tagged and granted in the tailnet policy)",
			}, Run: cliRun(cli.RunEnroll)},
		{Name: "whoami", Slice: "S16", Summary: "show what this agent can do", Example: "tailvault whoami --json", Run: cliRun(cli.RunWhoami)},
		{Name: "services", Slice: "S16", Summary: "list brokered services", Example: "tailvault services --json", Run: cliRun(cli.RunServices)},
		{Name: "curl", Slice: "S16", Summary: "call a brokered service",
			Example: "tailvault curl github /repos/acme/x/pulls --reason \"list open PRs\"", Run: cliRun(cli.RunCurl)},
		{Name: "run", Slice: "S16", Summary: "run a command with a lease or secrets injected into its environment (values go to the child only)",
			Example: "tailvault run --lease pg-analytics --reason \"nightly report\" -- psql -c 'select 1'",
			MoreExamples: []string{
				"tailvault run --secret shared/tailscale/TS_AUTHKEY -- ./join.sh   (env name defaults to the last path segment: TS_AUTHKEY)",
				"tailvault run --secret apps/myapp/db-password=DB_PASSWORD --wait -- ./migrate.sh",
				"tailvault run --secrets-from ./secrets.map -- ./deploy.sh   (file lines: ENV_NAME=path; never values)",
			}, Run: cliRun(cli.RunRun)},
		{Name: "secret", Slice: "S26", Summary: "create or rotate secrets (write-only; values are never read back)",
			Example: "tailvault secret create agents/me/db-password --generate --length 32 --reason \"app db\"",
			Sub: []command{
				{Name: "create", Slice: "S26", Summary: "create a secret (--generate, --from-stdin or --from-file)", Example: "tailvault secret create agents/me/token --generate --reason \"ci token\"", Run: cliRun(cli.RunSecretCreate)},
				{Name: "rotate", Slice: "S26", Summary: "add a new version of an existing secret", Example: "tailvault secret rotate agents/me/token --generate --reason \"scheduled\"", Run: cliRun(cli.RunSecretRotate)},
				{Name: "list", Slice: "S26", Summary: "list the secrets you may write or use (metadata only)", Example: "tailvault secret list --json", Run: cliRun(cli.RunSecretList)},
				{Name: "ls", Slice: "MIG-4", Summary: "list secrets under a path prefix (names and metadata only, never values)", Example: "tailvault secret ls shared/tailscale", Run: cliRun(cli.RunSecretList)},
				{Name: "move", Slice: "MV-1", Summary: "operator: rename secrets and rewrite the policy that names them in one transaction (dry run by default; --apply needs a passkey step-up)",
					Example:      "tailvault secret move --map mapping.tsv   (dry run: every old -> new path, collisions, policy diff)",
					MoreExamples: []string{"tailvault secret move --map mapping.tsv --apply --grace-days 7   (one passkey for the whole batch; old paths keep working 7 days, every use is audited)", "tailvault secret move shared/prod/dns/TOKEN shared/dns/TOKEN"},
					Run:          cliRun(cli.RunSecretMove)},
				{Name: "delete", Slice: "BD-1", Summary: "operator: delete secrets (paths, or a folder/); they move to the trash and are gone for every agent until restored (--destroy deletes for good); one transaction, all or nothing (dry run by default; --apply needs a passkey step-up)",
					Example:      "tailvault secret delete shared/old/ tmp/TOKEN   (dry run: lists what would be deleted and anything still referenced)",
					MoreExamples: []string{"tailvault secret delete --file stale.txt --apply   (one passkey for the whole batch; refused if any secret is still referenced)", "tailvault secret delete tmp/TOKEN --destroy --apply   (skips the trash: the secret cannot be restored)"},
					Run:          cliRun(cli.RunSecretDelete)},
				{Name: "restore", Slice: "TR-1", Summary: "operator: put trashed secrets back at their original paths with every version (paths, or a folder/; dry run by default; --apply needs a passkey step-up)",
					Example:      "tailvault secret restore shared/old/TOKEN   (dry run: warnings, who can use it, policy entries that are not put back, conflicts)",
					MoreExamples: []string{"tailvault secret restore shared/old/ --apply   (one passkey for the whole batch; never overwrites a live secret)", "tailvault secret restore --id ID --apply   (one trashed copy, when a path was trashed more than once)"},
					Run:          cliRun(cli.RunSecretRestore)},
				{Name: "trash", Slice: "TR-1", Summary: "operator: list the trash (names and metadata only); `trash destroy` removes trashed secrets for good",
					Example:      "tailvault secret trash ls --json",
					MoreExamples: []string{"tailvault secret trash destroy shared/old/TOKEN   (dry run by default; --apply needs a passkey step-up)"},
					Run:          cliRun(cli.RunSecretTrashList),
					Sub: []command{
						{Name: "ls", Slice: "TR-1", Summary: "operator: list trashed secrets: path, kind, when and by whom deleted, when they expire, versions",
							Example: "tailvault secret trash ls", Run: cliRun(cli.RunSecretTrashList)},
						{Name: "list", Slice: "TR-1", Summary: "operator: same as ls",
							Example: "tailvault secret trash list --json", Run: cliRun(cli.RunSecretTrashList)},
						{Name: "destroy", Slice: "TR-1", Summary: "operator: destroy trashed secrets for good (paths, a folder/, or --id; dry run by default; --apply needs a passkey step-up)",
							Example:      "tailvault secret trash destroy shared/old/TOKEN   (dry run: lists every trashed copy of the path)",
							MoreExamples: []string{"tailvault secret trash destroy --id ID --apply"},
							Run:          cliRun(cli.RunSecretTrashDestroy)},
					}},
				{Name: "export-folder", Slice: "XF-1", Summary: "operator: seal a folder of secrets into an encrypted file for another vault (dry run by default; --apply needs a passkey step-up; the source is unchanged)",
					Example:      "tailvault secret export-folder shared/old/ --to age1...   (dry run: lists paths, kinds and refusals; reads no value)",
					MoreExamples: []string{"tailvault secret export-folder shared/old/ --to age1... --out folder.tvxf --expires 24h --apply   (prints the file's SHA-256: compare it on the destination with this screen, not with a note sent along with the file)", "tailvault secret export-folder shared/old/ --to age1... --include-agent-written   (agent-written secrets are refused unless you add this)"},
					Run:          cliRun(cli.RunSecretExportFolder)},
			}},
		{Name: "transfer", Slice: "XF-1", Summary: "operator: prepare the destination of an encrypted folder transfer between two vaults",
			Example: "tailvault transfer keygen --out transfer-id.txt   (destination: prints the public key to give the source operator)",
			Run: func(e *env, _ []string) error {
				return &cli.ExitError{Code: cli.ExitUsage, Msg: "tailvault transfer needs a subcommand: keygen"}
			},
			Sub: []command{
				{Name: "keygen", Slice: "XF-1", Summary: "make a per-transfer age identity file (local only; nothing is stored in the vault) and print its public key",
					Example: "tailvault transfer keygen --out transfer-id.txt", Run: cliRun(cli.RunTransferKeygen)},
			}},
		{Name: "lease", Slice: "S16", Summary: "request, list or revoke raw leases",
			Example: "tailvault lease pg-analytics --ttl 30m   (--reveal prints the value; needs allow_reveal)", Run: cliRun(cli.RunLease),
			Sub: []command{
				{Name: "list", Slice: "S16", Summary: "list leases", Example: "tailvault lease list --json", Run: cliRun(cli.RunLeaseList)},
				{Name: "revoke", Slice: "S16", Summary: "revoke a lease", Example: "tailvault lease revoke lse_123", Run: cliRun(cli.RunLeaseRevoke)},
			}},
		{Name: "access", Slice: "C11", Summary: "ask the operator for access to secrets you were refused",
			Example: "tailvault access request shared/dns/TOKEN --reason \"update the DNS record\" --wait",
			Run: func(e *env, _ []string) error {
				return &cli.ExitError{Code: cli.ExitUsage, Msg: "tailvault access needs a subcommand: request"}
			},
			Sub: []command{
				{Name: "request", Slice: "C11", Summary: "file an access request for exact secret paths (a trailing / names a folder); prints the id and what to tell the operator",
					Example: "tailvault access request shared/dns/TOKEN --reason \"update the DNS record\" --wait",
					MoreExamples: []string{"tailvault access request shared/dns/ shared/tailscale/AUTHKEY --reason \"rotate DNS and rejoin the node\"   (folder/ = the secrets directly inside it; you never pick a tier)",
						"tailvault access request --write-folder team/builds --reason \"keep build tokens here\"   (a folder you may create, rotate and use secrets in; the operator decides)"},
					Run: cliRun(cli.RunAccessRequest)},
			}},
		{Name: "approve", Slice: "S16", Summary: "list or decide pending approvals",
			Example: "tailvault approve apr_123 --once   (list: tailvault approve; enrollment: tailvault approve --agent agt_123)", Run: cliRun(cli.RunApprove)},
		{Name: "rewrap-keyd", Slice: "S16", Summary: "operator: re-wrap the running vault's master key through keyd as this node, so the next restart unseals by itself (after a restore onto a new node and a recovery-kit unseal; needs a fresh passkey step-up)",
			Example: "tailvault rewrap-keyd --url https://vault.example.ts.net --cookie-file ~/.config/tailvault/session", Run: cliRun(cli.RunKeydRewrap)},
		{Name: "policy", Slice: "S16", Summary: "manage the policy document",
			Example: "tailvault policy diff -f policy.yaml",
			Sub: []command{
				{Name: "apply", Slice: "S16", Summary: "validate and apply a policy file", Example: "tailvault policy apply -f policy.yaml [--dry-run]", Run: cliRun(cli.RunPolicyApply)},
				{Name: "diff", Slice: "S16", Summary: "show the semantic diff against the active policy", Example: "tailvault policy diff -f policy.yaml", Run: cliRun(cli.RunPolicyDiff)},
				{Name: "cleanup", Slice: "DP-1", Summary: "operator: remove policy entries that point at no secret (dry run by default; --apply needs a passkey step-up)", Example: "tailvault policy cleanup   (dry run: lists the leftover entries and which are ticked)", MoreExamples: []string{"tailvault policy cleanup --include ghost/path --exclude old/path --apply"}, Run: cliRun(cli.RunPolicyCleanup)},
				{Name: "export", Slice: "C7", Summary: "print the active policy document (--expand inlines secret sets)", Example: "tailvault policy export [--expand] > policy.yaml", Run: cliRun(cli.RunPolicyExport)},
				{Name: "generate", Slice: "OSS-5", Summary: "print a ready-to-paste tailnet policy snippet (HuJSON) for your tags, capability prefix and ports", Example: "tailvault policy generate --vault-tag tag:vault --client-tag tag:agent-ci --cap-prefix example.com/cap [--headscale]", Run: runPolicyGenerate},
			}},
		{Name: "audit", Slice: "S16", Summary: "inspect the audit log",
			Example: "tailvault audit verify",
			Sub: []command{
				{Name: "tail", Slice: "S16", Summary: "stream audit events", Example: "tailvault audit tail -n 50 -f --json", Run: cliRun(cli.RunAuditTail)},
				{Name: "verify", Slice: "S16", Summary: "recompute the hash chain (exit 3 if broken)", Example: "tailvault audit verify", Run: cliRun(cli.RunAuditVerify)},
			}},
		{Name: "rotate", Slice: "S1", Summary: "rotate key material",
			Example: "tailvault rotate mk --db vault.db --keyd https://keyd:8443",
			Sub:     []command{{Name: "mk", Slice: "S1", Summary: "new master key: re-seal every secret, new keyd copy and recovery kit, audit transition", Example: "tailvault rotate mk --db vault.db --keyd https://keyd:8443", Run: explain(runRotateMK)}}},
		{Name: "restore", Slice: "S20", Summary: "restore the vault database from an encrypted snapshot", Example: "tailvault restore --from dir:/backups --db /var/lib/tailvault/vault.db --keyd https://keyd:8443  (or --kit-file kit.txt)", Run: explain(runRestore)},
		{Name: "backup", Slice: "S20", Summary: "take an encrypted snapshot to a target and prune old ones", Example: "tailvault backup --db vault.db --target s3://bkt/tv?endpoint=https://s3.example --keyd https://keyd:8443", Run: explain(runBackup),
			Sub: []command{{Name: "verify", Slice: "OPS-REST-1", Summary: "prove a snapshot file restores (in memory, kit read hidden; RESULT: PASS/FAIL)", Example: "tailvault backup verify tailvault-20260101T000000Z.tvbk", Run: explain(runBackupVerify)}}},
		{Name: "recovery", Slice: "S20", Summary: "check or regenerate the offline recovery kit",
			Example: "tailvault recovery verify --db vault.db --kit-file kit.txt",
			Sub: []command{
				{Name: "verify", Slice: "S20", Summary: "prove a kit opens this vault's recovery copy", Example: "tailvault recovery verify --db vault.db --kit-file kit.txt", Run: explain(runRecoveryVerify)},
				{Name: "regenerate", Slice: "S20", Summary: "issue a new recovery kit and rotate the master key (the old kit stops working for new data)", Example: "tailvault recovery regenerate --db vault.db --keyd https://keyd:8443", Run: explain(runRecoveryRegenerate)},
			}},
		{Name: "import", Slice: "S21", Summary: "import secrets from another system",
			Example: "tailvault import infisical --project p --env prod --dry-run",
			Run: func(e *env, _ []string) error {
				return &cli.ExitError{Code: cli.ExitUsage, Msg: "tailvault import needs a subcommand: file, scan, infisical, bitwarden, 1password, vault, keepass, doppler or transfer"}
			},
			Sub: []command{
				{Name: "transfer", Slice: "XF-1", Summary: "operator: import a folder of secrets from an encrypted file made by `secret export-folder` on another vault (dry run by default; --apply needs --sha256 and a passkey step-up)",
					Example:      "tailvault import transfer folder.tvxf --identity-file transfer-id.txt --strip old/   (dry run: decrypts locally, this vault plans it, prints the file's SHA-256)",
					MoreExamples: []string{"tailvault import transfer folder.tvxf --identity-file transfer-id.txt --strip old/ --apply --sha256 <digest from the source screen>   (one passkey for the whole batch; all or nothing; deletes the file and the identity file on success unless --keep-files)"},
					Run:          cliRun(cli.RunImportTransfer)},
				{Name: "file", Slice: "S27", Summary: "import secrets from a .env, JSON, YAML, compose, Kubernetes Secret or tfvars file", Example: "tailvault import file .env --prefix myapp --dry-run", Run: runImportFile},
				{Name: "scan", Slice: "S27", Summary: "find candidate secrets in a directory (values masked); --import / --rewrite act on them", Example: "tailvault import scan ./repo --min-confidence medium", Run: runImportScan},
				{Name: "infisical", Slice: "S21", Summary: "import from Infisical (machine identity, Universal Auth)", Example: "tailvault import infisical --project p --env prod --dry-run", Run: runImportInfisical},
				{Name: "bitwarden", Slice: "S28", Summary: "import from Bitwarden/Vaultwarden (JSON export, encrypted export, or live API key)", Example: "tailvault import bitwarden --file export.json --dry-run", Run: runImportBitwarden},
				{Name: "1password", Slice: "S28", Summary: "import from 1Password (.1pux export or live `op` CLI)", Example: "tailvault import 1password --file export.1pux --dry-run", Run: runImportOnePassword},
				{Name: "vault", Slice: "S28", Summary: "import from HashiCorp Vault / OpenBao KV v1 and v2", Example: "tailvault import vault --mount secret --path app --dry-run", Run: runImportVault},
				{Name: "keepass", Slice: "S28", Summary: "import from a KeePass .kdbx (KDBX 4)", Example: "tailvault import keepass --file db.kdbx --dry-run", Run: runImportKeePass},
				{Name: "doppler", Slice: "S28", Summary: "import from a Doppler project/config", Example: "tailvault import doppler --project p --config prd --dry-run", Run: runImportDoppler}}},
		{Name: "mcp", Slice: "S16b", Summary: "stdio MCP bridge that signs requests to the vault's /mcp",
			Example: "tailvault mcp --url https://tailvault.example.ts.net  (register: claude mcp add tailvault -- tailvault mcp)", Run: cliRun(cli.RunMCP)},
		{Name: "skill", Slice: "S16", Summary: "teach coding agents to use Tailvault",
			Example: "tailvault skill install",
			Sub: []command{{Name: "install", Slice: "S16", Summary: "write agent instructions or print integration templates (--framework, --list)",
				Example: "tailvault skill install --framework codex  (list: tailvault skill install --list)", Run: cliRun(cli.RunSkillInstall)}}},
		{Name: "version", Summary: "print the version", Example: "tailvault version --json", Run: runVersion},
	}
}

func main() { os.Exit(Main(os.Args[1:], os.Stdout, os.Stderr)) }

// Main runs the CLI and returns the process exit status.
func Main(args []string, stdout, stderr io.Writer) int {
	keyd.LocalVersion = Version // enables server<->keyd version skew warnings
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	e := &env{Stdout: stdout, Stderr: stderr, Stdin: os.Stdin, Ctx: ctx}
	args = hoistJSON(args, &e.JSON)

	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(e.Stdout, commands())
		if len(args) == 0 {
			return exitUsage
		}
		return exitOK
	}
	return dispatch(e, commands(), args, contract.BinaryName)
}

// hoistJSON removes every --json/-json occurrence from args (so it may appear
// anywhere before "--") and sets *dst when seen.
func hoistJSON(args []string, dst *bool) []string {
	out := make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return append(out, args[i:]...)
		}
		if a == "--json" || a == "-json" {
			*dst = true
			continue
		}
		out = append(out, a)
	}
	return out
}

func dispatch(e *env, cmds []command, args []string, path string) int {
	var cmd *command
	for i := range cmds {
		if cmds[i].Name == args[0] {
			cmd = &cmds[i]
			break
		}
	}
	if cmd == nil {
		return fail(e, exitUsage, fmt.Sprintf("unknown command %q", args[0]), path+" help")
	}
	path += " " + cmd.Name
	rest := args[1:]
	if len(cmd.Sub) > 0 && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		for _, s := range cmd.Sub {
			if s.Name == rest[0] {
				return dispatch(e, cmd.Sub, rest, path)
			}
		}
	}
	if len(rest) > 0 && (rest[0] == "-h" || rest[0] == "--help") {
		fmt.Fprintf(e.Stdout, "%s: %s\n\nExample:\n  %s\n", path, cmd.Summary, cmd.Example)
		for _, ex := range cmd.MoreExamples {
			fmt.Fprintf(e.Stdout, "  %s\n", ex)
		}
		printFlags(e.Stdout, cmd)
		if len(cmd.Sub) > 0 {
			fmt.Fprintln(e.Stdout, "\nSubcommands:")
			for _, s := range cmd.Sub {
				fmt.Fprintf(e.Stdout, "  %-10s %s\n", s.Name, s.Summary)
			}
		}
		return exitOK
	}
	run := cmd.Run
	if run == nil && cmd.Slice == "S16" && len(cmd.Sub) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "%s needs a subcommand:", path)
		for _, s := range cmd.Sub {
			fmt.Fprintf(&b, "\n  %-10s %s", s.Name, s.Summary)
		}
		return fail(e, exitUsage, b.String(), cmd.Example)
	}
	if run == nil {
		run = func(e *env, _ []string) error { return errNotImplemented{path: path, slice: cmd.Slice} }
	}
	if err := run(e, rest); err != nil {
		return report(e, err, cmd.Example)
	}
	return exitOK
}

type errNotImplemented struct{ path, slice string }

func (e errNotImplemented) Error() string {
	return fmt.Sprintf("%s is not implemented yet (slice %s)", e.path, e.slice)
}

// report prints err and maps it to an exit status: contract problems use their
// code's exit status, cli.ExitError its own, everything else is 1.
func report(e *env, err error, example string) int {
	var ni errNotImplemented
	if errors.As(err, &ni) {
		return fail(e, exitNotImplemented, err.Error(), example)
	}
	var xe *cli.ExitError
	if errors.As(err, &xe) {
		if xe.Silent {
			return xe.Code
		}
		return fail(e, xe.Code, xe.Msg, example)
	}
	p := contract.AsProblem(err)
	if e.JSON {
		_ = json.NewEncoder(e.Stdout).Encode(p)
	} else {
		fmt.Fprintf(e.Stderr, "error: %s\n", p.Error())
		if na := p.NextAction; na != nil {
			switch {
			case na.Command != "":
				fmt.Fprintf(e.Stderr, "  next: %s\n", na.Command)
			case na.Call != "":
				fmt.Fprintf(e.Stderr, "  next: %s\n", na.Call)
			}
		}
		if p.RetryAfterS > 0 {
			fmt.Fprintf(e.Stderr, "  retry after: %ds\n", p.RetryAfterS)
		}
	}
	return p.Code.ExitCode()
}

// usageErrorOutput is the --json document for usage errors and local
// failures (everything that is not a server Problem).
type usageErrorOutput struct {
	Error string `json:"error"`
	Hint  string `json:"hint"`
}

func fail(e *env, status int, msg, hint string) int {
	if e.JSON {
		_ = json.NewEncoder(e.Stdout).Encode(usageErrorOutput{Error: msg, Hint: hint})
	} else {
		fmt.Fprintf(e.Stderr, "error: %s\n  try: %s\n", msg, hint)
	}
	return status
}

func usage(w io.Writer, cmds []command) {
	fmt.Fprintf(w, "%s — Tailscale-native, broker-first secrets vault for AI agents\n\nUsage:\n  %s [--json] <command> [args]\n\nCommands:\n", contract.ProductName, contract.BinaryName)
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-10s %s\n", c.Name, c.Summary)
	}
	fmt.Fprintf(w, "\nExample:\n  tailvault whoami --json\n")
}

func runVersion(e *env, _ []string) error {
	if e.JSON {
		_ = json.NewEncoder(e.Stdout).Encode(currentVersion())
	} else {
		fmt.Fprintln(e.Stdout, humanVersion(contract.BinaryName, currentVersion()))
	}
	return nil
}

func runKeyd(e *env, args []string) error { return keyd.RunCLI(args, os.Stdin, e.Stdout, e.Stderr) }

func runKeydInit(e *env, args []string) error {
	return keyd.RunCLI(append([]string{"init"}, args...), os.Stdin, e.Stdout, e.Stderr)
}

func runKeydReseal(e *env, args []string) error {
	return keyd.RunCLI(append([]string{"reseal"}, args...), os.Stdin, e.Stdout, e.Stderr)
}

func importCLI(e *env) importer.CLI {
	return importer.CLI{Stdout: e.Stdout, Stderr: e.Stderr, Stdin: e.Stdin, JSON: e.JSON}
}

func runImportFile(e *env, args []string) error { return importCLI(e).RunFile(e.Ctx, args) }
func runImportScan(e *env, args []string) error { return importCLI(e).RunScan(e.Ctx, args) }

func runImportInfisical(e *env, args []string) error {
	return infisical.CLI{Stdout: e.Stdout, Stderr: e.Stderr, JSON: e.JSON}.Run(e.Ctx, args)
}

func runImportBitwarden(e *env, args []string) error {
	return importCLI(e).RunSource(e.Ctx, args, bitwarden.BitwardenSpec())
}
func runImportOnePassword(e *env, args []string) error {
	return importCLI(e).RunSource(e.Ctx, args, onepassword.OnePasswordSpec())
}
func runImportVault(e *env, args []string) error {
	return importCLI(e).RunSource(e.Ctx, args, hashivault.VaultSpec())
}
func runImportKeePass(e *env, args []string) error {
	return importCLI(e).RunSource(e.Ctx, args, keepass.KeePassSpec())
}
func runImportDoppler(e *env, args []string) error {
	return importCLI(e).RunSource(e.Ctx, args, doppler.DopplerSpec())
}
