package release

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The release workflow is the only path that signs and publishes binaries. These
// rules pin its shape; each is also shown to fail on a mutated copy.
const (
	releaseWorkflowPath = "../.github/workflows/release.yml"
	testWorkflowPath    = "../.github/workflows/test.yml"
	stableTagFilter     = "v[0-9]+.[0-9]+.[0-9]+"
	sealActionPrefix    = "Lascade-Co/actions/actions/seal"
	attestUses          = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
	// The exact agent-releases/<version>.yaml file format in the infrastructure repository.
	manifestFormat = "version: %s\nsha256:\n  linux-amd64: %s\n  linux-arm64: %s\n"
)

var (
	releaseAssets = []string{
		"infra-agent-linux-amd64", "infra-agent-linux-amd64.sigstore.json",
		"infra-agent-linux-arm64", "infra-agent-linux-arm64.sigstore.json",
		"infra-agent-release.yaml",
	}
	fullSHAPin = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	secretRef  = regexp.MustCompile(`\bsecrets\b`)
	// Checks that must refuse before anything is built or signed.
	preflightChecks = []string{
		`[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail`,
		`[[ "$GITHUB_REPOSITORY" == Lascade-Co/infra-agent ]] || fail`,
		`[[ "$RUNNER_ENVIRONMENT" == github-hosted ]] || fail`,
		`[[ "$(git cat-file -t "$GITHUB_SHA")" == commit && "$GITHUB_SHA" == "$commit" ]] ||`,
		`jq -e '.created == true and .deleted == false and .forced == false' "$GITHUB_EVENT_PATH"`,
		`[[ "$GITHUB_WORKFLOW_REF" == "$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/tags/$tag" ]] ||`,
		`[[ "$GITHUB_WORKFLOW_SHA" == "$commit" ]] || fail`,
		`[[ "$(git rev-parse --verify "refs/tags/$tag^{commit}")" == "$commit" ]] || fail`,
		`git merge-base --is-ancestor "$commit" "refs/remotes/origin/$DEFAULT_BRANCH" ||`,
		`[[ -z "$existing" ]] || fail`,
	}
	// The infrastructure verifier (infra-actions src/monitoring/release.ts) runs gh with
	// exactly these flags and only this environment.
	verifyFlags = []string{
		`env -i PATH="$PATH" HOME="$HOME" GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 \`,
		`gh attestation verify "$stage/$name" --bundle "$bundle" --repo "$GITHUB_REPOSITORY"`,
		`--cert-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/tags/$tag"`,
		`--source-ref "refs/tags/$tag" --source-digest "$commit" --signer-digest "$commit"`,
		`--predicate-type https://slsa.dev/provenance/v1`,
		`--cert-oidc-issuer https://token.actions.githubusercontent.com`,
		`--deny-self-hosted-runners --digest-alg sha256`,
	}
)

func stepWithRun(steps []workflowStep, text string) int {
	return slices.IndexFunc(steps, func(s workflowStep) bool { return strings.Contains(s.Run, text) })
}

type workflowFile struct {
	Name        string                 `yaml:"name"`
	On          map[string]any         `yaml:"on"`
	Permissions map[string]string      `yaml:"permissions"`
	Concurrency map[string]any         `yaml:"concurrency"`
	Defaults    workflowDefaults       `yaml:"defaults"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowDefaults struct {
	Run struct {
		Shell string `yaml:"shell"`
	} `yaml:"run"`
}

// Unknown keys such as a step-level shell or continue-on-error fail strict decoding.
type workflowJob struct {
	RunsOn         string            `yaml:"runs-on"`
	TimeoutMinutes int               `yaml:"timeout-minutes"`
	Environment    string            `yaml:"environment"`
	Permissions    map[string]string `yaml:"permissions"`
	Env            map[string]string `yaml:"env"`
	Steps          []workflowStep    `yaml:"steps"`
}

type workflowStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

func decodeWorkflow(data []byte, strict bool) (workflowFile, error) {
	var wf workflowFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(strict)
	if err := decoder.Decode(&wf); err != nil {
		return wf, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return wf, fmt.Errorf("want exactly one YAML document, got %v", err)
	}
	return wf, nil
}

func loadReleaseWorkflow(t *testing.T) workflowFile {
	t.Helper()
	data, err := os.ReadFile(releaseWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := decodeWorkflow(data, true)
	if err != nil {
		t.Fatalf("release workflow: %v", err)
	}
	return wf
}

// testPins returns the uses value of every action in test.yml by action name.
func testPins(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(testWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := decodeWorkflow(data, false)
	if err != nil {
		t.Fatalf("test workflow: %v", err)
	}
	pins := map[string]string{}
	for _, job := range wf.Jobs {
		for _, step := range job.Steps {
			if name, _, ok := strings.Cut(step.Uses, "@"); ok {
				pins[name] = step.Uses
			}
		}
	}
	for _, name := range []string{"actions/checkout", "actions/setup-go"} {
		if !fullSHAPin.MatchString(pins[name]) {
			t.Fatalf("test.yml has no full-SHA pin for %s: %q", name, pins[name])
		}
	}
	return pins
}

func releaseWorkflowViolations(wf workflowFile, pins map[string]string) []string {
	var bad []string
	report := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }

	// Triggers: only a pushed stable tag. No pull requests, inputs, schedules or branches.
	if len(wf.On) != 1 || wf.On["push"] == nil {
		report("trigger: want only push, got %v", slices.Sorted(maps.Keys(wf.On)))
	} else if push, ok := wf.On["push"].(map[string]any); !ok || len(push) != 1 ||
		!slices.Equal(stringList(push["tags"]), []string{stableTagFilter}) {
		report("trigger: want push.tags [%s] only, got %v", stableTagFilter, wf.On["push"])
	}

	if !maps.Equal(wf.Permissions, map[string]string{"contents": "read"}) {
		report("permissions: top level must be contents: read only, got %v", wf.Permissions)
	}
	if wf.Defaults.Run.Shell != "bash" {
		report("shell: default must be exactly bash (CI logs are public and unsealed), got %q", wf.Defaults.Run.Shell)
	}
	if len(wf.Jobs) != 1 {
		report("jobs: want exactly the release job, got %v", slices.Sorted(maps.Keys(wf.Jobs)))
	}
	job, ok := wf.Jobs["release"]
	if !ok {
		return append(bad, "jobs: missing release job")
	}
	if job.RunsOn != "ubuntu-latest" {
		report("runner: want GitHub-hosted ubuntu-latest, got %q", job.RunsOn)
	}
	if job.Environment != "release" {
		report("environment: want protected release environment, got %q", job.Environment)
	}
	if want := map[string]string{"contents": "write", "id-token": "write", "attestations": "write"}; !maps.Equal(job.Permissions, want) {
		report("permissions: release job must have exactly %v, got %v", want, job.Permissions)
	}

	steps := job.Steps
	if len(steps) == 0 {
		return append(bad, "steps: release job has no steps")
	}
	for i, step := range steps {
		if strings.HasPrefix(step.Uses, sealActionPrefix) {
			report("step %d (%s): the seal actions are not used; CI logs are public", i+1, step.Name)
		}
	}

	allowed := map[string]bool{
		pins["actions/checkout"]: true, pins["actions/setup-go"]: true, attestUses: true,
	}
	var attested []string
	var runs []string
	for i, step := range steps {
		where := fmt.Sprintf("step %d (%s)", i+1, step.Name)
		if (step.Uses == "") == (step.Run == "") {
			report("%s: want exactly one of uses or run", where)
		}
		if step.Uses != "" && (!allowed[step.Uses] || !fullSHAPin.MatchString(step.Uses)) {
			report("%s: action %q is not an approved full-SHA pin", where, step.Uses)
		}
		if strings.Contains(step.Run, "${{") {
			report("%s: run must read values from env, not expand expressions", where)
		}
		for key, value := range step.Env {
			if strings.Contains(value, "github.token") && (key != "GH_TOKEN" || value != "${{ github.token }}") {
				report("%s: the job token may only be passed as GH_TOKEN", where)
			}
		}
		for key, value := range step.With {
			if strings.Contains(value, "token") || strings.Contains(key, "token") {
				report("%s: action inputs must not carry tokens", where)
			}
		}
		runs = append(runs, step.Run)

		switch name, _, _ := strings.Cut(step.Uses, "@"); name {
		case "actions/checkout":
			if want := map[string]string{"persist-credentials": "false", "fetch-depth": "0"}; !maps.Equal(step.With, want) {
				report("%s: checkout must be %v, got %v", where, want, step.With)
			}
		case "actions/setup-go":
			if want := map[string]string{"go-version-file": "go.mod", "cache": "false"}; !maps.Equal(step.With, want) {
				report("%s: setup-go must be %v, got %v", where, want, step.With)
			}
		case "actions/attest":
			subject := step.With["subject-path"]
			want := map[string]string{"subject-path": subject, "push-to-registry": "false", "create-storage-record": "false"}
			if !maps.Equal(step.With, want) {
				report("%s: attest must sign one path with no registry push or storage record, got %v", where, step.With)
			}
			attested = append(attested, subject)
		}
	}
	if want := []string{
		"${{ runner.temp }}/release-assets/infra-agent-linux-amd64",
		"${{ runner.temp }}/release-assets/infra-agent-linux-arm64",
	}; !slices.Equal(attested, want) {
		report("attest: want one attestation per binary %v, got %v", want, attested)
	}
	for k, v := range job.Env {
		if strings.Contains(v, "${{") {
			report("env: job env %s must not expand expressions", k)
		}
	}

	// No step is conditional: every check runs and fails the job.
	for i, step := range steps {
		if step.If != "" {
			report("step %d (%s): no step may have if:", i+1, step.Name)
		}
	}

	preflight, build := stepWithRun(steps, "git merge-base --is-ancestor"), stepWithRun(steps, "make build-linux")
	attest := slices.IndexFunc(steps, func(s workflowStep) bool { return strings.HasPrefix(s.Uses, "actions/attest@") })
	verify, create := stepWithRun(steps, "gh attestation verify"), stepWithRun(steps, "gh release create")
	if preflight < 0 || build < 0 || preflight > build {
		report("order: the tag and release checks must run before the build")
	} else {
		for _, want := range preflightChecks {
			if !strings.Contains(steps[preflight].Run, want) {
				report("preflight: missing %q", want)
			}
		}
	}
	if verify < 0 || create < 0 || attest < 0 || verify < attest || verify > create {
		report("order: bundles must be verified after attesting and before creating the release")
	} else {
		for _, want := range verifyFlags {
			if !strings.Contains(steps[verify].Run, want) {
				report("verify: missing %q", want)
			}
		}
		if _, ok := steps[verify].Env["GH_TOKEN"]; ok {
			report("verify: must run without the job token, like the infrastructure verifier")
		}
	}

	script := strings.Join(runs, "\n")
	for _, want := range []string{
		`VERSION="${GITHUB_REF_NAME#v}" make build-linux`,
		"(( size >= 64 && size <= 134217728 ))",
		"gh release create",
		"--draft --verify-tag --latest=false",
		"-F draft=false -f make_latest=false",
		".immutable == true",
		"assets=(" + strings.Join(releaseAssets, " ") + ")",
		"printf '" + strings.ReplaceAll(manifestFormat, "\n", `\n`) + "'",
	} {
		if !strings.Contains(script, want) {
			report("script: missing %q", want)
		}
	}
	if n := strings.Count(script, "gh release create"); n != 1 {
		report("script: want one release creation, got %d", n)
	}
	for _, banned := range []string{"--clobber", "--generate-notes", "--prerelease", "gh release delete", "gh release upload", "git push", "git tag"} {
		if strings.Contains(script, banned) {
			report("script: must not use %q", banned)
		}
	}
	return bad
}

func stringList(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

func TestReleaseWorkflowPolicy(t *testing.T) {
	data, err := os.ReadFile(releaseWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	if secretRef.Match(data) {
		t.Error("release workflow must not reference secrets; it uses only the job token")
	}
	if bad := releaseWorkflowViolations(loadReleaseWorkflow(t), testPins(t)); len(bad) > 0 {
		t.Errorf("release workflow violations:\n%s", strings.Join(bad, "\n"))
	}
}

func TestReleaseWorkflowPolicyRejects(t *testing.T) {
	pins := testPins(t)
	stepWith := func(wf *workflowFile, action string) *workflowStep {
		steps := wf.Jobs["release"].Steps
		for i := range steps {
			if strings.HasPrefix(steps[i].Uses, action+"@") {
				return &steps[i]
			}
		}
		t.Fatalf("no %s step", action)
		return nil
	}
	lastRun := func(wf *workflowFile) *workflowStep {
		steps := wf.Jobs["release"].Steps
		return &steps[len(steps)-1]
	}
	setJob := func(wf *workflowFile, edit func(*workflowJob)) {
		job := wf.Jobs["release"]
		edit(&job)
		wf.Jobs["release"] = job
	}
	runStep := func(wf *workflowFile, text string) *workflowStep {
		steps := wf.Jobs["release"].Steps
		i := stepWithRun(steps, text)
		if i < 0 {
			t.Fatalf("no step runs %q", text)
		}
		return &steps[i]
	}
	drop := func(wf *workflowFile, step, text string) {
		s := runStep(wf, step)
		if !strings.Contains(s.Run, text) {
			t.Fatalf("step running %q does not contain %q", step, text)
		}
		s.Run = strings.Replace(s.Run, text, "", 1)
	}
	const preflightStep, verifyStep = "git merge-base --is-ancestor", "gh attestation verify"
	for _, tc := range []struct {
		name   string
		mutate func(*workflowFile)
		want   string
	}{
		{"pull request trigger", func(wf *workflowFile) { wf.On["pull_request"] = nil }, "trigger:"},
		{"manual inputs", func(wf *workflowFile) { wf.On["workflow_dispatch"] = map[string]any{} }, "trigger:"},
		{"any tag", func(wf *workflowFile) { wf.On["push"] = map[string]any{"tags": []any{"v*"}} }, "trigger:"},
		{"branch push", func(wf *workflowFile) {
			wf.On["push"] = map[string]any{"tags": []any{stableTagFilter}, "branches": []any{"main"}}
		}, "trigger:"},
		{"write by default", func(wf *workflowFile) { wf.Permissions["contents"] = "write" }, "permissions: top level"},
		{"extra job permission", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) { j.Permissions = maps.Clone(j.Permissions); j.Permissions["packages"] = "write" })
		}, "permissions: release job"},
		{"no environment", func(wf *workflowFile) { setJob(wf, func(j *workflowJob) { j.Environment = "" }) }, "environment:"},
		{"self-hosted", func(wf *workflowFile) { setJob(wf, func(j *workflowJob) { j.RunsOn = "self-hosted" }) }, "runner:"},
		{"sealed shell", func(wf *workflowFile) { wf.Defaults.Run.Shell = "seal-bash-e {0}" }, "shell:"},
		{"other shell", func(wf *workflowFile) { wf.Defaults.Run.Shell = "bash -e {0}" }, "shell:"},
		{"seal step added", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) {
				seal := workflowStep{Name: "Seal job output", Uses: sealActionPrefix + "@" + strings.Repeat("c", 40)}
				j.Steps = append([]workflowStep{seal}, j.Steps...)
			})
		}, "seal actions are not used"},
		{"seal upload added", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) {
				upload := workflowStep{Name: "Upload", Uses: sealActionPrefix + "-upload@" + strings.Repeat("c", 40)}
				j.Steps = append(j.Steps, upload)
			})
		}, "seal actions are not used"},
		{"final step conditional", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) { j.Steps[len(j.Steps)-1].If = "always()" })
		}, "no step may have if:"},
		{"moving attest tag", func(wf *workflowFile) { stepWith(wf, "actions/attest").Uses = "actions/attest@v4" }, "approved full-SHA pin"},
		{"checkout pin differs from test.yml", func(wf *workflowFile) {
			stepWith(wf, "actions/checkout").Uses = "actions/checkout@" + strings.Repeat("a", 40)
		}, "approved full-SHA pin"},
		{"unapproved action", func(wf *workflowFile) {
			stepWith(wf, "actions/attest").Uses = "softprops/action-gh-release@" + strings.Repeat("b", 40)
		}, "approved full-SHA pin"},
		{"persisted credentials", func(wf *workflowFile) {
			stepWith(wf, "actions/checkout").With["persist-credentials"] = "true"
		}, "checkout must be"},
		{"go cache", func(wf *workflowFile) { stepWith(wf, "actions/setup-go").With["cache"] = "true" }, "setup-go must be"},
		{"storage record", func(wf *workflowFile) {
			stepWith(wf, "actions/attest").With["create-storage-record"] = "true"
		}, "attest must sign"},
		{"one attestation for both", func(wf *workflowFile) {
			stepWith(wf, "actions/attest").With["subject-path"] = "${{ runner.temp }}/release-assets/*"
		}, "one attestation per binary"},
		{"token in action input", func(wf *workflowFile) {
			stepWith(wf, "actions/attest").With["github-token"] = "${{ github.token }}"
		}, "must not carry tokens"},
		{"token under another name", func(wf *workflowFile) {
			lastRun(wf).Env = map[string]string{"TOKEN": "${{ github.token }}"}
		}, "only be passed as GH_TOKEN"},
		{"expression in script", func(wf *workflowFile) {
			lastRun(wf).Run += "\necho ${{ github.ref_name }}"
		}, "must read values from env"},
		{"overwrite assets", func(wf *workflowFile) { lastRun(wf).Run += "\ngh release upload --clobber" }, "--clobber"},
		{"published directly", func(wf *workflowFile) {
			step := lastRun(wf)
			step.Run = strings.Replace(step.Run, "--draft --verify-tag --latest=false", "--verify-tag", 1)
		}, "--draft --verify-tag --latest=false"},
		{"latest on publish", func(wf *workflowFile) {
			step := lastRun(wf)
			step.Run = strings.Replace(step.Run, " -f make_latest=false", "", 1)
		}, "make_latest=false"},
		{"missing bundle asset", func(wf *workflowFile) {
			step := lastRun(wf)
			step.Run = strings.Replace(step.Run, " infra-agent-linux-arm64.sigstore.json", "", 1)
		}, "assets=("},
		{"conditional check", func(wf *workflowFile) { runStep(wf, preflightStep).If = "github.event.forced == false" }, "no step may have if:"},
		{"conditional attest", func(wf *workflowFile) { stepWith(wf, "actions/attest").If = "success()" }, "no step may have if:"},
		{"forced tag accepted", func(wf *workflowFile) { drop(wf, preflightStep, " and .forced == false") }, "preflight: missing"},
		{"workflow commit unchecked", func(wf *workflowFile) {
			drop(wf, preflightStep, `[[ "$GITHUB_WORKFLOW_SHA" == "$commit" ]] || fail`)
		}, "preflight: missing"},
		{"tag commit unchecked", func(wf *workflowFile) {
			drop(wf, preflightStep, `[[ "$(git rev-parse --verify "refs/tags/$tag^{commit}")" == "$commit" ]] || fail`)
		}, "preflight: missing"},
		{"existing release allowed", func(wf *workflowFile) {
			drop(wf, preflightStep, `[[ -z "$existing" ]] || fail`)
		}, "preflight: missing"},
		{"self-hosted runner allowed", func(wf *workflowFile) {
			drop(wf, preflightStep, `[[ "$RUNNER_ENVIRONMENT" == github-hosted ]] || fail`)
		}, "preflight: missing"},
		{"checks after build", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) {
				i, b := stepWithRun(j.Steps, preflightStep), stepWithRun(j.Steps, "make build-linux")
				j.Steps[i], j.Steps[b] = j.Steps[b], j.Steps[i]
			})
		}, "must run before the build"},
		{"verify with token", func(wf *workflowFile) {
			runStep(wf, verifyStep).Env["GH_TOKEN"] = "${{ github.token }}"
		}, "without the job token"},
		{"verify inherits environment", func(wf *workflowFile) {
			drop(wf, verifyStep, `env -i PATH="$PATH" HOME="$HOME" GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 \`)
		}, "verify: missing"},
		{"verify without signer digest", func(wf *workflowFile) {
			drop(wf, verifyStep, ` --signer-digest "$commit"`)
		}, "verify: missing"},
		{"verify accepts self-hosted", func(wf *workflowFile) {
			drop(wf, verifyStep, "--deny-self-hosted-runners ")
		}, "verify: missing"},
		{"verify any predicate", func(wf *workflowFile) {
			drop(wf, verifyStep, "--predicate-type https://slsa.dev/provenance/v1")
		}, "verify: missing"},
		{"verify after release", func(wf *workflowFile) {
			setJob(wf, func(j *workflowJob) {
				v, c := stepWithRun(j.Steps, verifyStep), stepWithRun(j.Steps, "gh release create")
				j.Steps[v], j.Steps[c] = j.Steps[c], j.Steps[v]
			})
		}, "before creating the release"},
		{"no downloader size bound", func(wf *workflowFile) {
			s := runStep(wf, "134217728")
			s.Run = strings.Replace(s.Run, "134217728", "1073741824", 1)
		}, "134217728"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf := loadReleaseWorkflow(t)
			tc.mutate(&wf)
			bad := releaseWorkflowViolations(wf, pins)
			if !slices.ContainsFunc(bad, func(v string) bool { return strings.Contains(v, tc.want) }) {
				t.Errorf("want a violation containing %q, got %q", tc.want, bad)
			}
		})
	}
}

func TestReleaseWorkflowRejectsUnknownStepKeys(t *testing.T) {
	data, err := os.ReadFile(releaseWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"shell: bash", "continue-on-error: true", "working-directory: /tmp"} {
		mutated := strings.Replace(string(data), "      - name: Build Linux binaries\n",
			"      - name: Build Linux binaries\n        "+key+"\n", 1)
		if mutated == string(data) {
			t.Fatal("build step not found")
		}
		if _, err := decodeWorkflow([]byte(mutated), true); err == nil {
			t.Errorf("strict decoding accepted a step with %q", key)
		}
	}
}

// The workflow embeds the program that calls Manifest; run it exactly as CI does.
func TestReleaseWorkflowManifestProgram(t *testing.T) {
	var programs []string
	for _, step := range loadReleaseWorkflow(t).Jobs["release"].Steps {
		if program, ok := step.Env["MANIFEST_PROGRAM"]; ok {
			programs = append(programs, program)
		}
	}
	if len(programs) != 1 {
		t.Fatalf("want one MANIFEST_PROGRAM, got %d", len(programs))
	}
	source := t.TempDir() + "/main.go"
	if err := os.WriteFile(source, []byte(programs[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	files := writeArtifacts(t)
	run := func(version string) (string, error) {
		cmd := exec.Command(goTool, "run", "-mod=readonly", source, version, files["linux-amd64"], files["linux-arm64"])
		cmd.Dir = ".." // module root, as in the workflow checkout
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, stderr.String())
		}
		return stdout.String(), err
	}

	got, err := run("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(arch string) string {
		contents, err := os.ReadFile(files[arch])
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(contents))
	}
	if want := fmt.Sprintf(manifestFormat, "1.2.3", digest("linux-amd64"), digest("linux-arm64")); got != want {
		t.Errorf("manifest output:\n%s\nwant:\n%s", got, want)
	}

	for _, version := range []string{"v1.2.3", "latest", "1.2.3-rc.1"} {
		if out, err := run(version); err == nil || out != "" {
			t.Errorf("version %q: want failure and no manifest, got %q, %v", version, out, err)
		}
	}
}

// test.yml runs the same unsealed policy: plain bash and no seal actions.
func TestTestWorkflowIsUnsealed(t *testing.T) {
	data, err := os.ReadFile(testWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := decodeWorkflow(data, true)
	if err != nil {
		t.Fatalf("test workflow: %v", err)
	}
	if wf.Defaults.Run.Shell != "bash" {
		t.Errorf("test.yml default shell must be exactly bash, got %q", wf.Defaults.Run.Shell)
	}
	for name, job := range wf.Jobs {
		for i, step := range job.Steps {
			if strings.HasPrefix(step.Uses, sealActionPrefix) {
				t.Errorf("%s step %d: the seal actions are not used", name, i+1)
			}
			if step.If != "" {
				t.Errorf("%s step %d: no step may have if:", name, i+1)
			}
		}
	}
}
