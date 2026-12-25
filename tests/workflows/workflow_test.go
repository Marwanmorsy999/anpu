package workflows

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type releaseTrainWorkflow struct {
	Name string `yaml:"name"`
	On   struct {
		Schedule []struct {
			Cron string `yaml:"cron"`
		} `yaml:"schedule"`
		WorkflowDispatch struct {
			Inputs map[string]struct {
				Required bool   `yaml:"required"`
				Default  string `yaml:"default"`
			} `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
	} `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress bool   `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func repoPath(parts ...string) string {
	all := append([]string{"..", ".."}, parts...)
	return filepath.Join(all...)
}

func TestReleaseTrainWorkflowShape(t *testing.T) {
	data, err := os.ReadFile(repoPath(".github", "workflows", "release-train.yml"))
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	var wf releaseTrainWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow YAML: %v", err)
	}

	if wf.Name != "Release train" {
		t.Fatalf("workflow name = %q, want Release train", wf.Name)
	}
	if len(wf.On.Schedule) != 1 || wf.On.Schedule[0].Cron != "0 9 1 * *" {
		t.Fatalf("schedule = %#v, want monthly 0 9 1 * *", wf.On.Schedule)
	}

	version, ok := wf.On.WorkflowDispatch.Inputs["version"]
	if !ok || version.Required || version.Default != "" {
		t.Fatalf("version input = %#v (present=%v), want optional default empty", version, ok)
	}
	reviewer, ok := wf.On.WorkflowDispatch.Inputs["reviewer"]
	if !ok {
		t.Fatal("workflow_dispatch reviewer input is missing")
	}
	if reviewer.Required || reviewer.Default != "" {
		t.Fatalf("reviewer input = %#v, want optional default empty", reviewer)
	}

	wantPerms := map[string]string{"contents": "read", "issues": "write"}
	if len(wf.Permissions) != len(wantPerms) {
		t.Fatalf("top-level permissions = %#v, want exactly %#v", wf.Permissions, wantPerms)
	}
	for k, v := range wantPerms {
		if wf.Permissions[k] != v {
			t.Fatalf("permission %s = %q, want %q", k, wf.Permissions[k], v)
		}
	}

	if wf.Concurrency.Group != "release-train" {
		t.Fatalf("concurrency group = %q, want release-train", wf.Concurrency.Group)
	}
	if wf.Concurrency.CancelInProgress {
		t.Fatal("concurrency must set cancel-in-progress: false so runs serialize")
	}

	train, ok := wf.Jobs["train"]
	if !ok {
		t.Fatal("train job is missing")
	}
	if len(wf.Jobs) != 1 {
		t.Fatalf("jobs = %d, want only train", len(wf.Jobs))
	}
	if len(train.Permissions) != 0 {
		t.Fatalf("train job overrides permissions: %#v", train.Permissions)
	}

	pinnedAction := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$`)
	foundScript := false
	for _, step := range train.Steps {
		if step.Uses != "" && !pinnedAction.MatchString(step.Uses) {
			t.Fatalf("action %q is not pinned to a full commit SHA", step.Uses)
		}
		if strings.Contains(step.Run, "bash scripts/release-train.sh") {
			foundScript = true
			wantEnv := map[string]string{
				"GH_TOKEN":         "${{ secrets.GITHUB_TOKEN }}",
				"GH_REPO":          "${{ github.repository }}",
				"RELEASE_OWNER":    "${{ github.repository_owner }}",
				"REF_NAME":         "${{ github.ref_name }}",
				"DEFAULT_BRANCH":   "${{ github.event.repository.default_branch }}",
				"VERSION_OVERRIDE": "${{ inputs.version }}",
				"REVIEWER_INPUT":   "${{ inputs.reviewer }}",
			}
			for key, want := range wantEnv {
				if got := step.Env[key]; got != want {
					t.Errorf("step env %s = %q, want %q", key, got, want)
				}
			}
		}
	}
	if !foundScript {
		t.Fatal("train job does not call bash scripts/release-train.sh")
	}
	if strings.Contains(string(data), "write-all") || strings.Contains(string(data), "contents: write") {
		t.Fatal("workflow must keep least-privilege permissions")
	}
}

func TestReleaseRunbookDocumentsMandatoryReviewerFlow(t *testing.T) {
	data, err := os.ReadFile(repoPath("docs", "releases.md"))
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	doc := strings.Join(strings.Fields(string(data)), " ")
	required := []string{
		"before implementation PRs begin",
		"did not implement the reviewed changes",
		"No self-approval",
		"UNASSIGNED — release blocked until assigned",
		"gh workflow run release-train.yml --ref main -f reviewer=",
		"default branch",
		"Workflow concurrency serializes executions",
		"creates the replacement issue first",
		"previous issue stays open",
		"with or without reviewer input",
		"verifies both reviewer fields",
		"both exact `UNASSIGNED` placeholders",
		"fails closed with no issue changes",
		"candidate SHA",
		"exact source SHA",
	}
	for _, phrase := range required {
		if !strings.Contains(doc, phrase) {
			t.Errorf("docs/releases.md missing required guidance: %q", phrase)
		}
	}
}

func TestReleaseTrainHelperExistsAndUsesSafeValidation(t *testing.T) {
	data, err := os.ReadFile(repoPath("scripts", "release-train.sh"))
	if err != nil {
		t.Fatalf("read helper: %v", err)
	}
	script := string(data)
	for _, phrase := range []string{
		"repos/$GH_REPO/assignees/$REVIEWER",
		"UNASSIGNED — release blocked until assigned",
		"no issue or assignee changes were made",
		"must run from the default branch",
		"requires non-empty REF_NAME and DEFAULT_BRANCH",
		"validate_unassigned_reviewer_body",
		"validate_assigned_reviewer_body",
		"multiple assignees",
		"Refusing to replace or add another reviewer",
		"gh issue edit \"$EXISTING_NUMBER\" --add-assignee",
		"normalize_reviewer_body",
		"previous open release-train issues were not closed",
		"failed verification",
		"ACCEPT",
		"REQUEST CHANGES",
	} {
		if !strings.Contains(script, phrase) {
			t.Errorf("scripts/release-train.sh missing expected safety text: %q", phrase)
		}
	}
}
