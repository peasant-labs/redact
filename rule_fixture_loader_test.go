package redact

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const rulesFixturePath = "testdata/rules.yaml"

//go:embed testdata/rules.yaml
var ruleFixtureData []byte

type ruleFixtureCase struct {
	Name       string `yaml:"name"`
	Input      string `yaml:"input"`
	ShouldFlag bool   `yaml:"shouldFlag"`
}

type ruleFixtureFamily struct {
	RuleID string            `yaml:"ruleId"`
	Cases  []ruleFixtureCase `yaml:"cases"`
}

type residueFixture struct {
	Name   string `yaml:"name"`
	RuleID string `yaml:"ruleId"`
	Input  string `yaml:"input"`
}

type awsFilterFixture struct {
	Name       string `yaml:"name"`
	Input      string `yaml:"input"`
	WantDetect bool   `yaml:"wantDetect"`
}

type extractBase64Fixture struct {
	Name    string `yaml:"name"`
	Matched string `yaml:"matched"`
	Want    string `yaml:"want"`
}

type homePathFixture struct {
	Name    string `yaml:"name"`
	Input   string `yaml:"input"`
	Offset  int    `yaml:"offset"`
	Matched string `yaml:"matched"`
	Want    bool   `yaml:"want"`
}

type ruleFixtures struct {
	Rules          []ruleFixtureFamily    `yaml:"rules"`
	Residues       []residueFixture       `yaml:"residues"`
	AWSFilters     []awsFilterFixture     `yaml:"awsFilters"`
	ExtractBase64  []extractBase64Fixture `yaml:"extractBase64"`
	HomePaths      []homePathFixture      `yaml:"homePaths"`
	CoveredRuleIDs []string               `yaml:"coveredRuleIds"`
}

var expectedRuleFamilyCounts = map[string]int{
	"artifactory_api_token": 17, "artifactory_password": 13, "azure_storage_key": 5,
	"discord_bot_token": 12, "gitlab_pat": 15, "gitlab_runner_registration": 6,
	"gitlab_cicd": 7, "gitlab_incoming_mail": 6, "gitlab_trigger": 5,
	"gitlab_agent": 5, "gitlab_oauth_secret": 5, "mailchimp_api_key": 7,
	"npm_auth_token": 10, "pypi_api_token": 5, "pypi_test_token": 4,
	"square_oauth_secret": 6, "telegram_bot_token": 9, "access_code": 7,
	"key_name_secret": 13, "url_query_secret": 6, "cookie_header": 9,
	"github_fine_grained_pat": 4, "npm_token": 3, "huggingface_token": 3,
	"vercel_token": 7, "supabase_token": 4, "authorization_token": 6,
	"curl_user_password": 8, "jwk_private_member": 6,
	"google_api_key": 4, "openai_project_key": 9,
	"github_pat": 6, "aws_access_key": 6, "slack_token": 5,
	"slack_webhook_url": 6, "stripe_key": 6, "private_key_block": 6,
	"email": 3, "phone_us": 4, "ssn": 4, "credit_card": 5, "ip_address": 5,
	"claude_project_slug": 8, "docker_image_ref": 9,
}

var expectedResidueNames = []string{
	"artifactory_api_token", "artifactory_password", "azure_storage_key",
	"discord_bot_token", "gitlab_pat", "gitlab_runner_registration",
	"gitlab_cicd", "gitlab_incoming_mail", "gitlab_trigger",
	"gitlab_agent", "gitlab_oauth_secret", "mailchimp_api_key",
	"npm_auth_token", "pypi_token", "pypi_test_token",
	"square_oauth_secret", "telegram_bot_token", "github_fine_grained_pat",
	"npm_token", "huggingface_token", "vercel_token", "supabase_token",
	"google_api_key", "supabase_secret_key", "openai_service_account_key",
	"openai_admin_key",
}

var expectedAWSFilterNames = []string{
	"file_path_no_context", "real_key_with_context", "akia_nearby",
	"sequential_string", "bare_base64", "key_at_end",
	"keyword_inside_window", "keyword_outside_window",
}

var expectedExtractBase64Names = []string{
	"trailing_space", "trailing_newline", "trailing_colon",
	"base64_padding", "end_of_string", "empty",
}

var expectedHomePathNames = []string{
	"dual_path_keeps_alice", "spaced_username_rejects_prefix",
}

func mustLoadRuleFixtures(t *testing.T) ruleFixtures {
	t.Helper()
	var fixtures ruleFixtures
	decoder := yaml.NewDecoder(bytes.NewReader(ruleFixtureData))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixtures); err != nil {
		t.Fatalf("parse %s: %v; fix the YAML syntax", rulesFixturePath, err)
	}
	if err := validateRuleFixtures(fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func validateRuleFixtures(fixtures ruleFixtures) error {
	if len(fixtures.Rules) != len(expectedRuleFamilyCounts) {
		return fmt.Errorf("%s loaded %d rule families, want %d; restore the missing or extra family", rulesFixturePath, len(fixtures.Rules), len(expectedRuleFamilyCounts))
	}
	if err := requireFixtureNames(rulesFixturePath, "residues", expectedResidueNames, fixtureNames(fixtures.Residues, func(row residueFixture) string { return row.Name })); err != nil {
		return err
	}
	if err := requireFixtureNames(rulesFixturePath, "awsFilters", expectedAWSFilterNames, fixtureNames(fixtures.AWSFilters, func(row awsFilterFixture) string { return row.Name })); err != nil {
		return err
	}
	if err := requireFixtureNames(rulesFixturePath, "extractBase64", expectedExtractBase64Names, fixtureNames(fixtures.ExtractBase64, func(row extractBase64Fixture) string { return row.Name })); err != nil {
		return err
	}
	if err := requireFixtureNames(rulesFixturePath, "homePaths", expectedHomePathNames, fixtureNames(fixtures.HomePaths, func(row homePathFixture) string { return row.Name })); err != nil {
		return err
	}
	expectedCovered := make([]string, 0, len(Rules)-len(projectRules))
	projectSet := make(map[string]struct{}, len(projectRules))
	for _, rule := range projectRules {
		projectSet[rule.ID] = struct{}{}
	}
	for _, rule := range Rules {
		if _, isProject := projectSet[rule.ID]; !isProject {
			expectedCovered = append(expectedCovered, rule.ID)
		}
	}
	if err := requireFixtureNames(rulesFixturePath, "coveredRuleIds", expectedCovered, fixtures.CoveredRuleIDs); err != nil {
		return err
	}
	seen := map[string]struct{}{}
	identity := func(id string) error {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("testdata/rules.yaml contains an empty fixture identity; give every row a stable descriptive name")
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("testdata/rules.yaml contains duplicate fixture identity %q; rename one row", id)
		}
		seen[id] = struct{}{}
		return nil
	}
	for _, family := range fixtures.Rules {
		want, ok := expectedRuleFamilyCounts[family.RuleID]
		if !ok || len(family.Cases) != want {
			return fmt.Errorf("testdata/rules.yaml rule family %q has %d rows, want %d; restore the family membership", family.RuleID, len(family.Cases), want)
		}
		if err := identity("rule/" + family.RuleID); err != nil {
			return err
		}
		for _, fixture := range family.Cases {
			if fixture.Input == "" {
				return fmt.Errorf("testdata/rules.yaml rule %q case %q has empty input; add the production detector input", family.RuleID, fixture.Name)
			}
			if err := identity("rule/" + family.RuleID + "/" + fixture.Name); err != nil {
				return err
			}
		}
	}
	for _, fixture := range fixtures.Residues {
		if fixture.RuleID == "" || fixture.Input == "" {
			return fmt.Errorf("testdata/rules.yaml residue %q is incomplete; ruleId and input are required", fixture.Name)
		}
		if err := identity("residue/" + fixture.Name); err != nil {
			return err
		}
	}
	for _, fixture := range fixtures.AWSFilters {
		if fixture.Input == "" {
			return fmt.Errorf("testdata/rules.yaml AWS filter %q has empty input", fixture.Name)
		}
		if err := identity("aws/" + fixture.Name); err != nil {
			return err
		}
	}
	for _, fixture := range fixtures.ExtractBase64 {
		if err := identity("base64/" + fixture.Name); err != nil {
			return err
		}
	}
	for _, fixture := range fixtures.HomePaths {
		if fixture.Offset < 0 || fixture.Offset+len(fixture.Matched) > len(fixture.Input) || fixture.Input[fixture.Offset:fixture.Offset+len(fixture.Matched)] != fixture.Matched {
			return fmt.Errorf("testdata/rules.yaml home path %q has invalid offset/matched coordinates", fixture.Name)
		}
		if err := identity("home/" + fixture.Name); err != nil {
			return err
		}
	}
	for _, id := range fixtures.CoveredRuleIDs {
		if err := identity("coverage/" + id); err != nil {
			return err
		}
	}
	return nil
}
