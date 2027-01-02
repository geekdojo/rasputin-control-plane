package ghapp

// SetupStatements are the boundaries the Connect step explains at the point
// of choice (geekdojo/geekdojo-brain#1233; the Security ruling's condition
// that the console explains each boundary). They live in the api so an agent
// reads the same text the console shows (ARCH-PARITY).
type SetupStatements struct {
	// PrivateApp is why the App must be private, with GitHub's page on
	// making it so.
	PrivateApp    string  `json:"privateApp"`
	PrivateAppDoc DocLink `json:"privateAppDoc"`
	// PrivateGroup are the private runner group's rules, with GitHub's page
	// on runner groups.
	PrivateGroup    []string `json:"privateGroup"`
	PrivateGroupDoc DocLink  `json:"privateGroupDoc"`
	// PublicGroup are the public runner group's rules.
	PublicGroup []string `json:"publicGroup"`
	// ForkPullRequests is the fork pull-request boundary, with GitHub's page.
	ForkPullRequests    string  `json:"forkPullRequests"`
	ForkPullRequestsDoc DocLink `json:"forkPullRequestsDoc"`
	// PublicNotYet is what the public group says while this release keeps
	// public repositories off.
	PublicNotYet string `json:"publicNotYet"`
	// Targeting is how a workflow reaches the pool, shown beside its runs-on
	// lines.
	Targeting TargetingStatements `json:"targeting"`
}

// TargetingStatements are the known limitation of targeting a pool: by
// scale set name only (Bryce, 2027-01-01, geekdojo/geekdojo-brain#1229:
// "name only is good enough for now - as long as the workflows can target
// the architecture they need"). PublicName applies only with a public group.
type TargetingStatements struct {
	ExactName       string `json:"exactName"`
	PublicName      string `json:"publicName"`
	OneArchitecture string `json:"oneArchitecture"`
}

// docPrivateApp is GitHub's page on making an App private, and
// docRunnerGroups its page on runner groups; each resolved to a
// docs.github.com page on 2027-01-02.
const (
	docPrivateApp   = "https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private"
	docRunnerGroups = "https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access"
)

// docForkPrivate is GitHub's page on workflows from forks of private
// repositories; the anchor resolved on 2027-01-01.
const docForkPrivate = "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#enabling-workflows-for-forks-of-private-repositories"

// msgPublicNotYet is the release statement, also a public group's fit
// reason while the release switch is off.
const msgPublicNotYet = "This release of Rasputin does not run public repositories yet, so a public runner group cannot be chosen."

// foundSentences say, for each Found code, what discovery found and, where
// the pool cannot be set up yet, what the owner does next. They live in the
// api so an agent gets the same next step the console shows (ARCH-PARITY).
var foundSentences = map[string]string{
	FoundPersonalAccount:                 "A personal account: the pool runs in repository scope, for the repositories you choose.",
	FoundOrganizationRepositoryScope:     "An organization App granted repository permissions: the pool runs for the repositories you choose.",
	FoundOrganizationWithRunnerGroups:    "An organization with runner groups: the pool runs for the repositories in the group you choose.",
	FoundOrganizationWithoutRunnerGroups: "An organization with only its Default runner group. Create a runner group on GitHub that selects its repositories, then discover again.",
}

// foundSentence is the owner's sentence for the Found code found.
func foundSentence(found string) string { return foundSentences[found] }

// Statements are the setup statements.
func Statements() SetupStatements {
	return SetupStatements{
		PrivateApp:    "The GitHub App must be private. A public App can be installed by anyone on GitHub, and a second installation stops the pool, because Rasputin refuses every token while the App has more than one installation.",
		PrivateAppDoc: DocLink{Title: "Making a GitHub App public or private", URL: docPrivateApp},
		PrivateGroup: []string{
			"The private runner group must be a group the organization owns, not the Default group and not inherited from an enterprise.",
			"Its repository access must be set to selected repositories, and it must not allow public repositories.",
			"Every repository in it must be private; its jobs get full use of a board, so add only repositories whose code you trust.",
			"A repository added to the group later runs nothing until you confirm the group's members again.",
		},
		PrivateGroupDoc: DocLink{Title: "Managing access to self-hosted runners using groups", URL: docRunnerGroups},
		PublicGroup: []string{
			"The public runner group must be restricted to selected workflows: files listed at refs/heads/<default branch> of its own repositories only.",
			"GitHub accepts that restriction only after the listed files exist on each repository's default branch, so add them there first.",
			"The GitHub App must reach every repository in the group.",
			"Only push, schedule and workflow_dispatch runs on the default branch run on a board; no pull request, fork, tag or other branch does.",
		},
		ForkPullRequests:    "A pull request from a fork of a public repository never runs on a board. For a private repository, whether workflows from forks run is your repository's own GitHub setting; a fork's workflow then gets the same full use of a board.",
		ForkPullRequestsDoc: DocLink{Title: "Enabling workflows for forks of private repositories", URL: docForkPrivate},
		PublicNotYet:        msgPublicNotYet,
		Targeting: TargetingStatements{
			ExactName:       "A job reaches this pool only by the exact name in its runs-on line. Labels such as self-hosted, linux, arm64 or amd64 do not match it.",
			PublicName:      "A public repository's job must use the name that ends in -public; a job that uses the other name waits until it times out.",
			OneArchitecture: "This pool runs one architecture. For the other one, install the app again under another name and set up its own pool.",
		},
	}
}
