package setup

// The first-install report prompt (geekdojo/geekdojo-brain#1209). After the
// wizard's first Finish, Nodes offers an administrator a one-time choice:
// open the install-report page on rasputin.geekdojo.com, or skip. The api
// only records that choice, once per cluster; the console opens the page
// itself, so nothing here talks to the internet.

// InstallReportChoice is what the administrator chose.
type InstallReportChoice string

// The two choices.
const (
	InstallReportReport InstallReportChoice = "report"
	InstallReportSkip   InstallReportChoice = "skip"
)

// ReportSource is where the administrator first heard about Rasputin: the
// slug the report page's URL carries. ui/lib/types.ts mirrors this list.
type ReportSource string

// The eight sources. SourceUnknown is also what a blank answer becomes.
const (
	SourceSearch      ReportSource = "search"
	SourceYouTube     ReportSource = "youtube"
	SourceRedditForum ReportSource = "reddit-forum"
	SourceSocial      ReportSource = "social"
	SourceDirectory   ReportSource = "directory"
	SourceFriend      ReportSource = "friend"
	SourceOther       ReportSource = "other"
	SourceUnknown     ReportSource = "unknown"
)

// ReportSources is every source, in the order the console lists them.
func ReportSources() []ReportSource {
	return []ReportSource{SourceSearch, SourceYouTube, SourceRedditForum, SourceSocial,
		SourceDirectory, SourceFriend, SourceOther, SourceUnknown}
}

// The stored values of KeyInstallReport.
const (
	installReportPending  = "pending"
	installReportSkipped  = "skipped"
	installReportReported = "reported:"
)

// InstallReportDecision is a parsed, valid choice. Only
// ParseInstallReportDecision makes one, so a decision always holds a known
// choice and, for a report, a known source.
type InstallReportDecision struct {
	choice InstallReportChoice
	source ReportSource
}

// Choice is the decision's choice.
func (d InstallReportDecision) Choice() InstallReportChoice { return d.choice }

// Source is the decision's source, "" for a skip.
func (d InstallReportDecision) Source() ReportSource { return d.source }

// stored is the decision's value of KeyInstallReport.
func (d InstallReportDecision) stored() string {
	if d.choice == InstallReportSkip {
		return installReportSkipped
	}
	return installReportReported + string(d.source)
}

// ParseInstallReportDecision parses a choice and a source as the console
// sends them. A blank source is SourceUnknown. Matching is exact: no
// trimming and no case folding, because the source becomes a URL path
// segment. A skip drops whatever source came with it. Anything else returns
// ErrInvalidInstallReport.
func ParseInstallReportDecision(choice, source string) (InstallReportDecision, error) {
	switch InstallReportChoice(choice) {
	case InstallReportSkip:
		return InstallReportDecision{choice: InstallReportSkip}, nil
	case InstallReportReport:
	default:
		return InstallReportDecision{}, ErrInvalidInstallReport
	}
	if source == "" {
		return InstallReportDecision{choice: InstallReportReport, source: SourceUnknown}, nil
	}
	for _, s := range ReportSources() {
		if string(s) == source {
			return InstallReportDecision{choice: InstallReportReport, source: s}, nil
		}
	}
	return InstallReportDecision{}, ErrInvalidInstallReport
}
