package obs

// The Headscale container's lines in the shipped log
// (geekdojo/geekdojo-brain#1052, LOG-SECRETS). Headscale names people and
// their devices in the key=value fields it puts after each message, so its
// lines reach Loki with every field withheld: the time, level, caller and
// message remain. A line that does not have the expected shape is dropped, so
// a change of format loses lines rather than shipping their fields.
//
// alloyConfigTmpl puts these inside quoted River and LogQL strings, so none
// may hold a backslash or a double quote.
const (
	// meshContainerName is the container the supervisor in api/internal/mesh
	// runs. A test holds it equal to mesh.DefaultContainerName.
	meshContainerName = "rasputin-headscale"
	// meshLineShape matches the start of a line as Headscale's console
	// writer prints it: an RFC3339 time, then a three-letter level.
	meshLineShape = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]* (TRC|DBG|INF|WRN|ERR|FTL|PNC)( |$)"
	// meshLineFields captures a shaped line's fields: everything from the
	// first " key=" to the end.
	meshLineFields = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]* [A-Z]{3}.*?( [A-Za-z_][A-Za-z0-9_.-]*=.*)$"
	// meshFieldsWithheld is what a line carries in place of its fields.
	meshFieldsWithheld = " [fields withheld]"
)
