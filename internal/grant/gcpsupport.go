package grant

import (
	_ "embed"
	"sort"
	"strings"
	"sync"
)

// Google's table of every IAM permission and whether a custom role can hold it, as read on the
// day the file names. A grant on Google Cloud is a custom role, so a permission the table marks
// as not supported cannot be granted at all, and Google refuses a role that names one. Knowing
// that when a request arrives is better than learning it after people approved.
//
// The file is made by `upds-gen gcp-custom-roles`. It ages: Google adds permissions all the
// time. So a permission the table does not have is said, not refused.
//
//go:embed gcp-custom-role-support.txt
var gcpSupportText string

// Support is what Google's table says of a permission.
type Support int

// The levels of the table, and Unlisted for a name the table does not have.
const (
	Unlisted Support = iota
	Supported
	Testing
	NotSupported
)

var gcpSupport struct {
	once  sync.Once
	level map[string]Support
	read  string
}

func loadGCPSupport() {
	gcpSupport.level, gcpSupport.read = parseGCPSupport(gcpSupportText)
}

// parseGCPSupport reads the table's file: a line "# Read: <day>", and a line per permission with
// a letter for its level. A checkout may have turned the line ends (Windows), so what stands at
// the end of a line besides the name is dropped: a name with a carriage return behind it would
// match no permission, and the whole table would say nothing.
func parseGCPSupport(text string) (map[string]Support, string) {
	level, day := make(map[string]Support, 16000), ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r \t")
		if read, ok := strings.CutPrefix(line, "# Read: "); ok {
			day = strings.TrimSpace(read)
			continue
		}
		letter, name, ok := strings.Cut(line, " ")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		switch letter {
		case "S":
			level[name] = Supported
		case "T":
			level[name] = Testing
		case "N":
			level[name] = NotSupported
		}
	}
	return level, day
}

// GCPCustomRoleSupport says whether a custom role can hold a permission, by Google's table.
func GCPCustomRoleSupport(permission string) Support {
	gcpSupport.once.Do(loadGCPSupport)
	return gcpSupport.level[permission]
}

// GCPSupportRead is the day Google's table was read.
func GCPSupportRead() string {
	gcpSupport.once.Do(loadGCPSupport)
	return gcpSupport.read
}

// GCPListed is the number of permissions in the table.
func GCPListed() int {
	gcpSupport.once.Do(loadGCPSupport)
	return len(gcpSupport.level)
}

// GCPOutsideCustomRoles sorts out the permissions a custom role cannot be given: the ones
// Google's table marks as not supported, and the ones it does not have at all.
func GCPOutsideCustomRoles(perms []string) (notSupported, unlisted []string) {
	for _, p := range perms {
		switch GCPCustomRoleSupport(p) {
		case NotSupported:
			notSupported = append(notSupported, p)
		case Unlisted:
			unlisted = append(unlisted, p)
		}
	}
	sort.Strings(notSupported)
	sort.Strings(unlisted)
	return notSupported, unlisted
}
