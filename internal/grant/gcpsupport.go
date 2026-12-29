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
	// plain is, for an address Google writes before a slash, the service its permissions
	// have in their plain names, and addresses the other way round.
	plain     map[string]string
	addresses map[string][]string
}

func loadGCPSupport() {
	gcpSupport.level, gcpSupport.read = parseGCPSupport(gcpSupportText)
	names := make([]string, 0, len(gcpSupport.level))
	for name := range gcpSupport.level {
		names = append(names, name)
	}
	gcpSupport.plain = plainServices(names)
	gcpSupport.addresses = map[string][]string{}
	for address, service := range gcpSupport.plain {
		gcpSupport.addresses[service] = append(gcpSupport.addresses[service], address)
	}
	for _, list := range gcpSupport.addresses {
		sort.Strings(list)
	}
}

// plainServices works out, from a list of permissions, which service's plain names stand for
// the names written with an address. Google's table has the BigQuery reservation permissions as
// bigqueryreservation.googleapis.com/reservations.create and as bigquery.reservations.create:
// the address is not the service's name there. For each address, the service is the one under
// which most of the address's names are in the list a second time, if that is more than half
// of them and no other service has as many. An address with no such service has none.
func plainServices(names []string) map[string]string {
	listed := make(map[string]bool, len(names))
	rests := map[string][]string{}    // address -> what follows the slash
	services := map[string][]string{} // what follows the first dot -> the services before it
	for _, name := range names {
		listed[name] = true
		if address, rest, ok := strings.Cut(name, "/"); ok {
			rests[address] = append(rests[address], rest)
		} else if service, rest, ok := strings.Cut(name, "."); ok {
			services[rest] = append(services[rest], service)
		}
	}
	out := map[string]string{}
	for address, list := range rests {
		votes := map[string]int{}
		for _, rest := range list {
			for _, service := range services[rest] {
				votes[service]++
			}
		}
		best, most, tied := "", 0, false
		for service, n := range votes {
			switch {
			case n > most:
				best, most, tied = service, n, false
			case n == most:
				tied = true
			}
		}
		if best != "" && !tied && 2*most > len(list) {
			out[address] = best
		}
	}
	return out
}

// GCPOtherNames returns the other names Google's table knows a permission's service under. For
// a name written with an address, that is the plain name of the same thing
// (bigqueryreservation.googleapis.com/reservations.create: bigquery.reservations.create). For a
// plain name, it is the name under each address of its service. Whether Google has the other
// name as a permission of its own is not looked at: this is for holding a permission against
// a pattern that was written for the other spelling.
func GCPOtherNames(permission string) []string {
	gcpSupport.once.Do(loadGCPSupport)
	if address, rest, ok := strings.Cut(permission, "/"); ok {
		if service := gcpSupport.plain[address]; service != "" {
			return []string{service + "." + rest}
		}
		return nil
	}
	service, rest, ok := strings.Cut(permission, ".")
	if !ok {
		return nil
	}
	var out []string
	for _, address := range gcpSupport.addresses[service] {
		out = append(out, address+"/"+rest)
	}
	return out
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
